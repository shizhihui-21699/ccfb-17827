# frozen_string_literal: true

require_relative "../context"
require_relative "probe"
require_relative "oracle"

module LeakScan
  module Runtime
    # Concurrent workload driver.
    #
    # It deliberately supports several server models, because the whole point
    # of the incident is that the same code behaves differently under each:
    #
    #   :fibers_1_thread   one OS thread, N fibers (the new fiber server)
    #   :threads           one request per OS thread (classic threaded server)
    #   :pooled_threads    a fixed worker pool; requests reuse threads
    #   :pooled_fibers     a fixed fiber pool per thread; requests reuse fibers
    #   :job_workers       background job workers: no request context at all
    #                      until the job sets one
    #
    # The runner owns interleaving. A workload yields mid-request at chosen
    # points so two requests are genuinely in flight at once; without that,
    # a fiber scheduler never switches and the bug stays invisible.
    class Harness
      Result = Struct.new(:model, :requests, :duration, :events, :errors,
                          :stats, :violations, keyword_init: true) do
        def leaks
          events.reject { |e| e.kind == :unsynchronized_cache }
        end

        def critical_leaks
          critical + violations
        end

        def critical
          leaks.select { |e| e.severity == :critical }
        end

        def rps
          duration.zero? ? 0.0 : requests / duration
        end

        def to_h
          {
            model: model.to_s,
            requests: requests,
            duration_s: duration.round(4),
            rps: rps.round(1),
            leaks: leaks.size,
            critical: critical.size,
            oracle_violations: violations.size,
            errors: errors.size,
            events: events.map(&:to_h),
            error_samples: errors.first(5)
          }
        end

        def to_s
          lines = []
          lines << "#{model}: #{requests} requests in #{duration.round(3)}s " \
                   "(#{rps.round(1)} rps), hook_leaks=#{leaks.size} " \
                   "oracle_violations=#{violations.size} errors=#{errors.size}"
          leaks.sort_by { |e| [e.severity == :critical ? 0 : 1, e.sink] }.each do |e|
            lines << "  #{e}"
          end
          violations.group_by { |v| [v.kind, v.field] }.each do |(_kind, _field), vs|
            lines << "  #{vs.first} (x#{vs.size})"
          end
          lines.join("\n")
        end
      end

      attr_reader :workload, :concurrency, :iterations, :model

      # workload responds to #call(request_context) and may call `yield` to
      # let the runner interleave another request.
      # workload: responds to #call(request, interleave) and may respond to
      #   #expects(request) -> {field => expected_value}, declaring what the
      #   response must contain. With expectations present the response oracle
      #   catches leaks in sinks that cannot be hooked at all.
      def initialize(workload, model: :fibers_1_thread, concurrency: 8,
                     iterations: 4, sampling: 1.0, raise_on_error: false,
                     oracle: true)
        @workload = workload
        @oracle = oracle ? Oracle.new : nil
        @model = model
        @concurrency = concurrency
        @iterations = iterations
        @sampling = sampling
        @raise_on_error = raise_on_error
      end

      def run
        Probe.setup!
        Probe.clear!
        Probe.enabled = true
        Probe.sampling = @sampling
        errors = []
        start = Probe.now
        count = dispatch(errors)
        duration = Probe.now - start
        result = Result.new(
          model: @model,
          requests: count,
          duration: duration,
          events: Probe.report,
          errors: errors,
          stats: Probe.stats.dup,
          violations: @oracle ? @oracle.violations.dup : []
        )
        Probe.enabled = false
        raise errors.first[:error] if @raise_on_error && !errors.empty?
        result
      end

      private

      def dispatch(errors)
        case @model
        when :fibers_1_thread then run_fibers(errors)
        when :threads then run_threads(errors)
        when :pooled_threads then run_pooled_threads(errors)
        when :pooled_fibers then run_pooled_fibers(errors)
        when :job_workers then run_job_workers(errors)
        else
          raise ArgumentError, "unknown server model #{@model.inspect}"
        end
      end

      def total_requests
        @concurrency * @iterations
      end

      def cooperative?
        @model == :fibers_1_thread || @model == :pooled_fibers
      end

      def drive(label)
        yield_done = false
        interleave = lambda do
          # Explicit interleave point. Two requests must be in flight at once
          # for a slot-based leak to exist at all, and a fiber scheduler only
          # switches at a yield. On threaded models the OS provides the
          # interleaving.
          next if yield_done
          yield_done = true
          Fiber.yield if cooperative?
        end
        Probe.request(label) do |req|
          response = @workload.call(req, interleave)
          if @oracle
            expects = @workload.respond_to?(:expects) ? (@workload.expects(response, req) || {}) : {}
            @oracle.check(req, response, expects)
          end
          response
        end
      end

      def safe(errors, label)
        yield
      rescue Exception => e # rubocop:disable Lint/RescueException
        errors << { label: label, error: e, backtrace: (e.backtrace || []).first(6) }
        raise if @raise_on_error
        nil
      end

      # A fiber scheduling server: many fibers, one thread. This is where
      # "Thread.current[] is fiber-local" actually bites.
      def run_fibers(errors)
        fibers = total_requests.times.map do |i|
          Fiber.new { safe(errors, "req#{i}") { drive("req#{i}") { } } }
        end
        round_robin(fibers)
        fibers.size
      end

      # Ruby 2.6 has no Fiber#alive?, so "finished" is detected by having no
      # further resume point: resuming a terminated fiber raises FiberError.
      def round_robin(fibers)
        pending = fibers.dup
        until pending.empty?
          pending = pending.reject do |f|
            begin
              f.resume
              false
            rescue FiberError
              true # terminated
            end
          end
        end
      end

      def run_threads(errors)
        threads = total_requests.times.map do |i|
          Thread.new { safe(errors, "req#{i}") { drive("req#{i}") { } } }
        end
        threads.each(&:join)
        threads.size
      end

      # Worker pool: threads are reused for many requests. Stale thread
      # variables survive between jobs unless the framework resets them.
      def run_pooled_threads(errors)
        queue = Queue.new
        total_requests.times { |i| queue << i }
        @concurrency.times { queue << :stop }
        workers = @concurrency.times.map do
          Thread.new do
            loop do
              item = queue.pop
              break if item == :stop
              safe(errors, "req#{item}") { drive("req#{item}") { } }
            end
          end
        end
        workers.each(&:join)
        total_requests
      end

      # Fiber pool: one thread, N long-lived fibers, each handling many
      # requests. Fiber-local data survives between requests on the same fiber.
      def run_pooled_fibers(errors)
        queue = Queue.new
        total_requests.times { |i| queue << i }
        @concurrency.times { queue << :stop }
        workers = @concurrency.times.map do
          Fiber.new do
            loop do
              item = queue.pop
              break if item == :stop
              safe(errors, "req#{item}") { drive("req#{item}") { } }
            end
          end
        end
        round_robin(workers)
        total_requests
      end

      # Background jobs: each worker thread runs jobs that may not have any
      # application request. A job that inherits the previous job's context is a
      # leak, and this model is how to reproduce it.
      #
      # Each job still opens a probe request -- labelled "jobN", not a request
      # id -- so that storage the job touches is attributed to the job and a
      # subsequent job reading it is caught. That probe boundary is the
      # detector's, not the application's: it does NOT provide an application
      # request context (the workload must establish its own if it wants one),
      # which is exactly the difference between this model and the others.
      def run_job_workers(errors)
        jobs = total_requests.times.map { |i| i }
        queue = Queue.new
        jobs.each { |i| queue << i }
        @concurrency.times { queue << :stop }
        workers = @concurrency.times.map do
          Thread.new do
            loop do
              item = queue.pop
              break if item == :stop
              safe(errors, "job#{item}") do
                Probe.request("job#{item}") { |_req| @workload.call(nil, -> {}) }
              end
            end
          end
        end
        workers.each(&:join)
        total_requests
      end
    end
  end
end
