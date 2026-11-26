# frozen_string_literal: true

require_relative "runtime/probe"
require_relative "runtime/harness"

module LeakScan
  # Measures what the tool costs. "Do not slow down production" is a
  # requirement, so the numbers are reported per concern rather than as one
  # headline, because the concerns have wildly different answers:
  #
  #   production      app fixed with LeakScan::Context. This MUST be the
  #                   same speed as the pre-fix code -- the fix is not allowed
  #                   to cost throughput. Reported as `context overhead`.
  #   dormant         the detector left in the process, enabled = false. Hooks
  #                   exist but return immediately. This is the only cost that
  #                   production actually pays, and it must be negligible.
  #   audit           the detector enabled over a workload that really touches
  #                   per-request sinks. This is what an audit run costs. It is
  #                   NOT a production configuration, because reading/writing a
  #                   per-request slot ~thousands of times per request is
  #                   inherently expensive to observe in Ruby.
  #
  # Container guards are excluded from every production number: prepending to a
  # Hash's singleton class costs ~7x even when the hook returns immediately, so
  # they are installed only by `leakscan audit` (a dedicated process) and the
  # deployment asserts `Probe.guards_installed?` is false.
  module Perf
    Probe = LeakScan::Runtime::Probe
    Harness = LeakScan::Runtime::Harness

    class Bench
      Row = Struct.new(:label, :ns_per_op, :samples, keyword_init: true)

      # Run-to-run jitter on a shared machine is real; differences under this
      # are reported as "within noise" and do not fail the gate.
      NOISE_PCT = 8.0

      attr_reader :rows

      def initialize
        @rows = []
      end

      # +ns_per_op+ is the honest unit here: the benchmark loops a fixed number
      # of operations, so ops/s derived from a fixed request count would just
      # restate the loop count.
      def add(label, ns_per_op, samples: 1)
        @rows << Row.new(label: label, ns_per_op: ns_per_op, samples: samples)
      end

      def ns_of(label)
        row = @rows.find { |r| r.label == label }
        row && row.ns_per_op
      end

      def delta_pct(label, against: "baseline")
        base = ns_of(against)
        val = ns_of(label)
        return nil if base.nil? || val.nil? || base.zero?
        ((val - base) / base) * 100.0
      end

      # Any label whose cost is meaningfully above baseline.
      def overhead(label)
        pct = delta_pct(label)
        return nil if pct.nil?
        pct.abs < NOISE_PCT ? 0.0 : pct
      end

      # The production gate: the remediated app under a Context boundary must
      # stay within noise of the vulnerable app under the same boundary. (Both
      # rows have the detector dormant, so this is the fix's cost only.)
      def regressed?(max_fix_pct: NOISE_PCT)
        pct = overhead("context")
        return true if pct && pct > max_fix_pct
        false
      end

      def report
        lines = []
        lines << "LeakScan overhead (ns per request)"
        lines << "=" * 64
        base = ns_of("baseline")
        @rows.each do |r|
          pct = base && base.positive? ? ((r.ns_per_op - base) / base) * 100.0 : nil
          tag =
            if pct.nil? then ""
            elsif pct.abs < NOISE_PCT then "(same)"
            else format("%+.1f%%", pct)
            end
          lines << format("  %-18s %10.0f ns  %s", r.label, r.ns_per_op, tag)
        end
        lines << ""
        context = ns_of("context") ? overhead("context") : nil
        lines << "  fix cost (remediated vs original,  detector dormant): " +
                 (context.nil? ? "no fixed workload supplied" : context.zero? ? "within noise" : format("%+.1f%%", context))
        lines << "  audit cost (same app, detector enabled):              #{format('%.1fx', ratio('audit'))}"
        lines << ""
        lines << "  Every row includes the library loaded (hooks prepended) but"
        lines << "  dormant, which is the production configuration. 'audit' is not:"
        lines << "  observing every per-request slot read/write is expensive in Ruby"
        lines << "  and runs in a dedicated audit process."
        lines.join("\n")
      end

      def ratio(label)
        base = ns_of("baseline")
        val = ns_of(label)
        return 1.0 if base.nil? || val.nil? || val.zero?
        val / base
      end

      def to_h
        {
          rows: @rows.map { |r| { label: r.label, ns_per_op: r.ns_per_op.round(1) } },
          context_overhead_pct: (overhead("context") || 0.0).round(2),
          audit_slowdown_x: ratio("audit").round(2),
          regressed: regressed?
        }
      end
    end

    module_function

    DEFAULT_OPS = 200_000

    # Runs each measurement over the same number of operations, best-of-N with
    # a discarded warmup, and returns a Bench. All measurements share the same
    # driver so the comparison is between configurations, not drivers.
    #
    #   workload       the *application* request body (may touch sinks)
    #   fixed_workload optional: the remediated body (Context instead of sinks)
    #   ops            operations per sample
    # Measurements (all on the same single-thread fiber-scheduler driver; the
    # only thing that varies between a row and `baseline` is named):
    #
    #   baseline   the vulnerable workload, a plain LeakScan::Context request
    #              boundary, detector dormant. This is "production before the
    #              fix, with the library loaded but asleep".
    #   context    the remediated workload, same boundary, detector dormant.
    #              baseline vs context answers "does the fix cost throughput?"
    #   audit      the vulnerable workload, detector ENABLED, probe boundary.
    #              audit vs baseline answers "what does an audit run cost?"
    #
    # Hooks are installed for every row (they are prepended once and cannot be
    # removed on Ruby 2.6), but with `enabled = false` they short-circuit on a
    # single boolean, so `baseline` already includes the true production cost
    # of shipping the library.
    def compare(workload, fixed_workload: nil, ops: DEFAULT_OPS, repeat: 3)
      bench = Bench.new
      fixed_workload ||= workload
      distinct = !fixed_workload.equal?(workload)

      Probe.setup!
      Probe.enabled = false
      sample(1) { run_requests(workload, 1, boundary: :context) }               # warmup
      sample(1) { run_requests(fixed_workload, 1, boundary: :context) } if distinct

      bench.add("baseline", sample(repeat) { run_requests(workload, ops, boundary: :context) })

      if distinct
        bench.add("context", sample(repeat) { run_requests(fixed_workload, ops, boundary: :context) })
      end

      Probe.enabled = true
      Probe.clear!
      bench.add("audit", sample(repeat) do
        Probe.clear!
        run_requests(workload, ops, boundary: :probe)
      end)

      Probe.enabled = false
      bench
    end

    # Nanoseconds per operation, best of +times+ samples. The first call from
    # the caller is a discarded warmup, so method caches and any lazy setup in
    # the workload are already paid for.
    def sample(times)
      best = nil
      times.times do
        t0 = Probe.now
        n = yield
        dt = Probe.now - t0
        per_op = dt / (n.zero? ? 1 : n)
        best = per_op if best.nil? || per_op < best
      end
      best * 1e9
    end

    # Runs +ops+ single-threaded requests over a sustainer that refills the
    # workload when its finite queue is exhausted. Without it, a benchmark that
    # runs several configurations over one workload silently measures a drained
    # queue after the first.
    def run_requests(workload, ops, boundary: :none)
      noop = -> {}
      sustain = Sustainer.new(workload)
      case boundary
      when :none
        ops.times { sustain.call(noop) }
      when :context
        ops.times do
          ctx = LeakScan::Context::Request.new(data: {})
          LeakScan::Context.with(ctx) { sustain.call(noop) }
        end
      when :probe
        ops.times { Probe.request("bench") { |_r| sustain.call(noop) } }
      end
      ops
    end

    # Keeps a finite workload productive. Demo workloads pop from a queue and
    # return nil when empty; this rebuilds them via #recycle (or treats nil as
    # a no-op if the workload cannot recycle, and counts that so the report can
    # warn).
    class Sustainer
      attr_reader :exhausted

      def initialize(workload)
        @workload = workload
        @exhausted = 0
        @recyclable = workload.respond_to?(:recycle)
      end

      def call(interleave)
        result = @workload.call(nil, interleave)
        return result unless result.nil?

        @exhausted += 1
        return nil unless @recyclable
        @workload = @workload.recycle
        @workload.call(nil, interleave)
      end
    end
  end
end
