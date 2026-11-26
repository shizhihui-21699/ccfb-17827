# frozen_string_literal: true

module LeakScan
  # Reconciles the two detectors.
  #
  # Each detector is blind in a different direction:
  #
  #   static  sees every shared slot, including code never executed in the
  #           test run, but cannot prove a cross-user read happened.
  #   runtime sees only what the stress test executed (and only what it can
  #           hook or oracle), but proves the violation.
  #
  # Matching them per sink is what makes the report actionable: "static says
  # this class variable is shared; the load test never proved it" is a very
  # different ticket from "the load test caught this in production traffic".
  module Reconciler
    module_function

    # Returns [{sink:, status:, static:, runtime:, note:}]
    #
    # skipped: the Instrumenter's list of sinks it could not wrap (a bare
    # class variable holding a domain object has no hook on MRI). Those are
    # exactly the sinks whose leaks can only show up through the response
    # oracle, so the two are linked here instead of being reported as
    # unrelated one-sided rows.
    def call(static_findings, runtime_result, skipped: [])
      rows = []

      static_by_name = {}
      static_findings.each do |f|
        key = normalize(f.sink)
        (static_by_name[key] ||= []) << f
      end

      runtime_by_name = {}
      runtime_result.leaks.each do |e|
        key = normalize(e.sink)
        (runtime_by_name[key] ||= []) << e
      end

      (static_by_name.keys | runtime_by_name.keys).sort.each do |sink|
        s = static_by_name[sink] || []
        r = runtime_by_name[sink] || []
        rows << row(sink, s, r)
      end

      # Link un-instrumentable static sinks to oracle violations.
      if runtime_result.violations.any?
        rows.each do |row|
          next unless row[:status] == :static_unproven
          next unless skipped.any? { |sk| normalize(sk[:name]) == normalize(row[:sink]) }
          row[:status] = :oracle_confirmed
          row[:note] = "not hookable at this sink; the response oracle proved " \
                       "#{runtime_result.violations.size} wrong-identity responses, " \
                       "so this shared slot is the mechanism"
        end
      end

      # Response-oracle violations have no static counterpart by construction.
      runtime_result.violations.group_by(&:field).each do |field, vs|
        rows << {
          sink: "response field :#{field}",
          status: :runtime_only,
          static: nil,
          runtime: vs.size,
          note: "#{vs.size} wrong-identity responses; mechanism invisible to storage hooks " \
                "(read the static findings above for candidate slots)"
        }
      end

      rows
    end

    # Static and runtime name the same slot slightly differently
    # (`Thread#thread_variable_set(:actor)` vs `Thread#thread_variable(:actor)`).
    # Normalise so a confirmed bug shows up as confirmed, not as two one-sided
    # rows that a reader has to join by hand.
    def normalize(sink)
      s = sink.to_s
      s = s.gsub(/thread_variable_set\(/, "thread_variable(")
      # Fully-qualified names (from the instrumenter) and bare names (from the
      # static sink) must land on the same key. Split off the member name and
      # compare on that, keeping a disambiguating prefix only for thread slots.
      if (m = s.match(/\AThread#(thread_variable|instance_variable)\((.+)\)\z/))
        return "Thread##{m[1]}(#{m[2]})"
      end
      s = s.split("::").last.to_s if s.include?("::") && !s.include?("(")
      s = s.split(".").last.to_s if s.include?(".") && !s.include?("(") && !s.include?("[")
      s.sub(/\A@@/, "").sub(/\A@/, "").strip
    end

    def row(sink, static_findings, runtime_events)
      if !static_findings.empty? && !runtime_events.empty?
        {
          sink: sink,
          status: :confirmed,
          static: static_findings.size,
          runtime: runtime_events.sum(&:repeats),
          note: "confirmed by both: static #{static_findings.map(&:rule).uniq.join(',')} " \
                "and runtime #{runtime_events.map(&:kind).uniq.join(',')}"
        }
      elsif !static_findings.empty?
        f = static_findings.first
        {
          sink: sink,
          status: f.request_derived? ? :static_unproven : :static_only,
          static: static_findings.size,
          runtime: 0,
          note: f.request_derived? ?
            "request-derived by dataflow but not exercised by the load test; add a workload" :
            "no request-derived data found; likely legitimate shared config/cache"
        }
      else
        e = runtime_events.first
        {
          sink: sink,
          status: :runtime_only,
          static: nil,
          runtime: runtime_events.sum(&:repeats),
          note: "caught at runtime (perhaps reached through dynamic code); " \
                "static rule coverage gap, see #{e.caller_hint}"
        }
      end
    end
  end
end
