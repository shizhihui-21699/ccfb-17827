# frozen_string_literal: true

require "json"
require "fileutils"

module LeakScan
  # Report rendering for the CLI: human summary, JSON for CI, SARIF-lite for
  # code scanning dashboards, and the fix checklist.
  module Reporter
    module_function

    def summary(static: nil, runtime: nil, reconciliations: nil, model: nil)
      out = []
      out << "LeakScan report"
      out << "=" * 60
      out << "server model: #{model}" if model
      out << ""

      if static
        by_sev = static.findings.group_by(&:severity)
        out << "Static findings: #{static.findings.size} " \
               "(#{counts(by_sev)})"
        out << "Exempt (legitimate shared state): #{static.exempt_notes.size}"
        out << ""
        static.findings.sort_by { |f| [f.severity_rank, f.file, f.line] }.each do |f|
          out << f.to_s
          out << ""
        end
        unless static.exempt_notes.empty?
          out << "-- exempt ------------------------------------------------------"
          static.exempt_notes.each do |e|
            out << "  #{e[:file]}:#{e[:line]} #{e[:kind]}: #{e[:reason]}"
          end
          out << ""
        end
      end

      if runtime
        out << "Runtime findings (#{runtime.model}): " \
               "#{runtime.leaks.size} hook events, " \
               "#{runtime.violations.size} response-oracle violations, " \
               "#{runtime.errors.size} workload errors"
        dropped = runtime.stats[:events_dropped]
        out << "  (#{dropped} events dropped: distinct-sink cap reached)" if dropped.to_i > 0
        out << ""
        runtime.leaks.group_by { |e| [e.severity, e.kind, e.sink] }.sort_by { |k, _| k[0].to_s }.each do |(_sev, kind, sink), evs|
          e = evs.max_by(&:repeats)
          out << "  #{e.severity.to_s.upcase} #{kind} #{sink} (x#{evs.sum(&:repeats)})"
          out << "    write #{e.writer} -> read #{e.reader} at #{e.caller_hint}" if e.writer || e.reader
        end
        runtime.violations.group_by(&:field).each do |field, vs|
          out << "  CRITICAL response field #{field}: #{vs.size} wrong identities " \
                 "(e.g. expected #{vs.first.expected.inspect}, got #{vs.first.actual.inspect})"
        end
        out << ""
      end

      if reconciliations
        out << "-- static vs runtime -------------------------------------------"
        reconciliations.each do |r|
          out << "  #{r[:status].to_s.upcase.ljust(12)} #{r[:sink]}  #{r[:note]}"
        end
        out << ""
      end

      out.join("\n")
    end

    def counts(by_sev)
      %i[critical high medium low info].map { |s| "#{s}=#{by_sev.fetch(s, []).size}" }.join(" ")
    end

    def json(static: nil, runtime: nil, reconciliations: nil, meta: {})
      payload = {
        tool: { name: "leakscan", version: LeakScan::VERSION },
        meta: meta,
        static: static && {
          findings: static.findings.map(&:to_h),
          exempt: static.exempt_notes,
          sinks: static.sink_descriptors
        },
        runtime: runtime && runtime.to_h,
        reconciliation: reconciliations
      }
      JSON.pretty_generate(payload)
    end

    # Minimal SARIF 2.1.0 with one rule per LeakScan rule id.
    def sarif(static)
      rules = static.findings.map(&:rule).uniq.map do |rule|
        { id: rule.to_s, name: rule.to_s,
          shortDescription: { text: rule_text(rule) } }
      end
      results = static.findings.map do |f|
        {
          ruleId: f.rule.to_s,
          level: sarif_level(f.severity),
          message: { text: "#{f.message}\n#{f.detail}\nfix: #{f.fix}" },
          locations: [{
            physicalLocation: {
              artifactLocation: { uri: f.file },
              region: { startLine: f.line, startColumn: f.column.to_i + 1 }
            }
          }],
          partialFingerprints: { leakscan: f.fingerprint },
          properties: { severity: f.severity.to_s, requestDerived: f.request_derived?, confidence: f.confidence.to_s }
        }
      end
      JSON.pretty_generate(
        version: "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        runs: [{
          tool: { driver: { name: "leakscan", version: LeakScan::VERSION,
                            rules: rules } },
          results: results
        }]
      )
    end

    def sarif_level(severity)
      case severity
      when :critical, :high then "error"
      when :medium then "warning"
      else "note"
      end
    end

    def rule_text(rule)
      {
        LS001: "Thread.current[] fiber-local request state",
        LS002: "Thread-wide request state",
        LS003: "Class variable holding request data",
        LS004: "Class-level instance variable memoization",
        LS005: "Mutable constant used as a cache",
        LS006: "Class-level accessor for per-request state",
        LS007: "Third-party request store",
        LS008: "Process-wide singleton holding request data",
        LS009: "Dynamically generated code (not analyzed)",
        LS010: "File could not be parsed"
      }.fetch(rule.to_s.to_sym, rule.to_s)
    end

    # Write a checklist a developer can work through; one item per finding with
    # the concrete replacement code for the most common cases.
    def fix_plan(static, path)
      lines = ["# LeakScan remediation plan", "",
               "Generated from #{static.findings.size} findings.", ""]
      static.findings.sort_by { |f| [f.severity_rank, f.file, f.line] }.each_with_index do |f, i|
        lines << "## #{i + 1}. [#{f.severity.to_s.upcase}] #{f.rule} #{f.sink}"
        lines << ""
        lines << "`#{f.location}`"
        lines << ""
        lines << f.message
        lines << ""
        lines << "**Fix:** #{f.fix}"
        lines << ""
        if f.evidence && !f.evidence.empty?
          lines << "Sites:"
          lines << ""
          f.evidence.each { |e| lines << "  - `#{e}`" }
          lines << ""
        end
        if (snippet = fix_snippet(f))
          lines << "```ruby"
          lines << snippet
          lines << "```"
          lines << ""
        end
      end
      FileUtils.mkdir_p(File.dirname(path))
      File.write(path, lines.join("\n"))
      path
    end

    def fix_snippet(finding)
      case finding.rule
      when :LS001
        <<~RUBY.chomp
          # before: Thread.current[] is fiber-local on MRI -- nil in a child
          # fiber or Enumerator, stale on a reused fiber
          Thread.current[:current_user] = current_user
          user = Thread.current[:current_user]

          # after (fiber-safe, inherited by child fibers and threads)
          LeakScan::Context[:current_user] = current_user
          user = LeakScan::Context.require!(:current_user)
        RUBY
      when :LS002
        <<~RUBY.chomp
          # before: thread-wide -- every fiber on the thread shares it
          Thread.current.thread_variable_set(:actor, current_user)
          actor = Thread.current.thread_variable_get(:actor)

          # after
          LeakScan::Context[:actor] = current_user
          actor = LeakScan::Context[:actor]
        RUBY
      when :LS007
        <<~RUBY.chomp
          # before: RequestStore / Fiber[] is fiber-local and not inherited
          RequestStore.store[:current_user] = current_user

          # after
          LeakScan::Context[:current_user] = current_user
        RUBY
      when :LS003, :LS004, :LS005
        <<~RUBY.chomp
          # before
          @@cache[id] = Patient.find(id).medical_record

          # after: bounded, thread-safe, keyed by a stable id
          CACHE = LeakScan::BoundedCache.new(max_size: 512)
          CACHE.fetch(id) { Patient.find(id).medical_record.freeze }
        RUBY
      when :LS006
        <<~RUBY.chomp
          # before
          def self.current_user; @current_user; end

          # after
          def self.current_user; LeakScan::Context[:current_user]; end
        RUBY
      end
    end
  end
end
