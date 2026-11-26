# frozen_string_literal: true

require "optparse"
require "date"

require_relative "version"
require_relative "context"
require_relative "bounded_cache"
require_relative "config"
require_relative "static/analyzer"
require_relative "runtime/probe"
require_relative "runtime/harness"
require_relative "runtime/instrumenter"
require_relative "reconciler"
require_relative "reporter"

module LeakScan
  # Command line interface.
  #
  #   leakscan scan [paths]           static only
  #   leakscan stress WORKLOAD        runtime only, all server models
  #   leakscan audit [paths]          static + instrumented stress + reconcile
  #   leakscan fix-plan [paths]       markdown checklist
  #
  # Exit codes: 0 clean, 1 findings at/above the fail threshold, 2 usage/tool
  # error. A CI gate should be able to distinguish "found bugs" from "tool
  # broke".
  class CLI
    EXIT_OK = 0
    EXIT_FINDINGS = 1
    EXIT_USAGE = 2

    def initialize(argv, out: $stdout, err: $stderr)
      @argv = argv.dup
      @out = out
      @err = err
      @options = {
        format: "text",
        min_severity: nil,
        config: "leakscan.yml",
        fail_on: "critical",
        models: nil,
        concurrency: nil,
        iterations: nil,
        workload: nil,
        require_path: nil,
        out_file: nil
      }
    end

    def run
      command = @argv.shift
      case command
      when "scan" then cmd_scan
      when "stress" then cmd_stress
      when "audit" then cmd_audit
      when "fix-plan" then cmd_fix_plan
      when "bench" then cmd_bench
      when "verify", "selftest" then cmd_verify
      when nil, "-h", "--help", "help" then usage
      when "-v", "--version" then @out.puts LeakScan::VERSION; EXIT_OK
      else
        @err.puts "unknown command #{command.inspect}"
        usage
        EXIT_USAGE
      end
    rescue OptionParser::ParseError => e
      @err.puts e.message
      EXIT_USAGE
    rescue StandardError => e
      @err.puts "leakscan: #{e.class}: #{e.message}"
      @err.puts e.backtrace.first(8).map { |l| "  #{l}" } if ENV["LEAKSCAN_DEBUG"]
      EXIT_USAGE
    end

    private

    # -- shared -----------------------------------------------------------

    def parse_options(parser_extra = nil)
      OptionParser.new do |o|
        o.banner = "usage: leakscan COMMAND [options] [paths]"
        o.on("--format FORMAT", "text|json|sarif") { |v| @options[:format] = v }
        o.on("--min-severity LEVEL", "critical|high|medium|low") { |v| @options[:min_severity] = v.to_sym }
        o.on("--fail-on LEVEL", "exit 1 at/above this severity (default critical)") { |v| @options[:fail_on] = v }
        o.on("--config FILE", "config file (default leakscan.yml)") { |v| @options[:config] = v }
        o.on("--out FILE", "write the report to FILE as well") { |v| @options[:out_file] = v }
        o.on("--models LIST", "comma-separated server models") { |v| @options[:models] = v.split(",").map(&:to_sym) }
        o.on("--workload PATH", "ruby file defining the stress workload") { |v| @options[:workload] = v }
        o.on("--require PATH", "ruby file to load the application") { |v| @options[:require_path] = v }
        o.on("--concurrency N", Integer) { |v| @options[:concurrency] = v }
        o.on("--iterations N", Integer) { |v| @options[:iterations] = v }
        parser_extra&.call(o)
        o.on("-h", "--help") do
          @out.puts o
          exit EXIT_OK
        end
      end
    end

    def config
      @config ||= Config.load(@options[:config])
    end

    def apply_config_taint
      c = config
      return unless c.configured_taint?
      Static::Taint.extend(names: c.taint_names,
                           prefixes: c.taint_prefixes,
                           suffixes: c.taint_suffixes)
    end

    def paths_from(args)
      args = config.paths if args.empty?
      files = []
      args.each do |p|
        if File.directory?(p)
          files.concat(Dir[File.join(p, "**", "*.rb")])
        elsif File.file?(p)
          files << p
        end
      end
      files.uniq.reject { |f| excluded?(f) }.sort
    end

    def excluded?(file)
      config.exclude.any? do |pat|
        File.fnmatch?("#{pat}/**/*", file) || File.fnmatch?(pat, file) ||
          file.split("/").each_cons(pat.split("/").size).any? { |parts| parts.join("/") == pat }
      end
    end

    def analyzer
      apply_config_taint
      @analyzer ||= Static::Analyzer.new(
        min_severity: @options[:min_severity] || config.min_severity
      )
    end

    def static_scan(paths)
      a = analyzer
      files = paths_from(paths)
      a.analyze_files(files)
      apply_allowlist(a)
      a
    end

    # The allowlist is applied after analysis so that the finding is still
    # visible in `--format json` with status=allowed (auditable), while the
    # text report and exit code ignore it.
    def apply_allowlist(a)
      a.findings.each do |f|
        entry = config.allowed?(f.file, f.sink)
        next unless entry
        f.instance_variable_set(:@status, :allowed)
        f.instance_variable_set(:@detail, "#{f.detail}\nALLOWED by #{entry.owner}: #{entry.reason}")
      end
      expired = config.expired_allow
      expired.each { |e| @err.puts "warning: allowlist entry expired: #{e.file} (#{e.name})" }
    end

    def emit(text, format_payload = nil)
      if @options[:format] == "text" || format_payload.nil?
        @out.puts text
      else
        @out.puts format_payload
      end
      File.write(@options[:out_file], text) if @options[:out_file]
    end

    def fail_on_rank
      Static::Finding::SEVERITY_ORDER.fetch(@options[:fail_on].to_sym, 0)
    end

    # -- commands ----------------------------------------------------------

    def cmd_scan
      parser = parse_options
      args = parser.parse(@argv)
      a = static_scan(args)
      text = Reporter.summary(static: a)
      payload = case @options[:format]
                when "json" then Reporter.json(static: a, meta: { command: "scan" })
                when "sarif" then Reporter.sarif(a)
                end
      emit(text, payload)
      worst = a.findings.map(&:severity_rank).min
      return EXIT_OK if worst.nil?
      worst <= fail_on_rank ? EXIT_FINDINGS : EXIT_OK
    end

    def cmd_fix_plan
      parser = parse_options
      args = parser.parse(@argv)
      a = static_scan(args)
      path = @options[:out_file] || "leakscan-fix-plan.md"
      Reporter.fix_plan(a, path)
      @out.puts "wrote #{path} (#{a.findings.size} items)"
      a.findings.empty? ? EXIT_OK : EXIT_FINDINGS
    end

    def load_workload
      path = @options[:workload]
      raise ArgumentError, "--workload PATH is required" if path.nil?
      require File.expand_path(path)
      const = ENV["LEAKSCAN_WORKLOAD"] ||
              Object.const_get(:LeakScanWorkload) rescue nil
      workload = const || LeakScan.workload
      raise ArgumentError, "no workload: define LeakScanWorkload or LeakScan.workload=" if workload.nil?
      workload
    end

    # `bench` wants to compare the vulnerable workload against the remediated
    # one when both are available (LeakScan.fixed_workload / LeakScanFixedWorkload).
    def load_fixed_workload
      return nil if @options[:workload].nil?
      return nil unless ENV["LEAKSCAN_FIXED_WORKLOAD"]
      require File.expand_path(ENV["LEAKSCAN_FIXED_WORKLOAD"])
      Object.const_get(:LeakScanFixedWorkload) rescue LeakScan.fixed_workload
    end

    def require_app
      return unless @options[:require_path]
      require File.expand_path(@options[:require_path])
    end

    def models
      @options[:models] || config.server_models.map(&:to_sym)
    end

    def cmd_stress
      parser = parse_options
      parser.parse(@argv)
      require_app
      workload = load_workload
      results = run_models(workload)
      text = results.map(&:to_s).join("\n\n")
      payload = Reporter.json(runtime: results.first, meta: { command: "stress" }) if results.size == 1
      emit(text, payload)
      failed = results.any? { |r| r.critical_leaks.any? { |v| v.severity.to_s == @options[:fail_on] } }
      failed || results.any? { |r| !r.violations.empty? } ? EXIT_FINDINGS : EXIT_OK
    end

    def run_models(workload)
      models.map do |model|
        # :job_workers has no ambient request, so it gets the job workload if
        # one was provided.
        wl = model == :job_workers ? (LeakScan.job_workload || workload) : workload
        Runtime::Harness.new(
          wl,
          model: model,
          concurrency: @options[:concurrency] || config.concurrency,
          iterations: @options[:iterations] || config.iterations
        ).run
      end
    end

    def cmd_audit
      parser = parse_options
      args = parser.parse(@argv)
      require_app
      a = static_scan(args)

      workload = load_workload
      instrumenter = Runtime::Instrumenter.new
      instrumenter.instrument(a.findings)

      results = run_models(workload)
      runtime = combine(results)
      rows = Reconciler.call(a.findings, runtime, skipped: instrumenter.skipped)

      text = []
      text << Reporter.summary(static: a, runtime: runtime, reconciliations: rows,
                               model: models.join(","))
      text << ""
      text << "-- instrumentation coverage ----------------------------------"
      text << "  guarded: #{instrumenter.guarded.size}, skipped: #{instrumenter.skipped.size}"
      instrumenter.skipped.each do |s|
        text << "  SKIP #{s[:rule]} #{s[:name]}: #{s[:reason]}"
      end
      text << ""
      text << "-- per-model --------------------------------------------------"
      results.each { |r| text << "  #{r.model}: #{r.requests} req, " \
                             "hook=#{r.leaks.size}, oracle=#{r.violations.size}, " \
                             "errors=#{r.errors.size}, #{r.rps.round(0)} rps" }

      payload = Reporter.json(static: a, runtime: runtime, reconciliations: rows,
                              meta: { command: "audit", models: models.map(&:to_s) })
      emit(text.join("\n"), payload)

      critical = a.findings.any? { |f| f.severity_rank <= fail_on_rank }
      confirmed = rows.any? { |r| [:confirmed, :oracle_confirmed].include?(r[:status]) }
      runtime_hit = runtime.critical_leaks.any?
      critical || confirmed || runtime_hit ? EXIT_FINDINGS : EXIT_OK
    end

    # Merge several model runs into one report; the union is what matters.
    def combine(results)
      events = results.flat_map(&:events).uniq { |e| e.dedup_key }
      violations = results.flat_map(&:violations)
      Runtime::Harness::Result.new(
        model: results.map { |r| r.model.to_s }.join("+").to_sym,
        requests: results.sum(&:requests),
        duration: results.sum(&:duration),
        events: events,
        errors: results.flat_map(&:errors),
        stats: results.map(&:stats).inject(Hash.new(0)) { |h, s| h.merge(s) { |_k, a, b| a + b } },
        violations: violations
      )
    end

    def cmd_bench
      parser = parse_options
      parser.parse(@argv)
      require_relative "perf"
      if @options[:workload]
        require_app
        workload = load_workload
        fixed = load_fixed_workload
        bench = Perf.compare(workload, fixed_workload: fixed)
      else
        # No app workload given: measure the library's own cost with a
        # controlled pair of workloads, which is what most operators want.
        require_relative "bench_workloads"
        bench = Perf.compare(
          BenchWorkloads.leaky_workload,
          fixed_workload: BenchWorkloads.fixed_workload,
          ops: @options[:iterations] ? @options[:iterations] * 10_000 : Perf::DEFAULT_OPS
        )
      end
      @out.puts bench.report
      bench.regressed? ? EXIT_FINDINGS : EXIT_OK
    end

    def cmd_verify
      require_relative "selftest"
      ok = SelfTest.run(@out)
      ok ? EXIT_OK : EXIT_FINDINGS
    end

    def usage
      @out.puts <<~USAGE
        leakscan #{LeakScan::VERSION} - request context leak detection for Ruby

        commands:
          scan [paths]        static analysis of class/thread-level request state
          stress              run the load test workload under server models
          audit [paths]       scan + instrument + stress + reconcile
          fix-plan [paths]    write a markdown remediation checklist
          bench               measure detector overhead vs baseline
          verify              run the built-in self test
      USAGE
      EXIT_OK
    end
  end
end
