# frozen_string_literal: true

require_relative "test_helper"
require "leakscan/static/analyzer"
require "leakscan/reporter"
require "json"

# Static analysis is judged on two things, and the second matters as much as
# the first:
#
#   recall     every planted defect is found, at the right severity;
#   precision  legitimate class-level config and per-instance state are not
#              reported -- otherwise nobody reads the report after week one.
class TestStaticAnalyzer < Minitest::Test
  def analyze(*paths)
    a = LeakScan::Static::Analyzer.new(min_severity: :low)
    a.analyze_files(paths.map { |p| LeakScanTest.path(p) })
    a
  end

  def sinks(a)
    a.findings.map { |f| f.sink.to_s }
  end

  def finding_for(a, substring)
    a.findings.find { |f| f.sink.to_s.include?(substring) }
  end

  # -- recall ---------------------------------------------------------------

  def test_detects_class_variable_holding_request_data_at_critical
    a = analyze("leaks/cvars.rb")
    f = finding_for(a, "last_patient")
    refute_nil f
    assert_equal :critical, f.severity
    assert_equal :LS003, f.rule
    assert f.request_derived?
  end

  def test_detects_class_variable_cache
    a = analyze("leaks/cvars.rb")
    f = finding_for(a, "record_cache")
    refute_nil f
    assert_includes %i[critical high medium], f.severity
    assert_equal :LS003, f.rule
  end

  def test_detects_thread_local_at_high
    a = analyze("leaks/threads.rb")
    f = finding_for(a, "Thread.current[:current_user]")
    refute_nil f
    assert_equal :LS001, f.rule
    assert_equal :high, f.severity
  end

  def test_detects_thread_variables_at_critical
    a = analyze("leaks/threads.rb")
    %w[actor_id tenant].each do |key|
      f = finding_for(a, "thread_variable(:#{key})") ||
          finding_for(a, "thread_variable_set(:#{key})")
      refute_nil f, "expected a finding for #{key}"
      assert_equal :LS002, f.rule
      assert_equal :critical, f.severity
    end
  end

  def test_detects_thread_instance_variable
    a = analyze("leaks/threads.rb")
    f = finding_for(a, "@req")
    refute_nil f
    assert_equal :LS002, f.rule
  end

  def test_detects_class_accessors_and_request_stores
    a = analyze("leaks/singletons.rb")
    assert_equal :LS006, finding_for(a, "current_user").rule
    assert_equal :LS006, finding_for(a, "current_tenant").rule
    assert_equal :LS007, finding_for(a, "RequestStore").rule
    assert_equal :LS007, finding_for(a, "Fiber[]").rule
  end

  def test_a_write_and_its_reads_become_one_finding_per_sink
    a = analyze("leaks/cvars.rb")
    last_patient_findings = a.findings.select { |f| f.sink.to_s.include?("last_patient") }
    assert_equal 1, last_patient_findings.size,
                 "one finding per shared slot, not one per line"
    assert_operator last_patient_findings.first.evidence.size, :>=, 2
  end

  # -- precision ------------------------------------------------------------

  def test_frozen_config_is_not_reported
    a = analyze("legit/config.rb")
    assert_empty a.findings.select { |f| %w[ICD10 LABELS RATES].include?(f.sink.to_s) }
    assert_operator a.exempt_notes.size, :>=, 2
  end

  def test_service_object_constant_is_not_reported
    a = analyze("legit/config.rb")
    refute_includes sinks(a), "REPO"
  end

  def test_load_time_dictionary_is_at_most_low
    a = analyze("legit/config.rb")
    f = finding_for(a, "LOOKUP")
    if f
      assert_equal :low, f.severity,
                   "a dictionary filled at boot from constants is not a request leak"
    end
  end

  def test_per_instance_state_is_not_reported
    a = analyze("legit/instance_state.rb")
    assert_empty a.findings
  end

  def test_bare_class_variable_assignment_of_non_request_data_is_not_critical
    a = LeakScan::Static::Analyzer.new(min_severity: :low)
    a.analyze_file("inline.rb", <<~RUBY)
      class Counter
        @@count = 0
        def self.bump; @@count += 1; end
      end
    RUBY
    f = finding_for(a, "count")
    assert(f.nil? || f.severity_rank > 0)
  end

  def test_taint_flows_through_locals_and_ivars
    a = LeakScan::Static::Analyzer.new(min_severity: :low)
    a.analyze_file("inline.rb", <<~RUBY)
      class C
        def initialize(env); @user = authenticate(env); end
        def show
          pat = Patient.find(@user.patient_id)
          Thread.current[:p] = pat.medical_record
        end
      end
    RUBY
    f = finding_for(a, "Thread.current[:p]")
    refute_nil f
    assert f.request_derived?, "taint must flow ivar -> local -> thread slot"
  end

  # -- mechanics ------------------------------------------------------------

  def test_allow_comment_suppresses_a_finding
    a = LeakScan::Static::Analyzer.new(min_severity: :low)
    a.analyze_file("allowed.rb", <<~RUBY)
      class C
        @@cache = {}   # leakscan:allow
        def self.put(k, v); @@cache[k] = v; end
      end
    RUBY
    assert_empty a.findings
  end

  def test_allow_file_directive
    a = LeakScan::Static::Analyzer.new(min_severity: :low)
    a.analyze_file("allowed.rb", <<~RUBY)
      # leakscan:allow-file
      class C
        @@cache = {}
        def self.put(k, v); @@cache[k] = current_user; end
      end
    RUBY
    assert_empty a.findings
  end

  def test_unparseable_file_is_reported_not_silently_skipped
    a = LeakScan::Static::Analyzer.new(min_severity: :low)
    a.analyze_file("broken.rb", "class Foo\n  def bar(\nend\n")
    f = a.all_findings.find { |x| x.rule == :LS010 }
    refute_nil f
  end

  def test_min_severity_filters
    quiet = LeakScan::Static::Analyzer.new(min_severity: :critical)
    quiet.analyze_files([LeakScanTest.path("leaks/threads.rb")])
    assert quiet.findings.all? { |f| f.severity == :critical }

    loud = LeakScan::Static::Analyzer.new(min_severity: :low)
    loud.analyze_files([LeakScanTest.path("leaks/threads.rb")])
    assert_operator loud.findings.size, :>, quiet.findings.size
  end

  def test_findings_serialize_to_json_and_sarif
    a = analyze("leaks/cvars.rb")
    json = LeakScan::Reporter.json(static: a)
    parsed = JSON.parse(json)
    assert_equal a.findings.size, parsed["static"]["findings"].size
    sarif = JSON.parse(LeakScan::Reporter.sarif(a))
    assert_equal "2.1.0", sarif["version"]
    assert_operator sarif["runs"][0]["results"].size, :>=, 1
    assert sarif["runs"][0]["results"].all? { |r| r["ruleId"].start_with?("LS") }
  end

  def test_fingerprint_is_stable_across_runs
    a1 = analyze("leaks/cvars.rb")
    a2 = analyze("leaks/cvars.rb")
    assert_equal a1.findings.map(&:fingerprint).sort, a2.findings.map(&:fingerprint).sort
  end
end
