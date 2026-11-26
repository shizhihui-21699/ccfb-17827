# frozen_string_literal: true

require_relative "test_helper"
require "leakscan/static/analyzer"
require "leakscan/runtime/probe"
require "leakscan/runtime/instrumenter"
require "leakscan/runtime/harness"
require "leakscan/reconciler"
require "leakscan/perf"
require "tmpdir"

# The instrumenter and reconciler are what turn two partial detectors into one
# report, so their contract is tested against a real, loaded application.
class TestInstrumenter < Minitest::Test
  P = LeakScan::Runtime::Probe

  def teardown
    P.enabled = false
    P.clear!
  end

  # A throwaway app module, defined fresh per test so guards do not leak
  # between tests.
  def build_app
    mod = Module.new do
      const_set(:CACHE, {})
      const_set(:CONFIG, { "rate" => 1.0 }.freeze)
      class_variable_set(:@@last, nil)
      class_variable_set(:@@log, [])

      def self.put(k, v); const_get(:CACHE)[k] = v; end
      def self.get(k); const_get(:CACHE)[k]; end

      def self.remember(p); class_variable_set(:@@last, p); end
      def self.last; class_variable_get(:@@last); end
    end
    mod
  end

  def findings_for(source)
    a = LeakScan::Static::Analyzer.new(min_severity: :low)
    a.analyze_file("inline.rb", source)
    a.findings
  end

  def test_guards_a_mutable_constant_from_a_finding
    app = build_app
    Object.const_set(:InstrumenterTestApp, app)
    findings = findings_for(<<~RUBY)
      class InstrumenterTestApp
        CACHE = {}
        def self.put(k, v); CACHE[k] = v; end
      end
    RUBY
    inst = LeakScan::Runtime::Instrumenter.new
    inst.instrument(findings)
    assert(inst.guarded.any? { |g| g[:name].include?("CACHE") })
  ensure
    Object.send(:remove_const, :InstrumenterTestApp) if Object.const_defined?(:InstrumenterTestApp)
  end

  def test_frozen_config_is_not_guarded
    app = build_app
    Object.const_set(:InstrumenterTestApp2, app)
    findings = findings_for(<<~RUBY)
      class InstrumenterTestApp2
        CONFIG = { "rate" => 1.0 }.freeze
      end
    RUBY
    inst = LeakScan::Runtime::Instrumenter.new
    inst.instrument(findings)
    refute(inst.guarded.any? { |g| g[:name].include?("CONFIG") })
  ensure
    Object.send(:remove_const, :InstrumenterTestApp2) if Object.const_defined?(:InstrumenterTestApp2)
  end

  def test_unguardable_sink_is_reported_not_silently_dropped
    Object.const_set(:InstrumenterTestApp3, build_app)
    findings = findings_for(<<~RUBY)
      class InstrumenterTestApp3
        @@last = nil
        def self.remember(p); @@last = p; end
      end
    RUBY
    inst = LeakScan::Runtime::Instrumenter.new
    inst.instrument(findings)
    assert(inst.skipped.any? { |s| s[:name].include?("last") },
           "a nil class variable cannot be wrapped; that gap must be visible")
  ensure
    Object.send(:remove_const, :InstrumenterTestApp3) if Object.const_defined?(:InstrumenterTestApp3)
  end
end

class TestReconciler < Minitest::Test
  def finding(sink, taint: true, severity: :critical)
    LeakScan::Static::Finding.new(
      rule: :LS003, severity: severity, file: "a.rb", line: 1, column: 0,
      scope: "C", sink: sink, message: "m", detail: "d", fix: "f", taint: taint
    )
  end

  def event(sink, kind: :cross_request_read, writer: "r1", reader: "r2")
    LeakScan::Runtime::LeakEvent.new(
      kind: kind, sink: sink, mechanism: "class_level",
      writer: writer, reader: reader
    )
  end

  def result(events: [], violations: [])
    LeakScan::Runtime::Harness::Result.new(
      model: :test, requests: 1, duration: 1.0,
      events: events, errors: [], stats: {}, violations: violations
    )
  end

  def test_confirmed_when_both_detectors_agree
    rows = LeakScan::Reconciler.call([finding("CACHE")], result(events: [event("CACHE")]))
    row = rows.find { |r| r[:sink].include?("CACHE") }
    assert_equal :confirmed, row[:status]
  end

  def test_static_only_when_runtime_never_proved_it
    rows = LeakScan::Reconciler.call([finding("CACHE")], result)
    row = rows.first
    assert_equal :static_unproven, row[:status]
    assert_match(/add a workload/, row[:note])
  end

  def test_runtime_only_when_static_missed_it
    rows = LeakScan::Reconciler.call([], result(events: [event("dynamic_thing")]))
    assert_equal :runtime_only, rows.first[:status]
  end

  def test_names_are_normalised_across_detectors
    rows = LeakScan::Reconciler.call(
      [finding("Thread#thread_variable_set(:actor)")],
      result(events: [event("Thread#thread_variable(:actor)")])
    )
    matching = rows.select { |r| r[:sink].include?("thread_variable") }
    assert_equal 1, matching.size
    assert_equal :confirmed, matching.first[:status]
  end

  def test_oracle_violations_appear_as_their_own_row
    violation = LeakScan::Runtime::Oracle::Violation.new(
      kind: :wrong_identity, field: :patient_name, expected: "P1", actual: "P2", request: "r1"
    )
    rows = LeakScan::Reconciler.call([], result(violations: [violation]))
    assert(rows.any? { |r| r[:sink].include?("patient_name") })
  end

  def test_unhookable_sink_is_linked_to_oracle_violation
    violation = LeakScan::Runtime::Oracle::Violation.new(
      kind: :wrong_identity, field: :patient_name, expected: "P1", actual: "P2", request: "r1"
    )
    rows = LeakScan::Reconciler.call(
      [finding("@@last_patient")],
      result(violations: [violation]),
      skipped: [{ name: "C::@@last_patient", reason: "nil" }]
    )
    row = rows.find { |r| r[:sink].include?("last_patient") }
    assert_equal :oracle_confirmed, row[:status]
  end
end

# The perf gate is part of the deliverable: a detector that is too expensive
# gets turned off, and then the bug comes back.
class TestPerf < Minitest::Test
  def bench_with(baseline:, context: nil, audit:)
    b = LeakScan::Perf::Bench.new
    b.add("baseline", baseline)
    b.add("context", context) if context
    b.add("audit", audit)
    b
  end

  def test_identical_cost_is_not_a_regression
    b = bench_with(baseline: 1000, context: 1000, audit: 5000)
    refute b.regressed?
    assert_in_delta 0.0, b.overhead("context"), 0.01
  end

  def test_context_overhead_above_noise_is_a_regression
    b = bench_with(baseline: 1000, context: 2000, audit: 5000)
    assert b.regressed?
    assert_operator b.overhead("context"), :>, 50
  end

  def test_small_context_overhead_is_within_noise
    b = bench_with(baseline: 1000, context: 1030, audit: 5000)
    refute b.regressed?
  end

  def test_ratio_reports_audit_slowdown
    b = bench_with(baseline: 1000, audit: 4000)
    assert_in_delta 4.0, b.ratio("audit"), 0.01
  end

  def test_report_renders_all_sections
    b = bench_with(baseline: 1000, context: 1000, audit: 4000)
    report = b.report
    assert_match(/fix cost/, report)
    assert_match(/audit cost/, report)
    assert_match(/baseline/, report)
  end

  def test_to_h_is_serialisable
    b = bench_with(baseline: 1000, context: 1050, audit: 4000)
    h = b.to_h
    assert_includes h.keys, :regressed
    assert_includes h.keys, :audit_slowdown_x
  end
end
