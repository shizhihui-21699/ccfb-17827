# frozen_string_literal: true

require_relative "test_helper"
require "leakscan/static/analyzer"
require "leakscan/runtime/probe"
require "leakscan/runtime/instrumenter"
require "leakscan/runtime/harness"
require "json"
require "shellwords"
require "rbconfig"

# The end-to-end acceptance test: the same claims portal, in its vulnerable and
# fixed forms, driven through every server model. This is the test that says
# the tool actually solves the reported incident rather than merely parsing.
class TestDemoEndToEnd < Minitest::Test
  ROOT = LeakScanTest::REPO_ROOT

  def run_demo(kind, model, concurrency: 8, iterations: 4)
    script = <<~RUBY
      $LOAD_PATH.unshift #{File.join(ROOT, "lib").inspect}
      require "leakscan"
      require "leakscan/runtime/probe"
      require "leakscan/runtime/harness"
      require #{File.join(ROOT, "demo", kind, "workloads.rb").inspect}
      r = LeakScan::Runtime::Harness.new(ClaimPortal::Workloads.claims_detail,
              model: #{model.inspect}, concurrency: #{concurrency}, iterations: #{iterations}).run
      require "json"
      puts JSON.generate(leaks: r.leaks.size, violations: r.violations.size, errors: r.errors.size)
    RUBY
    out = `#{RbConfig.ruby} -e #{Shellwords.escape(script)}`
    JSON.parse(out)
  end

  def test_vulnerable_app_fails_the_fiber_model
    result = run_demo("claim_portal", :fibers_1_thread)
    assert_operator result["leaks"] + result["violations"], :>, 0,
                    "the vulnerable app must be caught under a fiber server"
    assert_equal 0, result["errors"]
  end

  def test_vulnerable_app_is_clean_under_thread_per_request_for_this_defect
    result = run_demo("claim_portal", :threads)
    assert_equal 0, result["leaks"]
    assert_equal 0, result["violations"]
  end

  def test_fixed_app_is_clean_in_every_model
    %i[fibers_1_thread threads pooled_threads pooled_fibers].each do |model|
      result = run_demo("claim_portal_fixed", model)
      assert_equal 0, result["leaks"], "#{model}: hook leak in the fixed app"
      assert_equal 0, result["violations"], "#{model}: oracle violation in the fixed app"
      assert_equal 0, result["errors"], "#{model}: workload errors"
    end
  end

  def test_static_scan_finds_the_incident_in_the_vulnerable_app
    a = LeakScan::Static::Analyzer.new(min_severity: :high)
    a.analyze_files(Dir[File.join(ROOT, "demo/claim_portal/app/**/*.rb")])
    rules = a.findings.map(&:rule)
    assert_includes rules, :LS003
    assert_includes rules, :LS002
    assert_includes rules, :LS001
    assert(a.findings.any? { |f| f.request_derived? })
  end

  def test_static_scan_is_clean_on_the_fixed_app
    a = LeakScan::Static::Analyzer.new(min_severity: :low)
    a.analyze_files(Dir[File.join(ROOT, "demo/claim_portal_fixed/app/**/*.rb")])
    assert_empty a.findings
    assert_operator a.exempt_notes.size, :>, 0,
                    "the fixed app's legitimate caches must be classified, not silently passed"
  end
end
