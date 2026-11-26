# frozen_string_literal: true

require_relative "test_helper"
require "leakscan/cli"
require "leakscan/reporter"
require "tmpdir"
require "json"

# CLI behaviour is mostly about exit codes and report shape: a CI gate that
# cannot tell "found a leak" from "tool crashed" is useless.
class TestCLI < Minitest::Test
  def run_cli(*args)
    out = StringIO.new
    err = StringIO.new
    code = LeakScan::CLI.new(args, out: out, err: err).run
    [code, out.string, err.string]
  end

  def test_scan_exits_nonzero_on_critical_findings
    code, out, = run_cli("scan", LeakScanTest.path("leaks"), "--min-severity", "critical")
    assert_equal LeakScan::CLI::EXIT_FINDINGS, code
    assert_match(/CRITICAL/, out)
  end

  def test_scan_exits_zero_on_clean_fixtures
    code, out, = run_cli("scan", LeakScanTest.path("legit/config.rb"))
    assert_equal LeakScan::CLI::EXIT_OK, code
    assert_match(/findings: 0/, out)
  end

  def test_fail_on_controls_the_gate
    code, = run_cli("scan", LeakScanTest.path("leaks/threads.rb"),
                    "--min-severity", "high", "--fail-on", "critical")
    # threads.rb has critical findings, so this still fails
    assert_equal LeakScan::CLI::EXIT_FINDINGS, code
  end

  def test_json_output_is_valid_and_complete
    code, out, = run_cli("scan", LeakScanTest.path("leaks"), "--min-severity", "low",
                         "--format", "json")
    assert_equal LeakScan::CLI::EXIT_FINDINGS, code
    parsed = JSON.parse(out)
    assert_equal "leakscan", parsed["tool"]["name"]
    refute_empty parsed["static"]["findings"]
    finding = parsed["static"]["findings"].first
    %w[rule severity file line sink request_derived fix fingerprint].each do |k|
      assert_includes finding.keys, k
    end
  end

  def test_sarif_output
    _, out, = run_cli("scan", LeakScanTest.path("leaks"), "--format", "sarif")
    parsed = JSON.parse(out)
    assert_equal "2.1.0", parsed["version"]
    assert_operator parsed["runs"].first["results"].size, :>, 0
  end

  def test_unknown_command_is_a_usage_error
    code, = run_cli("nonsense")
    assert_equal LeakScan::CLI::EXIT_USAGE, code
  end

  def test_help_and_version
    assert_equal LeakScan::CLI::EXIT_OK, run_cli("--help").first
    code, out, = run_cli("--version")
    assert_equal LeakScan::CLI::EXIT_OK, code
    assert_match(/\d+\.\d+\.\d+/, out)
  end

  def test_fix_plan_writes_a_checklist
    Dir.mktmpdir do |dir|
      path = File.join(dir, "plan.md")
      code, = run_cli("fix-plan", LeakScanTest.path("leaks"), "--out", path)
      assert_equal LeakScan::CLI::EXIT_FINDINGS, code
      body = File.read(path)
      assert_match(/# LeakScan remediation plan/, body)
      assert_match(/Fix:/, body)
      assert_match(/LeakScan::Context/, body)
    end
  end

  def test_allowlist_marks_finding_allowed_and_clears_the_gate
    Dir.mktmpdir do |dir|
      cfg = File.join(dir, "leakscan.yml")
      file = LeakScanTest.path("leaks/cvars.rb")
      File.write(cfg, <<~YAML)
        allow:
          - file: "#{file}"
            name: "@@last_patient"
            reason: "test allowlist"
            owner: "team@example.com"
      YAML
      code, _, = run_cli("scan", file, "--config", cfg, "--min-severity", "critical")
      # @@record_cache is still medium, so with --fail-on critical (default),
      # removing the critical one clears the gate.
      assert_equal LeakScan::CLI::EXIT_OK, code
    end
  end
end
