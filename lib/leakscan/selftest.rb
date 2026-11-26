# frozen_string_literal: true

require "rbconfig"
require "open3"

module LeakScan
  # `leakscan verify`: runs the acceptance suite. Kept inside the tool so an
  # operator can confirm a checkout behaves, without knowing the test layout.
  module SelfTest
    ACCEPTANCE = %w[
      test/test_context.rb
      test/test_static_analyzer.rb
      test/test_runtime_probe.rb
      test/test_harness.rb
      test/test_reconciliation.rb
      test/test_cli.rb
      test/test_demo_end_to_end.rb
    ].freeze

    module_function

    def run(out = $stdout)
      root = File.expand_path("../..", __dir__)
      missing = ACCEPTANCE.reject { |f| File.file?(File.join(root, f)) }
      unless missing.empty?
        out.puts "self test files missing: #{missing.join(', ')}"
        return false
      end

      out.puts "running leakscan self test (#{ACCEPTANCE.size} files)"
      failures = []
      ACCEPTANCE.each do |file|
        cmd = [RbConfig.ruby, "-Ilib", "-Itest", File.join(root, file)]
        stdout, stderr, status = Open3.capture3(*cmd, chdir: root)
        summary = stdout.lines.grep(/runs, .*assertions/).last.to_s.strip
        if status.success?
          out.puts "  ok   #{file}  #{summary}"
        else
          failures << file
          out.puts "  FAIL #{file}"
          out.puts (stdout + stderr).lines.reject { |l| l.strip.empty? }.first(30).map { |l| "       #{l}" }.join
        end
      end
      out.puts(failures.empty? ? "self test passed" : "self test FAILED: #{failures.join(', ')}")
      failures.empty?
    end
  end
end
