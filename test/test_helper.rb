# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))

require "minitest/autorun"
require "leakscan"
require "leakscan/perf"

module LeakScanTest
  # Included into Minitest::Test below so with_probe is available everywhere.
  REPO_ROOT = File.expand_path("..", __dir__)
  FIXTURES = File.join(__dir__, "fixtures")

  def self.path(rel)
    File.join(FIXTURES, rel)
  end

  # Every test that turns the probe on must turn it off again, or a later test
  # inherits a hook that is fine but noisy.
  def with_probe(enabled: true, sampling: 1.0)
    probe = LeakScan::Runtime::Probe
    previous = probe.enabled
    probe.setup!
    probe.clear!
    probe.sampling = sampling
    probe.enabled = enabled
    yield probe
  ensure
    probe.enabled = false
    probe.clear!
    probe.sampling = 1.0
    probe.enabled = previous
  end
end

Minitest::Test.include(LeakScanTest)
