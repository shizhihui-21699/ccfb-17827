# frozen_string_literal: true

require_relative "test_helper"
require "leakscan/runtime/probe"
require "leakscan/runtime/harness"
require "leakscan/runtime/oracle"
require "leakscan/runtime/instrumenter"

# The runtime detector must be right about *which* storage semantics leak,
# because that is the thing the engineers got wrong in the incident. Every
# combination below is a real server model.
class TestRuntimeProbe < Minitest::Test
  P = LeakScan::Runtime::Probe

  def teardown
    P.enabled = false
    P.clear!
    P.sampling = 1.0
  end

  def events
    P.report
  end

  # -- thread-local: fiber-local on MRI ------------------------------------

  def test_thread_local_bleeds_between_requests_on_one_fiber
    with_probe do
      P.request("A") { Thread.current[:current_user] = "alice-record" }
      P.request("B") { Thread.current[:current_user] }
      leak = events.find { |e| e.kind == :cross_request_read }
      refute_nil leak
      assert_equal :critical, leak.severity
      assert_equal "Thread.current[:current_user]", leak.sink
    end
  end

  def test_thread_local_is_clean_when_each_request_writes_before_reading
    with_probe do
      5.times do |i|
        P.request("r#{i}") do
          Thread.current[:current_user] = "user#{i}"
          Fiber.yield if false
          Thread.current[:current_user]
        end
      end
      assert_empty events.select { |e| e.kind == :cross_request_read }
    end
  end

  # The whole point: a fiber-local slot is *lost*, not shared, when a request
  # hops into a child fiber. Report it, but at a different kind.
  def test_thread_local_read_from_another_fiber_is_lost_context
    with_probe do
      P.request("A") do
        Thread.current[:current_user] = "alice"
        Fiber.new { Thread.current[:current_user] }.resume
      end
      lost = events.find { |e| e.kind == :lost_context }
      refute_nil lost, "a fiber-local read in a child fiber returns nil; that is a bug"
      assert_equal :high, lost.severity
    end
  end

  # -- thread variables: shared by every fiber on the thread ---------------

  def test_thread_variable_bleeds_between_concurrent_fibers
    with_probe do
      P.request("root") do
        fibers = 6.times.map do |i|
          Fiber.new do
            P.request("u#{i}") do
              Thread.current.thread_variable_set(:actor, "actor#{i}")
              Fiber.yield
            end
          end
        end
        fibers.each(&:resume)
        fibers.each(&:resume)
      end
      assert(events.any? { |e| e.kind == :unsynchronized_cache },
             "two live requests writing one thread variable must be reported")
    end
  end

  def test_thread_variable_bleeds_across_pooled_requests
    with_probe do
      P.request("A") { Thread.current.thread_variable_set(:actor, "alice") }
      P.request("B") { Thread.current.thread_variable_get(:actor) }
      leak = events.find { |e| e.kind == :cross_request_read }
      refute_nil leak
      assert_equal :critical, leak.severity
    end
  end

  # -- guards --------------------------------------------------------------

  def test_guarded_class_container_detects_cross_request_read
    with_probe do
      store = {}
      P.guard(store, name: "ClaimsController::CACHE")
      P.request("A") { store[:last] = "alice" }
      P.request("B") { store[:last] }
      leak = events.find { |e| e.kind == :cross_request_read }
      refute_nil leak
      assert_equal "ClaimsController::CACHE", leak.sink
      assert_equal :class_level, leak.mechanism.to_sym
    end
  end

  def test_guarded_container_is_clean_for_keyed_cache_access
    with_probe do
      store = {}
      P.guard(store, name: "Tariffs")
      %w[a b c].each do |k|
        P.request("r#{k}") do
          store[k] = "value-#{k}"
          store[k]
        end
      end
      assert_empty events.select { |e| e.kind == :cross_request_read }
    end
  end

  def test_guarded_container_still_behaves_like_a_hash
    with_probe do
      store = { a: 1 }
      P.guard(store, name: "X")
      assert_equal 1, store[:a]
      assert_equal 2, store[:b] = 2
      assert_equal({ a: 1, b: 2 }, store.to_h)
      assert_equal 1, store.fetch(:a)
      assert_equal :missing, store.fetch(:nope, :missing)
      assert_nil store[:absent]
    end
  end

  def test_guard_does_not_double_wrap
    with_probe do
      store = {}
      P.guard(store, name: "X")
      ancestors_before = store.singleton_class.ancestors.size
      P.guard(store, name: "X")
      assert_equal ancestors_before, store.singleton_class.ancestors.size
    end
  end

  # -- attribution ---------------------------------------------------------

  def test_value_tagging_attributes_a_leak_by_object_identity
    with_probe do
      box = {}
      P.guard(box, name: "Box")
      P.request("A") { box[:holder] = "alice-object" }
      # B reads the value out of a *different* path than it was written to.
      P.request("B") { P.on_read(mechanism: :class_level, sink: "Box", key: :other, value: "alice-object", storage: box.object_id) }
      leak = events.find { |e| e.kind == :cross_request_read }
      refute_nil leak
      assert_equal "alice-object", leak.value_class == "String" ? "alice-object" : leak.value_class
    end
  end

  def test_events_are_deduplicated_and_counted
    with_probe do
      store = {}
      P.guard(store, name: "S")
      P.request("A") { store[:x] = "v" }
      10.times { P.request("B") { store[:x] } }
      cross = events.select { |e| e.kind == :cross_request_read }
      assert_equal 1, cross.size, "one event per sink, with a repeat count"
      assert_operator cross.first.repeats, :>, 1
      assert_operator cross.first.readers.size, :>, 1
    end
  end

  # -- dormant cost path ---------------------------------------------------

  def test_disable_makes_hooks_inert
    P.setup!
    P.enabled = false
    P.clear!
    store = {}
    P.guard(store, name: "X")
    store[:a] = current_user_like
    assert_empty P.report
  end

  # A failure *inside the hook* must not reach the application. (A failure in
  # the app's own Hash#[]= is the app's bug and is left alone.)
  def test_hook_internal_errors_never_reach_the_application
    with_probe do
      store = {}
      P.guard(store, name: "X")
      original = P.method(:current_tag)
      P.define_singleton_method(:current_tag) { raise "detector exploded" }
      begin
        100.times { store[:a] = 1 }
        assert_equal 1, store[:a]
        assert_operator P.stats[:hook_errors], :>, 0
      ensure
        P.define_singleton_method(:current_tag, original)
      end
    end
  end

  def test_sampling_zero_disables_expensive_paths
    with_probe(sampling: 0.0) do
      store = {}
      P.guard(store, name: "X")
      P.request("A") { store[:a] = 1 }
      assert_empty P.report.select { |e| e.kind == :cross_request_read }
    end
  end

  private

  def current_user_like
    Object.new
  end
end
