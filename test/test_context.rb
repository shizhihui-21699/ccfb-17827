# frozen_string_literal: true

require_relative "test_helper"

# The Context primitive is the remediation the whole tool recommends, so its
# semantics are tested against every server model the incident involves.
class TestContext < Minitest::Test
  C = LeakScan::Context

  def req(id, user)
    C::Request.new(id: id, data: { current_user: user })
  end

  def test_fiber_local_is_per_fiber_in_child_fibers
    got = nil
    C.with(req("a", "alice")) do
      got = Fiber.new { C[:current_user] }.resume
    end
    assert_equal "alice", got, "a child fiber must inherit its creator's request"
  end

  # A fiber server creates its workers once and reuses them. Workers must
  # inherit nothing from boot; each request pushes its own context.
  def test_interleaved_worker_fibers_do_not_bleed
    f1 = f2 = nil
    C.with(req("boot", "boot")) do
      f1 = Fiber.new do
        C.with(req("1", "u1")) do
          Fiber.yield
          C[:current_user]
        end
      end
      f2 = Fiber.new do
        C.with(req("2", "u2")) do
          Fiber.yield
          C[:current_user]
        end
      end
    end
    # First resume runs to the Fiber.yield (returns its value, nil); the
    # second resume finishes each request and returns the context read there.
    [f1.resume, f2.resume]
    assert_equal %w[u1 u2], [f1.resume, f2.resume]
  end

  def test_internal_enumerator_fibers_inherit
    seen = C.with(req("e", "enum")) { Enumerator.new { |y| y << C[:current_user] }.next }
    assert_equal "enum", seen,
                 "an Enumerator runs in a C-created fiber that never passes through Fiber#new"
  end

  def test_nested_context_frames_restore_outer
    inner, outer = C.with(req("o", "outer")) do
      i = C.with(req("i", "inner")) { C[:current_user] }
      [i, C[:current_user]]
    end
    assert_equal "inner", inner
    assert_equal "outer", outer
  end

  def test_exception_does_not_leak_context
    assert_raises(RuntimeError) do
      C.with(req("x", "x")) { raise "boom" }
    end
    assert_nil C.current
  end

  def test_thread_inherits_creator_context
    seen = C.with(req("t", "thread-user")) { Thread.new { C[:current_user] }.value }
    assert_equal "thread-user", seen
  end

  def test_pooled_worker_fiber_is_clean_per_request
    worker = Fiber.new do
      loop do
        job = Fiber.yield(:ready)
        break if job == :stop
        Fiber.yield(C.with(job) { [C[:current_user], C.context_id] })
      end
    end
    worker.resume
    r1 = worker.resume(req("P1", "p1"))
    worker.resume
    r2 = worker.resume(req("P2", "p2"))
    worker.resume(:stop)
    assert_equal ["p1", "P1"], r1
    assert_equal ["p2", "P2"], r2
    assert_nil C.current, "the caller's stack must be restored after a pool fiber runs"
  end

  def test_no_context_returns_nil_not_error
    assert_nil C.current
    assert_nil C[:anything]
    assert_raises(C::MissingContextError) { C.require!(:anything) }
  end

  def test_require_raises_for_missing_key
    C.with(req("k", "me")) do
      assert_equal "me", C.require!(:current_user)
      assert_raises(C::MissingContextError) { C.require!(:current_patient) }
    end
  end

  def test_with_nil_is_a_noop
    C.with(nil) { assert_nil C.current }
    assert_nil C.current
  end

  def test_many_threads_and_fibers_never_cross
    mismatches = []
    C.with(req("root", "root")) do
      threads = 4.times.map do |t|
        Thread.new do
          20.times do |i|
            label = "t#{t}-#{i}"
            C.with(req(label, label)) do
              Fiber.new { Fiber.yield; C[:current_user] }.resume
              got = Fiber.new { C[:current_user] }.resume
              mismatches << [got, label] unless got == label
            end
          end
        end
      end
      threads.each(&:join)
    end
    assert_empty mismatches
  end

  def test_job_capture_copies_data
    job = C.with(req("j", "josé")) { C::Job.capture }
    assert_equal "josé", job[:current_user]
    assert_equal "job-of-j", job.label
    assert_nil C.current
  end

  def test_context_does_not_accumulate_after_many_requests
    2_000.times { |i| C.with(req("r#{i}", "u")) { } }
    assert_nil C.current, "the request boundary must restore 'no context'"
  end

  def test_fiber_context_survives_gc
    f = nil
    C.with(req("g", "gc")) { f = Fiber.new { C[:current_user] } }
    GC.start
    assert_equal "gc", f.resume
  end

  # Per-fiber state is stored on the Fiber object, so an abandoned fiber (never
  # resumed) is collected normally -- no side table keeps it alive.
  def test_abandoned_fibers_are_collectable
    before = ObjectSpace.each_object(Fiber).count
    3_000.times { Fiber.new { 1 } }
    GC.start
    GC.start
    after = ObjectSpace.each_object(Fiber).count
    assert_operator after - before, :<, 500, "abandoned fibers must not be retained"
  end

  # Documented contract for a fiber created outside any request.
  def test_fiber_created_outside_a_request_sees_no_context
    f = Fiber.new { C[:current_user] }
    assert_nil f.resume
  end

  # Regression: the bound-method cache must never pair one thread with another
  # thread's accessors. That would silently read the wrong thread's variables.
  def test_concurrent_threads_never_cross_context
    errors = 0
    lock = Mutex.new
    threads = 6.times.map do |ti|
      Thread.new do
        3_000.times do
          C.with(req("t#{ti}", ti)) do
            lock.synchronize { errors += 1 } unless C[:current_user] == ti
          end
        end
      end
    end
    threads.each(&:join)
    assert_equal 0, errors
  end

  def test_middleware_wraps_each_call
    seen = []
    app = lambda do |env|
      seen << C[:current_user]
      env
    end
    mw = C::Middleware.new(app, builder: lambda { |env, _label|
      C::Request.new(data: { current_user: env[:user] })
    })
    mw.call(user: "a")
    mw.call(user: "b")
    assert_equal %w[a b], seen
    assert_nil C.current
  end
end
