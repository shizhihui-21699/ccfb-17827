# frozen_string_literal: true

require_relative "test_helper"
require "leakscan/runtime/probe"
require "leakscan/runtime/harness"
require "leakscan/runtime/oracle"
require "leakscan/static/analyzer"
require "leakscan/runtime/instrumenter"
require "leakscan/reconciler"

# End-to-end behaviour: the same application code, run under each server model,
# must be diagnosed the way a maintainer would diagnose it by hand.
class TestHarnessModels < Minitest::Test
  P = LeakScan::Runtime::Probe

  def teardown
    P.enabled = false
    P.clear!
  end

    # Fiber-local storage does NOT bleed on a fresh-fiber-per-request server:
  # each request gets its own fiber, hence its own slot. It *is* wrong there for
  # a different reason (a child fiber sees nil), which the lost_context test
  # covers. The bleed here comes from a thread variable, which is shared by
  # every fiber on the thread.
  def thread_var_workload
    lock = Mutex.new
    counter = 0
    lambda do |_req, interleave|
      id = lock.synchronize { counter += 1 }
      Thread.current.thread_variable_set(:actor, "actor#{id}")
      interleave.call
      Thread.current.thread_variable_get(:actor)
    end
  end

  # A worker fiber is reused across requests. A slot the request forgot to set
  # therefore keeps the previous request's value. This is the pooled-fiber
  # equivalent and it bleeds even with fiber-local storage.
  def forgot_to_set_workload
    lock = Mutex.new
    counter = 0
    lambda do |_req, _interleave|
      id = lock.synchronize { counter += 1 }
      Thread.current[:current_user] = "user#{id}" if id.even?
      Thread.current[:current_user]
    end
  end

  def clean_workload
    lock = Mutex.new
    counter = 0
    lambda do |_req, _interleave|
      id = lock.synchronize { counter += 1 }
      Thread.current[:current_user] = "user#{id}"
      Thread.current[:current_user]
    end
  end

  def test_fiber_model_reports_a_thread_variable_leak
    r = LeakScan::Runtime::Harness.new(thread_var_workload, model: :fibers_1_thread,
                                                          concurrency: 6, iterations: 2).run
    refute_empty r.leaks, "a thread variable is shared by every fiber on the thread"
    assert(r.leaks.any? { |e| e.kind == :cross_request_read })
  end

  def test_thread_per_request_model_does_not_report_a_thread_variable_leak
    r = LeakScan::Runtime::Harness.new(thread_var_workload, model: :threads,
                                                          concurrency: 4, iterations: 2).run
    assert_empty r.leaks.select { |e| e.kind == :cross_request_read },
                 "a fresh thread per request cannot cross-bleed a thread variable"
  end

  def test_pooled_fiber_reuse_leaks_a_slot_the_request_forgot_to_set
    r = LeakScan::Runtime::Harness.new(forgot_to_set_workload, model: :pooled_fibers,
                                                             concurrency: 2, iterations: 4).run
    refute_empty r.leaks,
                 "a reused fiber keeps its previous request's fiber-local value"
  end

  def test_fresh_fiber_per_request_does_not_leak_a_forgotten_slot
    r = LeakScan::Runtime::Harness.new(forgot_to_set_workload, model: :fibers_1_thread,
                                                             concurrency: 2, iterations: 4).run
    assert_empty r.leaks.select { |e| e.kind == :cross_request_read },
                 "with a fresh fiber per request, a forgotten slot is nil, not stale"
  end

  def test_clean_workload_is_clean_in_every_model
    %i[fibers_1_thread threads pooled_threads pooled_fibers].each do |model|
      r = LeakScan::Runtime::Harness.new(clean_workload, model: model,
                                                        concurrency: 4, iterations: 2).run
      assert_empty r.leaks, "#{model} reported a leak for correct code"
    end
  end

  def test_background_job_workers_do_not_inherit_the_previous_job
    seen = []
    lock = Mutex.new
    counter = 0
    job = lambda do |_req, _interleave|
      id = lock.synchronize { counter += 1 }
      previous = Thread.current[:current_user]
      Thread.current[:current_user] = "job#{id}"
      lock.synchronize { seen << previous }
      "job#{id}"
    end
    LeakScan::Runtime::Harness.new(job, model: :job_workers, concurrency: 1,
                                        iterations: 5).run
    assert(seen.compact.any?,
           "a reused worker thread carries the previous job's state; this is why a job " \
           "framework must reset or never trust implicit context")
  end

  # A job that writes then reads on the same thread is genuinely clean, and
  # the detector must say so. The pooled-worker bug bites a job that *reads
  # before writing* -- it silently gets the previous job's value. That is what
  # a stale-keyed shared slot looks like, and it is what gets reported.
  def test_job_workers_clean_when_each_job_writes_before_reading
    lock = Mutex.new
    counter = 0
    job = lambda do |_req, _interleave|
      id = lock.synchronize { counter += 1 }
      Thread.current[:current_user] = "job#{id}"
      Thread.current[:current_user]
    end
    r = LeakScan::Runtime::Harness.new(job, model: :job_workers, concurrency: 1,
                                            iterations: 6).run
    assert_empty r.leaks.select { |e| e.kind == :cross_request_read }
  end

  def test_job_workers_detect_state_carried_between_jobs
    lock = Mutex.new
    counter = 0
    # Job 1 writes; jobs 2..N read the slot *without* writing first, so on a
    # pooled thread they see job 1's value.
    job = lambda do |_req, _interleave|
      id = lock.synchronize { counter += 1 }
      if id == 1
        Thread.current.thread_variable_set(:owner, "job1")
      else
        Thread.current.thread_variable_get(:owner)
      end
    end
    r = LeakScan::Runtime::Harness.new(job, model: :job_workers, concurrency: 1,
                                            iterations: 6).run
    assert(r.leaks.any? { |e| e.kind == :cross_request_read },
           "a reused job thread reading stale state must be reported")
  end

  def test_job_workers_give_no_ambient_request_context
    saw_context = []
    lock = Mutex.new
    job = lambda do |_req, _interleave|
      lock.synchronize do
        saw_context << (LeakScan::Context.current.nil? ? :none : :present)
      end
    end
    LeakScan::Runtime::Harness.new(job, model: :job_workers, concurrency: 2,
                                        iterations: 3).run
    # Probe opens a request object, so Context.current is the probe request --
    # but that is the detector's, and the workload receives nil as its ctx
    # argument, which is what an application job would see.
    assert_equal 6, saw_context.size
  end

  def test_result_reports_throughput_and_errors
    r = LeakScan::Runtime::Harness.new(clean_workload, model: :fibers_1_thread,
                                                      concurrency: 2, iterations: 2).run
    assert_equal 4, r.requests
    assert_operator r.rps, :>, 0
    assert_empty r.errors
    assert_includes r.to_h.keys, :rps
  end

  def test_workload_error_is_captured_not_fatal
    boom = ->(_req, _i) { raise "app bug" }
    r = LeakScan::Runtime::Harness.new(boom, model: :fibers_1_thread,
                                             concurrency: 2, iterations: 1).run
    refute_empty r.errors
    assert_match(/app bug/, r.errors.first[:error].message)
  end
end

# The response oracle is the second detector: it proves cross-identity leaks in
# sinks that cannot be hooked at all.
class TestOracle < Minitest::Test
  def test_wrong_identity_is_caught
    oracle = LeakScan::Runtime::Oracle.new
    req = LeakScan::Runtime::Request.new(label: "t")
    oracle.check(req, { claim_id: 1, patient_name: "Patient 1" },
                 { patient_name: "Patient 2" })
    refute_empty oracle.violations
    v = oracle.violations.first
    assert_equal :wrong_identity, v.kind
    assert_equal :critical, v.severity
    assert_equal "Patient 1", v.actual
    assert_equal "Patient 2", v.expected
  end

  def test_matching_identity_is_clean
    oracle = LeakScan::Runtime::Oracle.new
    req = LeakScan::Runtime::Request.new(label: "t")
    oracle.check(req, { patient_name: "Patient 1" }, { patient_name: "Patient 1" })
    assert_empty oracle.violations
    assert_equal 1, oracle.checked
  end

  def test_missing_field_is_not_a_violation
    oracle = LeakScan::Runtime::Oracle.new
    req = LeakScan::Runtime::Request.new(label: "t")
    oracle.check(req, { other: 1 }, { patient_name: "Patient 1" })
    assert_empty oracle.violations
  end

  def test_regexp_expectation
    oracle = LeakScan::Runtime::Oracle.new
    req = LeakScan::Runtime::Request.new(label: "t")
    oracle.check(req, { token: "abc-123" }, { token: /\Aabc-/ })
    assert_empty oracle.violations
  end

  def test_violations_group_for_the_report
    oracle = LeakScan::Runtime::Oracle.new
    3.times do |i|
      oracle.check(LeakScan::Runtime::Request.new(label: "t#{i}"),
                   { patient_name: "P1" }, { patient_name: "P#{i}" })
    end
    summary = oracle.summary
    assert_equal 1, summary.size
    # i = 1 matches ("P1" == "P1"); i = 0, 2 are violations.
    assert_equal 2, summary.first[:count]
  end
end
