# frozen_string_literal: true

require_relative "app/config/app"

module ClaimPortal
  # Deterministic request streams so runs are comparable across server models.
  module Workloads
    module_function

    # Every request is a different user viewing their own claim. Correct
    # behaviour: viewer/patient/bank all belong to the same user.
    def claims_detail(count: 16, seed: 7)
      ids = (1..count).map { |i| (i - 1) % 200 + 1 }
      queue = Queue.new
      ids.each { |i| queue << i }
      expected = {}
      workload = lambda do |_ctx, interleave|
        id = begin
          queue.pop(true)
        rescue ThreadError
          nil
        end
        next nil if id.nil?
        env = { user_id: 1000 + id, claim_id: 9000 + id }
        expected[id] = { viewer: "User #{id}", patient_name: "Patient #{id}" }
        App.call(env, interleave)
      end
      # The oracle needs to know which request it is checking; identify by the
      # claim id echoed in the response.
      def workload.expects(response, _request)
        return {} unless response.is_a?(Hash)
        id = response[:claim_id].to_i - 9000
        { viewer: "User #{id}", patient_name: "Patient #{id}" }
      end
      # A benchmark needs a fresh queue per repetition.
      total = count
      workload.define_singleton_method(:recycle) do
        ClaimPortal::Workloads.claims_detail(count: total, seed: seed)
      end
      workload
    end

    # A job workload: no request context, pooled threads, state must not
    # survive between jobs.
    def audit_jobs(count: 16, seed: 3)
      queue = Queue.new
      (1..count).each { |i| queue << (1000 + ((i - 1) % 200) + 1) }
      lambda do |_ctx, _interleave|
        uid = begin
          queue.pop(true)
        rescue ThreadError
          nil
        end
        next nil if uid.nil?
        ClaimPortal::AuditJob.new.perform(uid)
      end
    end
  end
end
