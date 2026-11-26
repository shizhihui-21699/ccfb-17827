# frozen_string_literal: true

require_relative "app/config/app"

module ClaimPortal
  module Workloads
    module_function

    def claims_detail(count: 16, seed: 7)
      queue = Queue.new
      (1..count).each { |i| queue << ((i - 1) % 200 + 1) }
      workload = lambda do |_ctx, interleave|
        id = begin
          queue.pop(true)
        rescue ThreadError
          nil
        end
        next nil if id.nil?
        App.call({ user_id: 1000 + id, claim_id: 9000 + id }, interleave)
      end
      def workload.expects(response, _request)
        return {} unless response.is_a?(Hash)
        id = response[:claim_id].to_i - 9000
        { viewer: "User #{id}", patient_name: "Patient #{id}" }
      end
      workload
    end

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
