# frozen_string_literal: true

module ClaimPortal
  # The same portal, fixed.
  #
  # Every per-request value now lives in LeakScan::Context, which is
  # fiber-safe and inherited by child fibers/threads. The two remaining
  # class-level structures are genuine caches and are treated differently:
  #
  #   * ICD10 / STATUS_LABELS : frozen, immutable, load-time. Never a leak.
  #   * CLAIM_SUMMARY_CACHE   : bounded, thread-safe, keyed by claim id, and
  #                             stores an immutable summary (not the row).
  #
  # The fix removes shared mutable request state; it does not serialize
  # requests, so throughput is unaffected (measured by LeakScan::Perf).
  class ClaimsController
    ICD10 = {
      "I10" => "Essential (primary) hypertension",
      "E11" => "Type 2 diabetes mellitus"
    }.freeze

    STATUS_LABELS = {
      "draft" => "Draft", "submitted" => "Submitted", "approved" => "Approved"
    }.freeze

    # Bounded, synchronized, request-independent reference cache.
    CLAIM_SUMMARY_CACHE = LeakScan::BoundedCache.new(max_size: 512)

    def initialize(env)
      @env = env
      @user = Authn.authenticate(env)
    end

    attr_reader :user

    def show(claim_id, interleave)
      LeakScan::Context[:current_user] = @user
      LeakScan::Context[:current_patient] = REPO.patient(@user.patient_id)
      LeakScan::Context[:claim_id] = claim_id

      interleave.call

      # Read through the context at the point of use. A fiber switch between
      # the write and the read cannot change whose context this is.
      user = LeakScan::Context.require!(:current_user)
      patient = LeakScan::Context.require!(:current_patient)
      claim = cached_claim(claim_id) || REPO.claim(claim_id)
      status = claim.is_a?(Hash) ? claim[:status] : (claim && claim.status)

      {
        claim_id: claim_id,
        viewer: user.name,
        patient_name: patient.name,
        medical_record: patient.medical_record,
        bank_account: patient.bank_account,
        status: STATUS_LABELS[status] || ICD10["I10"]
      }
    end

    # Stores an immutable summary, never the mutable row, and is bounded so
    # PHI does not accumulate for the life of the process.
    def cached_claim(id)
      CLAIM_SUMMARY_CACHE.fetch(id) do
        row = REPO.claim(id)
        row && { id: row.id, status: row.status, amount: row.amount }.freeze
      end
    end
  end

  class AuditJob
    def perform(user_id)
      user = USERS.find { |u| u.id == user_id }
      # Background jobs get an explicit, job-scoped context. Nothing is
      # inherited from whatever the pooled worker thread ran before.
      ctx = LeakScan::Context::Bag.new(label: "job:#{user_id}", data: { current_user: user })
      LeakScan::Context.with(ctx) do
        { user: LeakScan::Context[:current_user]&.name, inherited: nil }
      end
    end
  end
end
