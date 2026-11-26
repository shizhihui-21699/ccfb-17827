# frozen_string_literal: true

module ClaimPortal
  # THE INCIDENT, reproduced in miniature.
  #
  # Each defect below is a different way the same bug happens:
  #   * @@last_patient  : class variable holding the last request's patient
  #   * CACHE           : class-level memo keyed by claim id, but unbounded
  #   * Thread.current[:current_user] : fiber-local, so it vanishes in a child
  #                       fiber and (on a thread-var variant) bleeds between
  #                       requests on the same thread
  #   * thread_variable : thread-wide, shared by every fiber of the thread
  class ClaimsController
    @@last_patient = nil
    @@audit_log = []

    CACHE = {}

    def initialize(env)
      @env = env
      @user = Authn.authenticate(env)
    end

    attr_reader :user

    # Fiber-local. Works on a threaded server, silently nil in a child fiber,
    # and shares state between requests when the same fiber is reused.
    def remember_user
      Thread.current[:current_user] = @user
    end

    def loaded_user
      Thread.current[:current_user]
    end

    # Thread-wide. Two fibers on one thread see each other's value.
    def remember_actor
      Thread.current.thread_variable_set(:actor, @user)
    end

    def loaded_actor
      Thread.current.thread_variable_get(:actor)
    end

    # Class-level "last request wins" slot: the classic severe case.
    def remember_patient
      @@last_patient = REPO.patient(@user.patient_id)
    end

    def last_patient
      @@last_patient
    end

    # Process-wide, unbounded, request-keyed cache of PHI.
    def cached_claim(id)
      CACHE[id] ||= REPO.claim(id)
    end

    # Legitimate class-level data: immutable config and a bounded dictionary
    # filled at load time. These must NOT be reported.
    ICD10 = {
      "I10" => "Essential (primary) hypertension",
      "E11" => "Type 2 diabetes mellitus"
    }.freeze

    STATUS_LABELS = { "draft" => "Draft", "submitted" => "Submitted", "approved" => "Approved" }.freeze

    def show(claim_id, interleave)
      remember_user
      remember_actor
      remember_patient
      interleave.call

      # Everything after the interleave may be another user's data.
      claim = cached_claim(claim_id) || REPO.claim(claim_id)
      patient = last_patient
      user = loaded_user
      actor = loaded_actor

      {
        claim_id: claim_id,
        viewer: user && user.name,
        actor: actor && actor.name,
        patient_name: patient && patient.name,
        medical_record: patient && patient.medical_record,
        bank_account: patient && patient.bank_account,
        status: STATUS_LABELS[claim && claim.status] || ICD10["I10"],
        interleave: interleave
      }
    end
  end

  # Background job worker: reuses threads, and reads request-ish state.
  class AuditJob
    @@queue = []

    def self.enqueue(entry)
      @@queue << entry
    end

    def self.drain
      out = []
      until @@queue.empty?
        out << @@queue.shift
      end
      out
    end

    def perform(user_id)
      user = USERS.find { |u| u.id == user_id }
      # BUG: a pooled worker thread keeps whatever the last job left behind.
      previous = Thread.current[:current_user]
      Thread.current[:current_user] = user
      { user: user&.name, inherited: previous&.name }
    end
  end
end
