# frozen_string_literal: true

require "securerandom"

# A miniature claims portal, deliberately containing the same defects the
# production app had. It has no web framework dependency: a request is just
# `App.call(env)`, so the same code can be driven through a fiber server, a
# threaded server, or a job worker without rewriting it.
module ClaimPortal
  Patient = Struct.new(:id, :name, :medical_record, :bank_account, keyword_init: true)
  Claim = Struct.new(:id, :patient_id, :status, :amount, keyword_init: true)

  class Repo
    def initialize
      @patients = {}
      @claims = {}
      @lock = Mutex.new
      rng = Random.new(42)
      200.times do |i|
        id = i + 1
        @patients[id] = Patient.new(
          id: id,
          name: "Patient #{id}",
          medical_record: "dx-#{rng.rand(10_000)}",
          bank_account: format("6222%012d", rng.rand(10**12))
        )
        @claims[id] = Claim.new(id: 9000 + id, patient_id: id, status: %w[draft submitted approved][i % 3], amount: rng.rand(5000))
      end
    end

    def patient(id)
      @lock.synchronize { @patients[id.to_i] }
    end

    def claim_for_patient(id)
      @lock.synchronize { @claims[id.to_i] }
    end

    def claim(id)
      @lock.synchronize { @claims.values.find { |c| c.id == id.to_i } }
    end
  end

  REPO = Repo.new

  User = Struct.new(:id, :name, :patient_id, keyword_init: true)
  USERS = (1..200).map { |i| User.new(id: 1000 + i, name: "User #{i}", patient_id: i) }.freeze

  module Authn
    module_function

    # The "logged in user" comes from the request, as it would from a session.
    def authenticate(env)
      uid = env[:user_id] || 1001
      USERS.find { |u| u.id == uid.to_i }
    end
  end
end
