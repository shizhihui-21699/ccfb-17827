# frozen_string_literal: true

require_relative "../models/repo"
require_relative "../controllers/claims_controller"

module ClaimPortal
  # Entry point. `env` carries the request (in production: a Rack env).
  module App
    module_function

    def call(env, interleave = -> {})
      controller = ClaimsController.new(env)
      claim_id = env[:claim_id] || controller.user.patient_id
      controller.show(claim_id, interleave)
    end
  end
end
