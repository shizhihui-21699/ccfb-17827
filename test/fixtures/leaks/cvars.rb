# frozen_string_literal: true

module Hosp
  class ClaimsController
    @@last_patient = nil
    @@record_cache = {}

    def show
      @@last_patient = Patient.find(params[:id])
      @claim = current_user.claims.find(params[:claim_id])
    end

    def render
      @@last_patient.medical_record
    end

    def self.cached(id)
      @@record_cache[id] ||= Patient.find(id).medical_record
    end

    def self.cache!
      @@record_cache
    end
  end
end
