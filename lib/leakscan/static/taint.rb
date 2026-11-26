# frozen_string_literal: true

module LeakScan
  module Static
    # Names that conventionally mean "the requesting user's data".
    #
    # Taint is what separates the reported bugs from the legitimate caches:
    #   CONFIG = {...}.freeze                      -> immutable, ignored
    #   DICTIONARIES["icd10"]                      -> mutable but static keys, low
    #   @@record_cache[id] = patient.medical_record -> request-derived, critical
    #
    # Keys matched here are treated as request-derived; unknown names are not.
    # Add project-specific accessors in leakscan.yml under taint.names.
    module Taint
      NAMES = %w[
        current_user current_account current_tenant current_member
        current_employee current_patient current_admin current_actor
        current_identity current_organization current_agency
        logged_in_user signed_in_user authenticated_user warden
        params session cookies headers request env
        user_id claim_id patient_id account_id member_id
      ].freeze

      PREFIXES = %w[current_ logged_in_ signed_in_].freeze
      SUFFIXES = %w[_user _params _session].freeze

      # Values that are sensitive in this domain even when not request-scoped.
      # A process-wide cache keyed by id is not cross-user bleed by itself, but
      # caching patient/claim/payment data in an unbounded class-level map is
      # a disclosure and retention problem worth reporting at medium.
      PII_NAMES = %w[
        medical_record medical_records diagnosis diagnoses history
        prescription prescriptions lab_result lab_results report reports
        bank_account bank_accounts bank card card_number card_number_last4
        iban ssn tax_id id_card passport phone address email
        patient patient_data claim claim_data policy policyholder
        beneficiary beneficiaries payment payments invoice
        password password_digest token secret salary
      ].freeze

      PII_SUFFIXES = %w[_record _records _account _card _number _ssn _token _secret].freeze

      module_function

      def name?(name)
        return false if name.nil?
        s = name.to_s
        return false if s.empty?
        return true if NAMES.include?(s)
        return true if PREFIXES.any? { |p| s.start_with?(p) }
        return true if SUFFIXES.any? { |p| s.end_with?(p) }
        false
      end

      def extend(names: [], prefixes: [], suffixes: [])
        @extra_names = (extra_names + names).uniq
        @extra_prefixes = (extra_prefixes + prefixes).uniq
        @extra_suffixes = (extra_suffixes + suffixes).uniq
      end

      def extra_names
        @extra_names ||= []
      end

      def extra_prefixes
        @extra_prefixes ||= []
      end

      def extra_suffixes
        @extra_suffixes ||= []
      end

      def pii?(name)
        return false if name.nil?
        s = name.to_s
        return false if s.empty?
        return true if PII_NAMES.include?(s)
        PII_SUFFIXES.any? { |p| s.end_with?(p) }
      end

      def configured_name?(name)
        return false if name.nil?
        s = name.to_s
        extra_names.include?(s) ||
          extra_prefixes.any? { |p| s.start_with?(p) } ||
          extra_suffixes.any? { |p| s.end_with?(p) }
      end
    end
  end
end
