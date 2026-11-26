# frozen_string_literal: true

module Hosp
  module Codes
    ICD10 = {
      "I10" => "Essential hypertension",
      "E11" => "Type 2 diabetes"
    }.freeze

    LABELS = %w[draft submitted approved].freeze

    RATES = YAML.safe_load(File.read("config/rates.yml"), permitted_classes: [Symbol]).freeze
  end

  class Pricing
    # A constant holding an object, not data.
    REPO = PricingRepository.new

    # A dictionary built at load time from a constant list.
    LOOKUP = {}
    Codes::LABELS.each { |l| LOOKUP[l] = l.upcase }
  end
end
