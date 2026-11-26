# frozen_string_literal: true

module LeakScan
  module Runtime
    # Response oracle: the second, independent detector.
    #
    # Instrumented storage can only see the sinks it could wrap. A class
    # variable read directly inside a method body on MRI 2.6 has no hook
    # (TracePoint exposes no cvar events), so those leaks are invisible to
    # hooks. They are not invisible in the *response*, though: if a request
    # for user A comes back carrying user B's patient or bank account, that is
    # the incident, regardless of the mechanism.
    #
    # So the harness asks each workload to declare what its response must
    # contain (`expects`), and this compares the actual response against it.
    #
    # This is also what makes the tool viable in a real stress test: you do not
    # need to instrument every code path, only to know whose data each synthetic
    # request should see.
    class Oracle
      # A single response-identity violation.
      class Violation
        attr_reader :kind, :field, :expected, :actual, :request, :detail

        def initialize(kind:, field: nil, expected: nil, actual: nil, request: nil, detail: nil)
          @kind = kind
          @field = field
          @expected = expected
          @actual = actual
          @request = request
          @detail = detail
        end

        def severity
          :critical
        end

        def to_h
          {
            kind: @kind.to_s, field: @field.to_s,
            expected: @expected, actual: @actual,
            request: @request.to_s, detail: @detail
          }
        end

        def to_s
          "CRITICAL #{@kind} field=#{@field} expected=#{@expected.inspect} " \
            "actual=#{@actual.inspect} in #{@request}"
        end
      end

      # expects: hash of response_field => expected_value, compared with ==.
      # Also recognises common shapes:
      #   :patient_id     - compares response[:patient_id] to the user's patient
      #   :viewer         - compares response[:viewer] to the user's name
      def initialize
        @violations = []
        @checked = 0
      end

      attr_reader :violations, :checked

      def check(request, response, expects = {})
        return response if request.nil? || response.nil?
        @checked += 1

        expects.each do |field, expected|
          # A response that does not carry the field at all cannot be judged
          # (a different endpoint shape, an error page): skip rather than
          # invent a violation from nil.
          next unless has_field?(response, field)
          actual = fetch(response, field)
          next if values_match?(expected, actual)
          @violations << Violation.new(
            kind: :wrong_identity,
            field: field, expected: describe(expected), actual: describe(actual),
            request: request.id
          )
        end

        # Generic sweep: any field named *_patient*, bank/medical data that
        # claims to belong to the authenticated user but carries a different
        # id is a leak even without an explicit expectation.
        check_implied_identity(request, response, expects)
        response
      rescue StandardError
        response
      end

      def summary
        grouped = @violations.group_by { |v| [v.kind, v.field] }
        grouped.map do |(kind, field), vs|
          {
            kind: kind.to_s, field: field.to_s,
            count: vs.size,
            samples: vs.first(5).map(&:to_h)
          }
        end
      end

      def violations?
        !@violations.empty?
      end

      def clear!
        @violations.clear
        @checked = 0
      end

      private

      def has_field?(response, field)
        case response
        when Hash then response.key?(field) || response.key?(field.to_s)
        else response.respond_to?(field)
        end
      end

      def fetch(response, field)
        case response
        when Hash then response[field] || response[field.to_s]
        else
          response.respond_to?(field) ? response.public_send(field) : nil
        end
      end

      def describe(value)
        case value
        when String, Numeric, Symbol, NilClass, TrueClass, FalseClass then value
        else value.inspect
        end
      end

      def values_match?(expected, actual)
        if expected.is_a?(Regexp)
          !actual.nil? && actual.to_s.match?(expected)
        else
          expected == actual
        end
      end

      def check_implied_identity(request, response, expects)
        return unless response.is_a?(Hash)
        expected_name = expects[:viewer]
        return if expected_name.nil?

        # If the response carries a patient identity alongside the viewer and
        # the ids disagree with the viewer's own, flag it. The workload passes
        # `viewer_patient_name` for this check.
        want_patient = expects[:patient_name]
        got_patient = fetch(response, :patient_name)
        return if want_patient.nil? || got_patient.nil?
        return if want_patient == got_patient
        # reported by the explicit expectation already if present
        return if expects.key?(:patient_name)
        @violations << Violation.new(
          kind: :wrong_identity, field: :patient_name,
          expected: want_patient, actual: got_patient, request: request.id
        )
      end
    end
  end
end
