# frozen_string_literal: true

require "digest"

module LeakScan
  module Static
    # A single static finding.
    #
    # +taint+ records whether the stored/read value looks request-derived
    # (current_user, params, session, cookies, headers, ...). That is the
    # difference between "a process-wide dictionary of static config" (fine)
    # and "a process-wide dictionary of patients" (the incident).
    class Finding
      SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }.freeze

      attr_reader :rule, :severity, :file, :line, :column, :scope, :sink,
                  :message, :detail, :fix, :taint, :evidence, :status,
                  :sink_key, :confidence

      def initialize(rule:, severity:, file:, line:, column:, scope:, sink:,
                     message:, detail:, fix:, taint: false, evidence: nil,
                     status: :open, sink_key: nil, confidence: :medium)
        @rule = rule
        @severity = severity
        @file = file
        @line = line
        @column = column
        @scope = scope
        @sink = sink
        @message = message
        @detail = detail
        @fix = fix
        @taint = taint
        @evidence = evidence
        @status = status
        @sink_key = sink_key
        @confidence = confidence
      end

      def allowed?
        @status != :open
      end

      def request_derived?
        @taint
      end

      def severity_rank
        SEVERITY_ORDER.fetch(@severity, 99)
      end

      def location
        "#{@file}:#{@line}:#{@column}"
      end

      def fingerprint
        Digest::SHA1.hexdigest("#{@rule}|#{@file}|#{@sink}|#{@scope}")[0, 16]
      end

      def to_h
        {
          rule: @rule.to_s,
          severity: @severity.to_s,
          file: @file,
          line: @line,
          column: @column,
          scope: @scope,
          sink: @sink.to_s,
          sink_key: @sink_key&.to_s,
          request_derived: @taint,
          confidence: @confidence.to_s,
          status: @status.to_s,
          message: @message,
          detail: @detail,
          fix: @fix,
          evidence: @evidence,
          fingerprint: fingerprint
        }
      end

      def to_json_line
        require "json"
        JSON.generate(to_h)
      end

      def to_s
        tag = @status == :open ? "" : " [#{@status}]"
        taint = @taint ? " request-derived" : ""
        where = @scope.to_s.empty? || @scope.to_s.start_with?("<") ? "" : "#{@scope} "
        "#{@severity.to_s.upcase.ljust(8)} #{@rule} #{@file}:#{@line} " \
          "#{where}-> #{@sink}#{taint}#{tag}\n" \
          "         #{@message}\n" \
          "         fix: #{@fix}"
      end
    end
  end
end
