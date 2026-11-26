# frozen_string_literal: true

module LeakScan
  module Runtime
    # A single detected cross-request access.
    #
    # The invariant we test at runtime is simple: a value must only be read by
    # the request that wrote it (or by a child of that request). Anything else
    # means shared storage carried state across requests.
    class LeakEvent
      KINDS = %i[
        cross_request_read
        cross_request_write
        stale_state
        lost_context
        residue
        unsynchronized_cache
      ].freeze

      attr_reader :kind, :sink, :mechanism, :writer, :reader, :storage,
                  :thread_id, :fiber_id, :value_class, :at, :caller_hint,
                  :repeats
      attr_accessor :evidence

      def initialize(kind:, sink:, mechanism:, writer:, reader:, storage: nil,
                     thread_id: nil, fiber_id: nil, value_class: nil,
                     caller_hint: nil)
        @kind = kind
        @sink = sink
        @mechanism = mechanism
        @writer = writer
        @reader = reader
        @storage = storage
        @thread_id = thread_id
        @fiber_id = fiber_id
        @value_class = value_class
        @caller_hint = caller_hint
        @at = Probe.now
        @repeats = 1
        @evidence = nil
        @writers = [writer].compact
        @readers = [reader].compact
      end

      def bump!
        @repeats += 1
        self
      end

      # One row per shared slot per kind. A leak in a hot path can fire
      # thousands of times with a different counterpart each time; the reader
      # wants "this slot leaked, here is one example, and how often", not one
      # row per request pair. Distinct writers/readers are still tracked so the
      # example row is not misleading.
      attr_reader :writers, :readers

      def note_pair(writer, reader)
        (@writers ||= []) << writer unless @writers&.include?(writer)
        (@readers ||= []) << reader unless @readers&.include?(reader)
        @repeats += 1
        self
      end

      def dedup_key
        if @kind == :unsynchronized_cache || @kind == :residue
          [@kind, @sink, @mechanism].join("|")
        else
          [@kind, @sink, @mechanism].join("|")
        end
      end

      def severity
        case @kind
        when :cross_request_read then :critical
        when :stale_state then :high
        when :lost_context then :high
        when :residue then :high
        when :cross_request_write then :high
        when :unsynchronized_cache then :medium
        else :medium
        end
      end

      def to_h
        {
          kind: @kind.to_s,
          severity: severity.to_s,
          mechanism: @mechanism.to_s,
          sink: @sink,
          writer_request: @writer,
          reader_request: @reader,
          storage: @storage,
          thread_id: @thread_id,
          fiber_id: @fiber_id && @fiber_id.to_s,
          value_class: @value_class,
          at: @at,
          repeats: @repeats,
          writers: @writers,
          readers: @readers,
          caller: @caller_hint,
          evidence: @evidence
        }
      end

      def to_s
        w = @writer || "?"
        r = @reader || "(no request)"
        "#{severity.to_s.upcase.ljust(8)} #{@kind} via #{@mechanism} #{@sink}\n" \
          "         written by #{w}, read by #{r}" \
          "#{@caller_hint ? " at #{@caller_hint}" : ''}" \
          "#{@repeats > 1 ? " (x#{@repeats})" : ''}"
      end
    end
  end
end
