# frozen_string_literal: true

module LeakScan
  module Runtime
    # One request, as seen by the probe.
    #
    # A request owns a *tag* ("r7"). Everything a request writes into shared
    # storage is stamped with that tag; anything later read under a different
    # tag is a cross-request read.
    class Request
      attr_reader :id, :tag, :label, :started_at, :stack, :data
      attr_accessor :parent

      def initialize(label: nil, id: nil)
        @id = id || Probe.next_request_id
        @tag = @id
        @label = label
        @started_at = Probe.now
        @stack = []
        @data = {}
      end

      # Context::Request API: request-scoped storage (used by application code
      # that reads through LeakScan::Context while being driven by the probe).
      def [](key)
        @data[key]
      end

      def []=(key, value)
        @data[key] = value
      end

      def key?(key)
        @data.key?(key)
      end

      def fetch(key, *default, &blk)
        @data.fetch(key, *default, &blk)
      end

      def thread_id
        Thread.current.object_id
      end

      def to_s
        "#{@tag}(#{@label || 'request'})"
      end
    end

    # Values written into shared storage are tagged with the request that
    # produced them, so a leak can be proven by object identity even when the
    # reader reaches the value through a different key or a different sink.
    #
    # Immediate values (Integer, Symbol, nil, true, false) cannot be weak-map
    # keys; they are not PII on their own, so they are simply not tagged.
    module ValueTags
      module_function

      def registry
        @registry ||= begin
          ObjectSpace::WeakMap.new
        rescue StandardError
          nil
        end
      end

      def fallback
        @fallback ||= {}
      end

      def tag(value, tag)
        return value if value.nil?
        if (reg = registry)
          begin
            reg[value] = tag
            return value
          rescue StandardError
            # immediate value or unsupported key type
            return value unless value.is_a?(String) || value.is_a?(Array) || value.is_a?(Hash)
          end
        end
        fallback[value.object_id] = [tag, value.class] if value.is_a?(String) || value.is_a?(Array) || value.is_a?(Hash) || value.is_a?(Object)
        value
      rescue StandardError
        value
      end

      # Returns the tag recorded for +value+, or nil.
      def tag_of(value)
        return nil if value.nil?
        if (reg = registry)
          begin
            t = reg[value]
            return t unless t.nil?
          rescue StandardError
            # fall through
          end
        end
        entry = fallback[value.object_id]
        entry && entry[0]
      rescue StandardError
        nil
      end

      def clear!
        @registry = nil
        @fallback = nil
      end
    end
  end
end
