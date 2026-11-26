# frozen_string_literal: true

require_relative "probe"

module LeakScan
  module Runtime
    # Turns static findings into runtime guards.
    #
    # Static analysis knows *where* the shared state is, including which class
    # owns a class variable and which file:line wrote it. That is enough to
    # wrap the actual object at load time, so the runtime probe can attribute
    # every later access without a manual annotation per sink.
    #
    # Two things are deliberately NOT instrumented:
    #
    #   * immutable values (frozen config) -- wrapping them would only add
    #     overhead and cannot prove anything, because nothing can mutate them;
    #   * per-instance ivars -- those are request-scoped already.
    #
    # Anything that could not be instrumented is returned in `skipped`, so the
    # coverage gap is explicit rather than silent -- the static report and the
    # runtime report are reconciled by the CLI.
    class Instrumenter
      attr_reader :guarded, :skipped

      def initialize(probe: Probe, enabled_rules: nil)
        @probe = probe
        @enabled_rules = enabled_rules
        @guarded = []
        @skipped = []
        @attempted = {}
      end

      # findings: Static::Finding objects (or their to_h form).
      def instrument(findings)
        findings.each { |f| instrument_one(f) }
        self
      end

      def instrument_one(finding)
        rule = (finding.respond_to?(:rule) ? finding.rule : finding[:rule]).to_sym
        return unless rule_enabled?(rule)

        case rule
        when :LS001, :LS002, :LS007
          # These are hooked globally (Thread#[], thread_variable_*, RequestStore
          # accessors), so nothing per-site is needed. Record the coverage.
          @guarded << {
            rule: rule, name: sink_name(finding), target: "Thread hooks",
            mode: :global_hook
          }
        when :LS003, :LS005, :LS008, :LS004
          instrument_container(finding)
        when :LS006
          instrument_accessor(finding)
        else
          @skipped << { rule: rule, name: sink_name(finding), reason: "no runtime guard for this rule" }
        end
      rescue StandardError => e
        @skipped << { rule: rule, name: sink_name(finding), reason: "#{e.class}: #{e.message}" }
      end

      private

      def rule_enabled?(rule)
        return true if @enabled_rules.nil?
        @enabled_rules.include?(rule)
      end

      def sink_name(finding)
        finding.respond_to?(:sink) ? finding.sink : finding[:sink]
      end

      def owner_of(finding)
        finding.respond_to?(:scope) ? finding.scope : finding[:scope]
      end

      def name_of(finding)
        (finding.respond_to?(:sink) ? finding.sink : finding[:sink]).to_s
      end

      # @@cvar / CONST / @class_ivar -> replace the current value with a
      # guarded copy so every future [] / []= goes through the probe.
      def instrument_container(finding)
        owner_name = owner_of(finding)
        var_name = name_of(finding)
        mech = finding.respond_to?(:rule) ? finding.rule : finding[:rule]
        key = [owner_name, var_name]
        return if @attempted[key]
        @attempted[key] = true

        owner = resolve_const(owner_name)
        if owner.nil?
          @skipped << { rule: mech, name: " #{owner_name}::#{var_name}",
                        reason: "owning class is not loaded" }
          return
        end

        var = var_name.sub(/\A(@@?)/, "")
        container, = fetch_container(owner, var, var_name)
        if container.nil?
          @skipped << { rule: mech, name: "#{owner_name}::#{var_name}",
                        reason: "value is nil or not a Hash/Array (cannot guard)" }
          return
        end

        label = "#{owner_name}.#{var_name}"
        guarded = @probe.guard(container, name: label, mechanism: :class_level)
        store_container(owner, var, var_name, guarded)
        @guarded << { rule: mech, name: label, target: container.class.name,
                      mode: :container_guard, size: safe_size(container) }
      rescue StandardError => e
        @skipped << { rule: mech, name: "#{owner_name}::#{var_name}",
                      reason: "#{e.class}: #{e.message}" }
      end

      def safe_size(container)
        container.respond_to?(:size) ? container.size : nil
      rescue StandardError
        nil
      end

      def fetch_container(owner, var, var_name)
        if var_name.start_with?("@@")
          return [nil, nil] unless owner.class_variables.map(&:to_s).include?(var_name)
          [owner.class_variable_get(var_name.to_sym), :cvar]
        elsif var_name.start_with?("@")
          return [nil, nil] unless owner.instance_variables.map(&:to_s).include?(var_name)
          [owner.instance_variable_get(var_name.to_sym), :ivar]
        else
          return [nil, nil] unless owner.const_defined?(var, false)
          [owner.const_get(var, false), :const]
        end
      end

      def store_container(owner, var, var_name, value)
        if var_name.start_with?("@@")
          # const_set for constants warns loudly; suppress the "already
          # initialized constant" noise for the deliberate replacement.
          verbose = $VERBOSE
          $VERBOSE = nil
          owner.class_variable_set(var_name.to_sym, value)
          $VERBOSE = verbose
        elsif var_name.start_with?("@")
          owner.instance_variable_set(var_name.to_sym, value)
        else
          verbose = $VERBOSE
          $VERBOSE = nil
          owner.const_set(var, value)
          $VERBOSE = verbose
        end
      end

      # LS006: class-level accessor holding request state. We cannot redefine
      # the accessor's storage, but we can make reads/writes observable by
      # wrapping the reader/writer, so a cross-request read is still detected.
      def instrument_accessor(finding)
        owner = resolve_const(owner_of(finding))
        attr = name_of(finding)
        key = [:attr, owner_of(finding), attr]
        return if @attempted[key]
        @attempted[key] = true

        if owner.nil? || !owner.respond_to?(attr)
          @skipped << { rule: :LS006, name: "#{owner_of(finding)}.#{attr}",
                        reason: "accessor is not defined at load time" }
          return
        end

        label = "#{owner_of(finding)}.#{attr}"
        singleton = owner.singleton_class
        return if singleton.instance_variable_get(:@__leakscan_accessor_guarded)

        reader = attr.to_sym
        writer = :"#{attr}="
        original_reader = owner.method(reader)
        guard = @probe

        singleton.send(:define_method, reader) do
          value = original_reader.call
          guard.on_accessor_read(label, value)
          value
        end

        if owner.respond_to?(writer)
          original_writer = owner.method(writer)
          singleton.send(:define_method, writer) do |value|
            guard.on_accessor_write(label, value)
            original_writer.call(value)
          end
        end

        singleton.instance_variable_set(:@__leakscan_accessor_guarded, true)
        @guarded << { rule: :LS006, name: label, target: "singleton accessor",
                      mode: :accessor_guard }
      end

      def resolve_const(path)
        return nil if path.nil? || path.empty?
        parts = path.sub(/\A::/, "").split("::")
        parts.inject(Object) do |mod, part|
          return nil unless mod.is_a?(Module) && mod.const_defined?(part, false)
          mod.const_get(part, false)
        end
      rescue StandardError
        nil
      end
    end
  end
end
