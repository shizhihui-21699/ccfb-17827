# frozen_string_literal: true

require_relative "request"
require_relative "leak_event"

module LeakScan
  module Runtime
    # Runtime request-context leak detector.
    #
    # Static analysis tells you *where* shared state lives. This tells you
    # *whether it actually carried one request's data into another request's
    # execution* -- under the real concurrency model, which is the only way to
    # be sure about fiber-local vs thread-wide semantics.
    #
    # How it works
    # ------------
    # Every simulated request gets a tag. Three detectors run together:
    #
    # 1. Slot tagging. Thread#[]=, Thread#thread_variable_set, Thread
    #    instance_variable_set and every guarded class-level container stamp
    #    the slot with the writing request's tag. A later read under a
    #    different tag is a cross-request read, proven by identity rather
    #    than by timing.
    #
    # 2. Value tagging. The written object itself is tagged (weakly), so a
    #    value that escapes a container and is read from somewhere else is
    #    still attributed to the request that produced it.
    #
    # 3. Boundary residue. At the end of a request, any shared slot still
    #    holding that request's tag is residue: the next request on the same
    #    thread/fiber will read it. The next request's start checks for it,
    #    which makes pooled-thread reuse (background job workers) visible even
    #    if the read happens far from the write.
    #
    # Cost: hooks short-circuit on one boolean when not sampling, so
    # production-mode overhead is a handful of nanoseconds. See LeakScan::Perf.
    module Probe
      # Thread / fiber local key names that belong to this library.
      RESERVED = /\A__leakscan_/

      TV_TAGS = :__leakscan_tv_tags__
      TV_HOOKING = :__leakscan_hooking
      FL_TAGS = :__leakscan_fl_tags__
      IV_TAGS = :__leakscan_iv_tags__
      FL_OWNERS = :__leakscan_fl_owners__

      class << self
        attr_reader :events
        attr_accessor :enabled, :sampling, :max_events_per_sink, :value_tagging

        def now
          Process.clock_gettime(Process::CLOCK_MONOTONIC)
        end

        def next_request_id
          @seq = (@seq || 0) + 1
          "r#{@seq}"
        end

        def reset!
          @events = {}
          @seq = 0
          @prune_counter = 0
          @stats = Hash.new(0)
        end

        def stats
          @stats ||= Hash.new(0)
        end

        def setup!
          return self if defined?(@setup) && @setup
          @enabled = false
          @sampling = 1.0
          @value_tagging = true
          @max_events_per_sink = 25
          @max_event_buckets = 2_000
          @residue_reporting = false
          reset!
          Thread.prepend(ThreadHooks) unless Thread.ancestors.include?(ThreadHooks)
          install_container_guards!
          @setup = true
          self
        end

        def installed?
          !!@setup
        end

        # -- request boundary --------------------------------------------

        # Run the block as one request. Nested calls create a child request
        # (a job spawned inside a request, an internal sub-request), and a
        # child is allowed to read its ancestors' data.
        def request(label = nil, &block)
          setup!
          req = Request.new(label: label)
          req.parent = current
          LeakScan::Context.with(req) do
            begin
              result = block.call(req)
            ensure
              collect_residue(req) if @enabled
            end
            result
          end
        end

        def current
          ctx = LeakScan::Context.current
          ctx.is_a?(Request) ? ctx : nil
        end

        def current_tag
          req = current
          req && req.tag
        end

        def in_request?
          !current.nil?
        end

        # Chain of request tags that may legitimately read +tag+ (its own tag
        # and those of its ancestors).
        def allowed_tags(tag)
          chain = [tag]
          req = current
          while req
            chain << req.tag
            req = req.parent
          end
          chain
        end

        # -- hook helpers -------------------------------------------------

        # Cheap gate every hook starts with.
        def active?
          @enabled && LeakScan::Context.enabled?
        end

        def sampled?
          return true if @sampling >= 1.0
          rand < @sampling
        end

        # -- sink helpers --------------------------------------------------

        def tv_tags
          Thread.current.thread_variable_get(TV_TAGS) ||
            Thread.current.thread_variable_set(TV_TAGS, {})
        end

        def fl_tags
          Thread.current[FL_TAGS] || (Thread.current[FL_TAGS] = {})
        end

        # Thread-wide index of "which fiber last wrote this fiber-local key".
        # A fiber-local read from a *different* fiber returns nil, which is
        # not a disclosure but is still a correctness bug: the value silently
        # disappears. Distinguishing the two is the point of modelling both
        # storage semantics.
        def fl_owners
          Thread.current.thread_variable_get(FL_OWNERS) ||
            Thread.current.thread_variable_set(FL_OWNERS, {})
        end

        def iv_tags
          Thread.current.thread_variable_get(IV_TAGS) ||
            Thread.current.thread_variable_set(IV_TAGS, {})
        end

        # Stamp the value object with the current tag so it can be attributed
        # after it escapes whatever container it was put in.
        def tag_value(value, tag = current_tag)
          return value if value.nil? || tag.nil?
          return value unless @value_tagging
          ValueTags.tag(value, tag)
        end

        # -- detection -------------------------------------------------------

        def on_write(mechanism:, sink:, key:, value:, storage: nil)
          return unless active?
          stats[:writes] += 1
          tag = current_tag
          return if tag.nil? # boot / no request: nothing to attribute

          record_slot(mechanism, sink, key, tag, storage)
          tag_value(value, tag)
          detect_conflicting_write(mechanism, sink, key, tag, storage)
          detect_concurrent_write(mechanism, sink, tag)
        rescue StandardError => e
          stats[:hook_errors] += 1
          @hook_error = e
        end

        def on_read(mechanism:, sink:, key:, value:, storage: nil)
          return unless active?
          stats[:reads] += 1
          detect_lost_context(sink, key) if mechanism == :thread_local && value.nil?

          writer = slot_tag(mechanism, sink, key, storage)
          writer = ValueTags.tag_of(value) if writer.nil?
          return if writer.nil?

          reader = current_tag
          return if writer == reader
          return if reader && allowed_tags(reader).include?(writer)
          # A value written by request A and read while request A is still the
          # ambient context is fine; only a *different* live context is a leak.
          emit(
            kind: reader.nil? ? :stale_state : :cross_request_read,
            sink: sink, mechanism: mechanism,
            writer: writer, reader: reader,
            storage: storage, key: key, value: value
          )
        rescue StandardError
          stats[:hook_errors] += 1
        end

        # Two still-running requests mutating the same shared container is a
        # data race: a plain Hash mutated from two threads can lose updates or
        # corrupt its internal table even when the *values* are independent.
        def detect_concurrent_write(mechanism, sink, tag)
          return if mechanism == :thread_local # fiber-local: one fiber at a time
          live = (live_writers[storage_key(mechanism, sink)] ||= {})
          others = live.keys.reject { |t| t == tag }
          unless others.empty?
            stats[:concurrent_writes] += 1
            emit(kind: :unsynchronized_cache, sink: sink, mechanism: mechanism,
                 writer: others.first, reader: tag, storage: nil)
          end
          live[tag] = true
        end

        def storage_key(mechanism, sink)
          [mechanism, sink]
        end

        def live_writers
          @live_writers ||= {}
        end

        # A fiber-local slot written in fiber X and read in fiber Y: the read
        # returns nil. Report once per sink.
        def detect_lost_context(sink, key)
          owner = fl_owners[[sink, key]]
          return if owner.nil?
          reader_fiber = LeakScan::Context.fiber_id
          return if owner[:fiber] == reader_fiber
          stats[:lost_context] += 1
          emit(kind: :lost_context, sink: sink, mechanism: :thread_local,
               writer: owner[:tag], reader: current_tag, key: key, storage: nil)
        end

        # Class-level accessor guard: the accessor stores its value on the
        # class, and we keep the last writer's tag alongside it.
        def accessor_values
          Thread.current.thread_variable_get(:__leakscan_accessor_values__) ||
            Thread.current.thread_variable_set(:__leakscan_accessor_values__, {})
        end

        def on_accessor_write(label, value)
          return unless active?
          tag = current_tag
          return if tag.nil?
          accessor_values[label] = { value: value, tag: tag }
          tag_value(value, tag)
        rescue StandardError
          stats[:hook_errors] += 1
        end

        def on_accessor_read(label, value)
          return unless active?
          entry = accessor_values[label]
          return if entry.nil?
          compare_accessor(label, entry, value)
        rescue StandardError
          stats[:hook_errors] += 1
        end

        def compare_accessor(label, entry, value)
          return unless active?
          stats[:accessor_reads] += 1
          writer = entry[:tag]
          reader = current_tag
          return if writer.nil? || writer == reader
          return if writer == writer_for(value)
          return if reader && allowed_tags(reader).include?(writer)
          emit(kind: :cross_request_read, sink: label, mechanism: :attr,
               writer: writer, reader: reader, storage: nil, key: :attr, value: value)
        end

        def writer_for(value)
          ValueTags.tag_of(value)
        end

        def detect_conflicting_write(mechanism, sink, key, tag, storage)
          prev = slot_tag(mechanism, sink, key, storage)
          return if prev.nil? || prev == tag
          stats[:cross_writes] += 1
          emit(kind: :cross_request_write, sink: sink, mechanism: mechanism,
               writer: prev, reader: tag, storage: storage, key: key)
        end

        # Slot tag bookkeeping: stored in the same scope as the slot itself, so
        # a tag never outlives the slot's own visibility.
        def record_slot(mechanism, sink, key, tag, storage)
          case mechanism
          when :thread_local
            fl_tags[[sink, key]] = tag
            fl_owners[[sink, key]] = { fiber: LeakScan::Context.fiber_id, tag: tag }
          when :thread_var, :thread_ivar
            tv_tags[[sink, key]] = tag
          else
            table = storage_tags(storage)
            table[[sink, key]] = tag if table
          end
        end

        def slot_tag(mechanism, sink, key, storage)
          case mechanism
          when :thread_local
            fl_tags[[sink, key]]
          when :thread_var, :thread_ivar
            tv_tags[[sink, key]]
          else
            table = storage_tags(storage)
            table && table[[sink, key]]
          end
        end

        # A shadow map per container object. Keyed by object_id in a plain
        # Hash: ObjectSpace::WeakMap on Ruby 2.6 needs a finalizer for BOTH
        # key and value, so it cannot hold these tables at all. The map is
        # bounded instead, so a long audit cannot grow it without limit.
        MAX_STORAGE_ENTRIES = 512

        def storage_tags(storage)
          return @storage_tags ||= {} if storage.nil?
          @storage_tag_map ||= {}
          table = @storage_tag_map[storage]
          unless table
            @storage_tag_map.shift while @storage_tag_map.size >= MAX_STORAGE_ENTRIES
            table = {}
            @storage_tag_map[storage] = table
          end
          table
        end

        # A request that finishes while a shared slot still carries its tag
        # has left state behind: the next request on the same thread/fiber will
        # read it unless it happens to overwrite it first. That is exactly the
        # shape of the incident, so report it -- deduped per sink, not per key.
        #
        # Tags themselves are kept (bounded), so the *next* request's read is
        # still attributed correctly even when the value is an untaggable
        # Integer id.
        # Residue is *potential*, not proof: a slot left behind is only a leak
        # if a later request reads it without writing first, and that case is
        # caught as cross_request_read/stale_state. So the (O(slots)) scan runs
        # only in hygiene mode. In normal audit mode a request end is O(1):
        # just drop this request's live-writer marker and prune if oversized.
        def collect_residue(req)
          tag = req.tag

          if residue_reporting?
            residue = []
            fl_tags.each { |(sink, key), t| residue << [:thread_local, sink, key] if t == tag }
            tv_tags.each { |(sink, key), t| residue << [:thread_var, sink, key] if t == tag }
            if @storage_tag_map
              @storage_tag_map.each_value do |table|
                table.each { |(sink, key), t| residue << [:class_level, sink, key] if t == tag }
              end
            end
            residue.group_by { |(m, s, _k)| [m, s] }.each do |(mechanism, sink), sites|
              emit(kind: :residue, sink: sink, mechanism: mechanism,
                   writer: tag, reader: nil, storage: sites.size,
                   key: sites.map { |x| x[2] }.uniq.first(3).inspect)
            end
          end

          if @live_writers
            @live_writers.each_value { |h| h.delete(tag) }
          end
          prune_tags! if (@prune_counter = (@prune_counter || 0) + 1) >= 256
          @prune_counter = 0 if @prune_counter >= 256
        end

        def residue_reporting?
          @residue_reporting == true
        end

        attr_writer :residue_reporting

        MAX_TAG_ENTRIES = 512

        def prune_tags!
          fl_tags.shift while fl_tags.size > MAX_TAG_ENTRIES
          tv_tags.shift while tv_tags.size > MAX_TAG_ENTRIES
          fl_owners.shift while fl_owners.size > MAX_TAG_ENTRIES
        end

        # -- reporting --------------------------------------------------------

        def emit(kind:, sink:, mechanism:, writer:, reader:, storage: nil,
                 key: nil, value: nil)
          storage_name = storage.is_a?(String) ? storage : nil
          ev = LeakEvent.new(
            kind: kind, sink: sink.to_s, mechanism: mechanism.to_s,
            writer: writer, reader: reader,
            storage: storage_name || (storage.is_a?(Integer) ? storage : nil),
            thread_id: Thread.current.object_id,
            fiber_id: LeakScan::Context.fiber_id,
            value_class: value && value.class.name,
            caller_hint: caller_hint
          )
          register(ev, key)
        end

        # One bucket per (kind, sink, mechanism). A long audit over a codebase
        # with thousands of distinct sink names, or a workload that manufactures
        # a new sink name per request, would otherwise grow this map without
        # bound. Duplicates are folded into the existing bucket's repeat count,
        # so dropping beyond the cap loses only the *tail* of a very long list
        # of distinct sinks -- and that is recorded, not silent.
        attr_writer :max_event_buckets

        def max_event_buckets
          @max_event_buckets ||= 2_000
        end

        def register(ev, key)
          bucket = @events[ev.dedup_key]
          if bucket
            bucket[:event].note_pair(ev.writer, ev.reader)
            return
          end
          if @events.size >= max_event_buckets
            @stats[:events_dropped] += 1
            return
          end
          ev.evidence = { key: key }
          @events[ev.dedup_key] = { event: ev }
        end

        def caller_hint
          loc = caller_locations.find do |l|
            path = l.path.to_s
            !path.include?("leakscan")
          end
          loc && "#{loc.path}:#{loc.lineno}"
        end

        def report
          @events.values.map { |b| b[:event] }.compact
        end

        def leaks
          report.reject { |e| e.kind == :unsynchronized_cache }
        end

        def leak_count
          leaks.size
        end

        def clear!
          reset!
        end

        # -- guards -------------------------------------------------------------

        # Container guards are AUDIT-ONLY, and that is a deliberate design
        # constraint rather than a limitation to paper over.
        #
        # Prepending a module to a Hash's singleton class routes every [] and
        # []= through a Ruby-level method plus a `super` call. On MRI 2.6 that
        # is roughly 7x slower even when the hook immediately returns, and no
        # amount of "return early" can recover a Ruby-level dispatch. Shipping
        # that in production would be exactly the throughput regression the
        # requirement forbids.
        #
        # So guards are installed only for an audit run (a dedicated process
        # that exits afterwards). In production only the ThreadHooks check is
        # live, and it is a single boolean. Measured in LeakScan::Perf.
        def guard(container, name:, mechanism: :class_level)
          return container if container.nil?
          return container unless container.respond_to?(:[]) && container.respond_to?(:[]=)
          already = guarded_registry[container.object_id]
          return container if already
          mod = GuardModule.build(name, mechanism)
          begin
            container.singleton_class.prepend(mod)
          rescue StandardError
            return container
          end
          guarded_registry[container.object_id] = { container: container, module: mod, name: name }
          @guarded_list ||= []
          @guarded_list << [container, mod]
          container
        end

        # There is no supported way to un-prepend a module on Ruby 2.6, so a
        # guard cannot be removed once installed (and its forwarding cost
        # cannot be reclaimed). Correct use is therefore structural, not
        # cleanup-based: guards belong to a dedicated audit process, which
        # exits afterwards. `guards_installed?` lets a deployment assert that
        # no guard leaked into a production boot.
        def guards_installed?
          !(@guarded_list || []).empty?
        end

        def install_container_guards!
          @storage_tag_map = {}
          @guarded = {}
          @guarded_list = []
        end

        def guarded_registry
          @guarded ||= {}
        end

      end

      # Builds a guard module per sink so the reported sink name is baked in
      # (no extra hash lookups on the hot path).
      module GuardModule
        module_function

        def build(name, mechanism)
          mod = Module.new do
            @__leakscan_guard_name = name
            class << self
              attr_reader :__leakscan_guard_name
            end

            define_method(:[]=) do |k, v|
              LeakScan::Runtime::Probe.on_write(mechanism: mechanism, sink: name,
                                                key: k, value: v, storage: object_id)
              super(k, v)
            end

            define_method(:[]) do |k|
              v = super(k)
              LeakScan::Runtime::Probe.on_read(mechanism: mechanism, sink: name,
                                               key: k, value: v, storage: object_id)
              v
            end

            define_method(:store) do |k, v|
              LeakScan::Runtime::Probe.on_write(mechanism: mechanism, sink: name,
                                                key: k, value: v, storage: object_id)
              super(k, v)
            end

            define_method(:fetch) do |k, *args, &blk|
              v = super(k, *args, &blk)
              LeakScan::Runtime::Probe.on_read(mechanism: mechanism, sink: name,
                                               key: k, value: v, storage: object_id)
              v
            end

            define_method(:dig) do |*keys|
              v = super(*keys)
              LeakScan::Runtime::Probe.on_read(mechanism: mechanism, sink: name,
                                               key: keys.first, value: v, storage: object_id)
              v
            end

            define_method(:values_at) do |*keys|
              vs = super(*keys)
              LeakScan::Runtime::Probe.on_read(mechanism: mechanism, sink: name,
                                               key: keys.first, value: vs.first, storage: object_id)
              vs
            end
          end
          mod
        end
      end

      # Prepended to Thread so Thread.current[:k], thread_variable_* and
      # instance_variable_* on Thread are visible. Fiber-local vs thread-wide
      # is preserved exactly: the hooks only record, never relocate.
      module ThreadHooks
        def [](key)
          value = super
          if LeakScan::Runtime::Probe.active? && !key.to_s.start_with?("__leakscan_")
            LeakScan::Runtime::Probe.on_read(mechanism: :thread_local,
                                             sink: "Thread.current[#{key.inspect}]",
                                             key: key, value: value)
          end
          value
        end

        def []=(key, value)
          result = super
          if LeakScan::Runtime::Probe.active? && !key.to_s.start_with?("__leakscan_")
            LeakScan::Runtime::Probe.on_write(mechanism: :thread_local,
                                              sink: "Thread.current[#{key.inspect}]",
                                              key: key, value: value)
          end
          result
        end

        def thread_variable_get(key)
          value = super
          if LeakScan::Runtime::Probe.active? && key.to_s !~ LeakScan::Runtime::Probe::RESERVED
            LeakScan::Runtime::Probe.on_read(mechanism: :thread_var,
                                             sink: "Thread#thread_variable(#{key.inspect})",
                                             key: key, value: value)
          end
          value
        end

        def thread_variable_set(key, value)
          result = super
          if LeakScan::Runtime::Probe.active? && key.to_s !~ LeakScan::Runtime::Probe::RESERVED
            LeakScan::Runtime::Probe.on_write(mechanism: :thread_var,
                                              sink: "Thread#thread_variable(#{key.inspect})",
                                              key: key, value: value)
          end
          result
        end

        def instance_variable_get(name)
          value = super
          if LeakScan::Runtime::Probe.active? && name.to_s !~ LeakScan::Runtime::Probe::RESERVED
            LeakScan::Runtime::Probe.on_read(mechanism: :thread_ivar,
                                             sink: "Thread##{name}",
                                             key: name, value: value)
          end
          value
        end

        def instance_variable_set(name, value)
          result = super
          if LeakScan::Runtime::Probe.active? && name.to_s !~ LeakScan::Runtime::Probe::RESERVED
            LeakScan::Runtime::Probe.on_write(mechanism: :thread_ivar,
                                              sink: "Thread##{name}",
                                              key: name, value: value)
          end
          result
        end
      end
    end
  end
end

LeakScan::Runtime::Probe.setup!
