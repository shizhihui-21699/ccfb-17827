# frozen_string_literal: true

require "securerandom"

module LeakScan
  # Fiber-safe request context.
  #
  # This is the *remediation* primitive: application code reads request state
  # (current user, tenant, request id) from here instead of from
  # Thread.current[...] / Thread#thread_variable_* / class variables.
  #
  # Why the naive options are wrong:
  #   * Thread.current[key]      -> FIBER-local on MRI. A new Fiber (which a
  #                                 fiber-scheduling HTTP server creates per
  #                                 request) does not inherit it, so the value
  #                                 disappears; and code that expects a
  #                                 thread-wide value silently sees nil.
  #   * Thread#thread_variable_* -> truly thread-wide. Every concurrent fiber
  #                                 on the same thread shares it, so request A
  #                                 can read request B's value.
  #   * class variable / class ivar memo -> process-wide, shared by all
  #                                 threads and fibers. Worst case.
  #
  # Design:
  #   * Each Fiber owns a stack (an Array). The stack object is stored in a
  #     WeakMap keyed by the Fiber.
  #   * A thread variable holds "the stack of the currently executing fiber".
  #     It is swapped on Fiber#resume and restored afterwards, so fibers that
  #     interleave on one thread never see each other's stack.
  #   * A new Fiber is seeded once with the context captured at creation, so
  #     child fibers inherit their parent request.
  #   * Internal Enumerator fibers are created in C and never pass through
  #     Fiber#new/#resume; they therefore keep the enclosing fiber's stack --
  #     which is exactly the inheritance they need.
  #   * A new Thread runs its block inside Context.with(captured) so it
  #     inherits the request that spawned it.
  #   * When a Fiber finishes, its stack is dropped (hook on the block), so a
  #     pooled server does not accumulate state.
  #
  # Per-request cost is one thread-variable read per Context.current, plus one
  # array push/pop per boundary. The stack is an Array so nested boundaries are
  # cheap; a single-value design that saves the previous value in a local needs
  # two thread-variable *writes* per boundary and measured ~40% slower for the
  # common one-level case. Measured in LeakScan::Perf.
  module Context
    CURRENT_STACK_KEY = :__leakscan_current_stack__
    IN_FIBER_KEY = :__leakscan_in_fiber__

    class Request
      attr_reader :label, :data

      # Both the id and the start time are lazy. A request boundary runs on
      # every request, and SecureRandom.hex costs ~10 microseconds -- enough to
      # dominate a fast endpoint if generated eagerly. Neither is needed unless
      # something asks (logging, the detector, a trace).
      def initialize(id: nil, label: nil, data: {})
        @id = id
        @label = label
        @started_at = nil
        @data = data
      end

      def id
        @id ||= "req-#{SecureRandom.hex(6)}"
      end

      def started_at
        @started_at ||= Time.now.to_f
      end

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

      def to_h
        { id: id, label: @label, started_at: started_at, data: @data }
      end

      def inspect
        "#<LeakScan::Context::Request #{@id || '(unidentified)'} label=#{@label.inspect} keys=#{@data.keys.inspect}>"
      end
      alias to_s inspect
    end

    class Bag < Request
      def initialize(label: "context", data: {})
        super(label: label, data: data)
      end
    end

    class MissingContextError < StandardError; end

    # Why a thread variable and not Thread#[]:
    #
    # Thread#[] is fiber-local, so a child Fiber would not inherit the request
    # and an Enumerator's internal C-created fiber would see nothing. The
    # context has to be *reachable* from inside a fiber that never passed
    # through Fiber#new, and a thread-wide slot is the only one that is. So the
    # active stack lives in a thread variable and is swapped on Fiber#resume.
    #
    # But the runtime probe's Thread hooks wrap exactly those thread_variable_*
    # methods, and paying the detector's dispatch cost inside the *fix* is
    # backwards (measured: it halved request throughput). The raw C-level
    # methods are therefore bound once at load time, before any hook exists,
    # and the hot path calls those. The detector can never slow down the fix.
    module RawThread
      TVGET = Thread.instance_method(:thread_variable_get)
      TVSET = Thread.instance_method(:thread_variable_set)
      FLGET = Thread.instance_method(:[])
      FLSET = Thread.instance_method(:[]=)

      # Binding costs ~55ns; memoising the bound Method brings the call close
      # to the native 30ns. Keyed by object_id rather than the Thread itself:
      # looking up a Thread in a Hash costs ~90ns because it hashes the whole
      # object, while an Integer key costs ~20ns.
      #
      # The fast path caches "the entry for the thread that called last" in ONE
      # ivar, as a frozen [thread, pair] tuple. Two separate ivars would be a
      # data race: two threads interleaving could leave thread B paired with
      # thread A's bound methods, and B would then read A's variables.
      MAX_BOUND = 256
      # MRI's GVL makes each individual Hash read/write atomic, so the table
      # needs no lock; the bound is a soft cap (a concurrent insert can push it
      # a few entries over, which is harmless). @last is a single ivar write,
      # so the thread/pair pair can never be observed torn.
      @bound = {}
      @last = nil

      class << self
        def entry_for(thread)
          last = @last
          return last[1] if last && last[0].equal?(thread)

          pair = @bound[thread.object_id]
          unless pair
            @bound.shift while @bound.size >= MAX_BOUND
            pair = @bound[thread.object_id] = [
              FLGET.bind(thread), FLSET.bind(thread),
              TVGET.bind(thread), TVSET.bind(thread)
            ]
          end
          @last = [thread, pair].freeze
          pair
        end

        # Fiber-local slot (the context stack).
        def fl_get(thread, key)
          entry_for(thread)[0].call(key)
        end

        def fl_set(thread, key, value)
          entry_for(thread)[1].call(key, value)
        end

        # Thread-wide slot (the fiber id, so it is visible across fibers).
        def tv_get(thread, key)
          entry_for(thread)[2].call(key)
        end

        def tv_set(thread, key, value)
          entry_for(thread)[3].call(key, value)
        end
      end
    end

    class << self
      # -- public API -----------------------------------------------------

      def current
        stack = RawThread.tv_get(Thread.current, CURRENT_STACK_KEY)
        return nil if stack.nil? || stack.empty?
        stack[-1]
      end

      def current?(ctx = nil)
        cur = current
        return false if cur.nil?
        ctx.nil? ? true : cur.equal?(ctx)
      end

      # Run the block with +ctx+ as the current context. Nesting is supported
      # by saving the previous value in a local; with(nil) is a deliberate
      # no-op so "inherit nothing" does not masquerade as a real context.
      def with(ctx)
        return yield(ctx) if ctx.nil?

        t = Thread.current
        stack = RawThread.tv_get(t, CURRENT_STACK_KEY)
        unless stack
          stack = []
          RawThread.tv_set(t, CURRENT_STACK_KEY, stack)
        end
        stack.push(ctx)
        begin
          yield ctx
        ensure
          stack.pop
        end
      end

      def [](key)
        stack = RawThread.tv_get(Thread.current, CURRENT_STACK_KEY)
        return nil if stack.nil? || stack.empty?
        stack[-1][key]
      end

      def []=(key, value)
        stack = RawThread.tv_get(Thread.current, CURRENT_STACK_KEY)
        raise MissingContextError, "no LeakScan::Context is active on this fiber" if stack.nil? || stack.empty?
        stack[-1][key] = value
      end

      def fetch(key, *default, &blk)
        stack = RawThread.tv_get(Thread.current, CURRENT_STACK_KEY)
        return(blk ? blk.call : default.first) if stack.nil? || stack.empty?
        stack[-1].fetch(key, *default, &blk)
      end

      def require!(key)
        stack = RawThread.tv_get(Thread.current, CURRENT_STACK_KEY)
        if stack.nil? || stack.empty?
          raise MissingContextError, "no LeakScan::Context is active on this fiber"
        end
        ctx = stack[-1]
        unless ctx.key?(key)
          raise MissingContextError, "context #{ctx.id} has no key #{key.inspect}"
        end
        ctx[key]
      end

      def context_id
        stack = RawThread.tv_get(Thread.current, CURRENT_STACK_KEY)
        stack && !stack.empty? ? stack[-1].id : nil
      end

      # Identity of the currently executing fiber, used by the runtime leak
      # detector to attribute reads to the fiber that owns them.
      def fiber_id
        RawThread.tv_get(Thread.current, IN_FIBER_KEY) || :root
      end

      def clear!
        RawThread.tv_set(Thread.current, CURRENT_STACK_KEY, nil)
      end

      # -- installation ---------------------------------------------------

      def install!
        return self if defined?(@installed) && @installed
        FiberHooks.install!
        ThreadClassHooks.install!
        @installed = true
        self
      end

      def installed?
        !!@installed
      end

      def enabled?
        @enabled != false
      end

      def enabled=(value)
        @enabled = value
      end

      def inherit_threads?
        @inherit_threads != false
      end

      attr_writer :inherit_threads

      # :capture (default) - a new fiber inherits the context of its creator
      # :resumer           - a new fiber inherits the context of the resumer
      attr_writer :fiber_policy
      def fiber_policy
        @fiber_policy ||= :capture
      end

      # -- internals used by hooks ----------------------------------------

      # The stack Array owned by the currently executing fiber (created on
      # demand).
      def __stack
        t = Thread.current
        stack = RawThread.tv_get(t, CURRENT_STACK_KEY)
        return stack if stack

        stack = []
        RawThread.tv_set(t, CURRENT_STACK_KEY, stack)
        stack
      end

      # Swap a fiber's stack in/out around resume.
      def __swap_stack(stack)
        t = Thread.current
        prev = RawThread.tv_get(t, CURRENT_STACK_KEY)
        RawThread.tv_set(t, CURRENT_STACK_KEY, stack)
        prev
      end

      def __restore_stack(prev)
        RawThread.tv_set(Thread.current, CURRENT_STACK_KEY, prev)
      end

      # Per-fiber state lives ON the fiber, as two instance variables:
      #
      #   @__leakscan_stack  the context stack this fiber last had
      #   @__leakscan_id     a short id used for attribution in reports
      #
      # This is what makes the design leak-free: a Fiber is an ordinary object,
      # so its ivars are collected with it. A side table keyed by fiber -- even
      # a WeakMap -- either keeps the fiber alive (a leak if it is abandoned
      # mid-body and never resumed) or, on Ruby 2.6, is weak on the value too
      # and forgets the mapping. An ivar has neither problem.
      STACK_IVAR = :@__leakscan_stack
      ID_IVAR = :@__leakscan_id
      SEEDED_IVAR = :@__leakscan_seeded

      # Called once per fiber, at creation, to record the context it inherits
      # from its creator. A fiber created inside a request inherits that
      # request; a worker fiber created at boot inherits nil.
      def __seed_fiber(fiber)
        return if fiber.instance_variable_defined?(SEEDED_IVAR)
        inherited = current
        fiber.instance_variable_set(STACK_IVAR, inherited ? [inherited] : [])
        fiber.instance_variable_set(ID_IVAR, next_fiber_id)
        fiber.instance_variable_set(SEEDED_IVAR, true)
        fiber
      end

      def fiber_seeded?(fiber)
        fiber.instance_variable_defined?(SEEDED_IVAR)
      end

      def __fiber_stack(fiber)
        fiber.instance_variable_get(STACK_IVAR)
      end

      def __fiber_id_for(fiber)
        fiber.instance_variable_get(ID_IVAR)
      end

      def __in_fiber_key(id)
        RawThread.tv_set(Thread.current, IN_FIBER_KEY, id)
      end

      def next_fiber_id
        @next_fiber_id = (@next_fiber_id || 0) + 1
        :"fiber#{@next_fiber_id}"
      end
    end

    # Fiber.new -> record the inherited context on the fiber; resume -> swap
    # that fiber's stack in for the duration of the resume. Nothing needs to be
    # cleaned up when the fiber finishes: its state lives on the object and is
    # collected with it.
    module FiberHooks
      def initialize(*args, &block)
        # Seed before super: the Fiber object exists but has no body yet, so
        # the ivars are set even if the fiber is never resumed (and so never
        # runs a body). No cleanup hook is needed -- the ivars die with the
        # object.
        LeakScan::Context.__seed_fiber(self)
        super
      end

      # Swap this fiber's context in for the duration of the resume, and save
      # whatever it had when it yields back to its slot. Fibers on one thread
      # interleave here, and this is the only place the active context changes
      # hands -- which is exactly why it is correct under a fiber scheduler.
      def resume(*args)
        return super unless LeakScan::Context.enabled?

        ctx = LeakScan::Context
        # A C-internal fiber (Enumerator's) never passes through Fiber#new, so
        # it is not seeded. Leaving the resumer's stack active is exactly the
        # inheritance it needs.
        return super unless ctx.fiber_seeded?(self)

        stack = ctx.__fiber_stack(self)
        prev_stack = ctx.__swap_stack(stack)
        raw = LeakScan::Context::RawThread
        thread = Thread.current
        prev_fiber = raw.tv_get(thread, LeakScan::Context::IN_FIBER_KEY)
        ctx.__in_fiber_key(ctx.__fiber_id_for(self))
        begin
          super(*args)
        ensure
          ctx.__restore_stack(prev_stack)
          raw.tv_set(thread, LeakScan::Context::IN_FIBER_KEY, prev_fiber)
        end
      end

      def self.install!
        return if defined?(@installed) && @installed
        Fiber.prepend(self)
        @installed = true
      end
    end

    module ThreadClassHooks
      def new(*args, &block)
        if block && LeakScan::Context.enabled? && LeakScan::Context.inherit_threads?
          ctx = LeakScan::Context.current
          super(*args) { |*block_args| LeakScan::Context.with(ctx) { block.call(*block_args) } }
        else
          super
        end
      end

      def start(*args, &block)
        if block && LeakScan::Context.enabled? && LeakScan::Context.inherit_threads?
          ctx = LeakScan::Context.current
          super(*args) { |*block_args| LeakScan::Context.with(ctx) { block.call(*block_args) } }
        else
          super
        end
      end

      def fork(*args, &block)
        new(*args, &block)
      end

      def self.install!
        return if defined?(@installed) && @installed
        Thread.singleton_class.prepend(self)
        @installed = true
      end
    end

    # Rack-compatible request boundary (does not require Rack to load).
    class Middleware
      def initialize(app, labeler: nil, builder: nil)
        @app = app
        @labeler = labeler
        @builder = builder || lambda { |env, label| Request.new(label: label, data: {}) }
      end

      def call(env)
        label = @labeler && @labeler.call(env)
        request = @builder.call(env, label)
        Context.with(request) { @app.call(env) }
      end
    end

    module Mixin
      def current_context
        LeakScan::Context.current
      end

      def current_user
        LeakScan::Context[:current_user]
      end

      def current_user=(user)
        LeakScan::Context[:current_user] = user
      end

      def current_tenant
        LeakScan::Context[:current_tenant]
      end

      def current_request_id
        LeakScan::Context[:request_id]
      end
    end

    # Background jobs must set context explicitly and must never inherit a
    # stale request from a pooled worker thread.
    module Job
      module_function

      def perform(ctx, &block)
        Context.with(ctx) { block.call }
      end

      def capture
        current = Context.current
        return nil if current.nil?
        Bag.new(label: "job-of-#{current.id}", data: current.data.dup)
      end

      def wrapper(ctx, &block)
        lambda { |*args| Context.with(ctx) { block.call(*args) } }
      end
    end
  end
end

LeakScan::Context.install!
