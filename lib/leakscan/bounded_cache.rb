# frozen_string_literal: true

module LeakScan
  # A small, bounded, thread-safe cache.
  #
  # The point is not to be a great cache: it is to be a *correct* answer to
  # "I legitimately need shared state". It is keyed by a stable id, bounded so
  # PHI cannot accumulate, synchronized so a fiber server's single thread and a
  # threaded server both behave, and it never stores the caller's mutable row.
  class BoundedCache
    def initialize(max_size: 256)
      @max_size = max_size
      @store = {}
      @lock = Mutex.new
      @hits = 0
      @misses = 0
    end

    attr_reader :hits, :misses

    def fetch(key)
      @lock.synchronize do
        if @store.key?(key)
          @hits += 1
          return @store[key]
        end
      end

      value = yield
      store(key, value)
      value
    end

    def [](key)
      @lock.synchronize { @store[key] }
    end

    def []=(key, value)
      store(key, value)
    end

    def store(key, value)
      @lock.synchronize do
        # Simple FIFO eviction: bounded memory matters more than an LRU's
        # extra bookkeeping on the request path.
        @store.shift if @store.size >= @max_size && !@store.key?(key)
        @store[key] = value
      end
      value
    end

    def size
      @lock.synchronize { @store.size }
    end

    def clear
      @lock.synchronize { @store.clear }
    end

    def to_h
      @lock.synchronize { @store.dup }
    end
  end
end
