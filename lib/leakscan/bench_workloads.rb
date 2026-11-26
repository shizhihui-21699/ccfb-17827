# frozen_string_literal: true

module LeakScan
  # Synthetic workloads for `leakscan bench`.
  #
  # The two workloads are identical except for *where per-request state lives*,
  # which is the only thing the tool changes. Each request does a realistic
  # amount of unrelated work (parsing, allocation, formatting) so the numbers
  # answer "what fraction of a request does this cost?" rather than measuring a
  # microbenchmark that is nothing but context access.
  #
  #   leaky_workload   Thread.current[] + a class-level hash  (the pre-fix shape)
  #   fixed_workload   LeakScan::Context                      (the post-fix shape)
  module BenchWorkloads
    ITEMS = 64
    LEAK_CACHE = {}

    # ~40 microseconds of representative work: build a small structure, map and
    # join it, and parse a number. Deliberately not optimized so it resembles an
    # ordinary controller action.
    def self.body(id)
      rows = Array.new(24) do |r|
        { id: id, row: r, label: "claim-#{id}-#{r}", amount: (id * r) % 9973 }
      end
      sum = rows.sum { |h| h[:amount] }
      rows.map { |h| "#{h[:label]}:#{h[:amount]}" }.join(",").bytesize + sum.to_s.length
    end

    def self.leaky_workload
      n = 0
      lambda do |_req, _interleave|
        n += 1
        i = n
        Thread.current[:current_user] = "user#{i}"
        Thread.current[:work] = { id: i }
        LEAK_CACHE[i % ITEMS] = Thread.current[:work]
        user = Thread.current[:current_user]
        LEAK_CACHE[i % ITEMS][:owner] = user
        [user.length, body(i)].sum
      end
    end

    def self.fixed_workload
      n = 0
      lambda do |_req, _interleave|
        n += 1
        i = n
        LeakScan::Context[:current_user] = "user#{i}"
        LeakScan::Context[:work] = { id: i }
        user = LeakScan::Context.require!(:current_user)
        work = LeakScan::Context.require!(:work)
        work[:owner] = user
        [user.length, body(i)].sum
      end
    end
  end
end
