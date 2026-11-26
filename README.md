# LeakScan

A request-context leak detector and remediation toolkit for Ruby web apps.

It exists for one class of incident: **an application stores per-request state
(current user, patient, tenant, request id) somewhere shared, and under the
right concurrency model one request reads another's data.** Moving from a
thread-per-request server to a fiber-scheduling server makes this go from
"mostly works" to "patients see each other's medical records", because the
three storage mechanisms an app usually reaches for have three *different*
semantics, and only one of them fails visibly.

LeakScan finds those sinks statically, proves them at runtime under the server
models that matter, and ships a fiber-safe replacement for the pattern.

---

## Why each mechanism fails

On MRI, Ruby has three per-request-ish stores, and they are all wrong in
different ways:

| what the code does | actual scope | how it fails |
|---|---|---|
| `Thread.current[:user]` | **fiber-local** | a new `Fiber` (one per request, on a fiber server) does not inherit it → `nil` in child fibers, Enumerators, threads. On a *pooled* fiber, a value nobody reset survives into the next request. |
| `Thread.current.thread_variable_set(:user)` | **thread-wide** | every fiber on that thread shares it → request A reads request B's user. |
| `@@user` / `self.user =` / `@memo ||= user` at class level | **process-wide** | shared by every thread and fiber. Worst case, and the classic "last request wins" bug. |
| a mutable constant `CACHE` | **process-wide** | shared, unbounded; often also holds PHI for the life of the process. |
| `RequestStore.store` / `Fiber[]` | fiber-local | same failure as `Thread.current[]`, with more indirection. |

Ruby 2.6 also makes the diagnosis harder: `Thread.current[:k]` and
`Thread.current.thread_variable_get(:k)` look almost identical at the call
site and behave completely differently.

## What LeakScan does

Four pieces:

1. **`LeakScan::Context`** — a fiber-safe request context. One stack per fiber,
   swapped on `Fiber#resume`, inherited by child fibers, Enumerator fibers and
   spawned threads, cleared at request boundaries. This is the *fix*.
2. **Static analyzer** — parses with Ripper and reports every class-level /
   thread-level sink (rules LS001–LS010), with taint tracking so that frozen
   config and boot-time dictionaries are not reported, and per-sink aggregation
   so a slot used in 12 files is one finding with 12 evidence sites.
3. **Runtime probe** — tags each request and instruments storage, then reports
   cross-request reads *proven by identity*, plus a response oracle that catches
   leaks in sinks that cannot be hooked at all (a bare `@@last_patient` read
   inside a method body has no hook on MRI).
4. **Server-model harness** — runs the same workload under
   `fibers_1_thread`, `threads`, `pooled_threads`, `pooled_fibers` and
   `job_workers`. A defect invisible on one model is visible on another; a
   detector that only tests one model is how this class of bug ships.
   `job_workers` deliberately gives each job *no* ambient request: a job that
   reads thread state before writing it gets the previous job's value, which is
   the pooled-worker bug. Supply a separate job workload via
   `LeakScan.job_workload` when jobs need their own setup.

The two detectors are **reconciled per sink**: `confirmed` (both agree),
`static_unproven` (dataflow says request-derived, load test never proved it),
`oracle_confirmed` (static sink + wrong-identity responses, i.e. a sink that
cannot be hooked), `runtime_only` (static missed it — dynamic code),
`static_only` (no request data — probably legitimate).

---

## Install

No gem dependencies beyond the standard library (`ripper`, `json`).

```ruby
# Gemfile, if you vendor it
gem "leakscan", path: "vendor/leakscan"
```

```ruby
# config/application.rb — load the fix primitive everywhere
require "leakscan"
```

## Use

```bash
# 1. Static scan. No app boot required; safe to run on every commit.
bin/leakscan scan app lib config

# Gate CI on it (exit 1 if any critical finding)
bin/leakscan scan app --fail-on critical --format sarif > leakscan.sarif

# 2. Stress the app under every server model, with the runtime detector.
#    The workload is application-specific; see "Writing a workload".
bin/leakscan audit app \
  --require config/environment \
  --workload test/leakscan_workload.rb \
  --models fibers_1_thread,pooled_threads,pooled_fibers,job_workers

# 3. Generate a remediation checklist with before/after snippets.
bin/leakscan fix-plan app --out docs/context-leaks.md

# 4. Prove the fix did not cost throughput.
bin/leakscan bench --require config/environment --workload test/leakscan_workload.rb
```

Exit codes: `0` clean, `1` findings at/above `--fail-on`, `2` usage/tool error.
A CI gate can therefore tell "found a leak" from "leakscan itself broke".

## The fix: `LeakScan::Context`

```ruby
# A request boundary (Rack, Sinatra, Sidekiq, a custom server — all the same)
LeakScan::Context.with(LeakScan::Context::Request.new(data: { request_id: id })) do
  # ...
end

# Request-scoped state, anywhere downstream, including child fibers
LeakScan::Context[:current_user] = user
LeakScan::Context[:current_user]          # => user, on this fiber and its children
LeakScan::Context.require!(:current_user)  # raises if absent — catches "forgot to set it"

# Background jobs must never inherit a pooled worker's previous request:
ctx = LeakScan::Context::Bag.new(label: "job", data: { current_user: user })
LeakScan::Context.with(ctx) { do_work }
```

Properties, all tested:

* concurrent fibers on one thread never see each other's context;
* a child `Fiber`, an `Enumerator`'s internal fiber, and a `Thread.new` all
  inherit the creating request;
* `ensure`-based, so an exception cannot leave context behind;
* a pooled worker or fiber starts clean as long as the boundary pushes/pops.

For a real cache that must stay shared, use a **bounded** one — keyed by a
stable id, synchronized, storing immutable values:

```ruby
CACHE = LeakScan::BoundedCache.new(max_size: 512)
CACHE.fetch(claim_id) { Claim.find(claim_id).summary.freeze }
```

## Writing a workload

A workload is any callable that runs one request and can interleave:

```ruby
# test/leakscan_workload.rb
require_relative "../config/environment"

LeakScan.workload = lambda do |request, interleave|
  user  = User.find(request.id)         # distinct data per request
  claim = Claim.find(...)
  interleave.call                       # let another request run here
  render(user, claim)                   # may now see another request's state
end

# Optional but strongly recommended: the response oracle. Declare whose data
# the response must contain; the harness compares and reports wrong identities
# even for sinks it cannot instrument.
def LeakScan.workload.expects(response, _request)
  { viewer: response[:viewer], patient_name: response[:patient_name] }
end
```

`interleave.call` is the whole trick: without two requests in flight at the
same moment, slot-based leaks do not exist. On fiber models it yields; on
threaded models the OS provides interleaving.

## Rules

| id | finding |
|---|---|
| LS001 | `Thread.current[]` fiber-local request state |
| LS002 | `Thread#thread_variable_*` / Thread instance variables |
| LS003 | class variable holding request data |
| LS004 | class-level instance variable memoization |
| LS005 | mutable constant used as a cache |
| LS006 | class-level accessor for per-request state |
| LS007 | third-party request store (`RequestStore`, `Fiber[]`) |
| LS008 | process-wide singleton holding request data |
| LS009 | dynamically generated code (not analyzed) |
| LS010 | file could not be parsed |

## Keeping signal high

A leak report nobody reads is worthless, so:

* **Taint.** A sink is only critical when something request-derived
  (`current_user`, `params`, `session`, a local or ivar assigned from them) is
  stored in or read from it. A frozen config hash, a boot-time dictionary built
  from constants, and a service-object constant are classified and exempted.
* **Aggregation.** One finding per shared slot, at its most incriminating site,
  with the other sites as evidence.
* **Allowlist with accountability.** `leakscan.yml` entries need a reason and
  an owner, and can expire; an expired entry warns on every run.
* **Reconciliation.** Static and runtime findings are joined so you see
  "confirmed at runtime" separately from "static says this, nobody has proven
  it".

## Overhead

`bin/leakscan bench` (no arguments) measures the library's own cost with a
controlled pair of workloads that differ only in where per-request state lives,
each running ~11 microseconds of ordinary request work:

```
  LeakScan overhead (ns per request)
  ================================================================
    baseline                11269 ns  (same)     <- pre-fix, Thread.current[]
    context                 10463 ns  (same)     <- fixed, LeakScan::Context
    audit                   26909 ns  +138.8%    <- same app, detector enabled

    fix cost (remediated vs original, detector dormant): within noise
    audit cost (same app, detector enabled):              2.4x
```

The three questions have three different answers, and conflating them is how a
team ends up either shipping something slow or turning the tool off:

* **Does the fix cost throughput?** No. The cell that changes is where state
  lives; the request does the same work either way. Measured within noise.
* **Does the detector cost anything in production?** The detector is dormant:
  hooks exist but short-circuit on one boolean. That is folded into *every*
  row above (the hooks are prepended, so `baseline` already carries them),
  which is why `baseline` and `context` are the numbers to compare.
* **What does an audit cost?** ~2.4x, and it runs in a dedicated process. It is
  not a production configuration.

**Container guards are audit-only, by design.** Wrapping a shared Hash so every
`[]`/`[]=` passes through the probe costs ~7x even when the probe returns
immediately — prepending a module to a Hash's singleton class adds a Ruby-level
dispatch and a `super` on MRI, and that cannot be made free. So guards are
installed only by `leakscan audit`, which exits afterwards; a deployment can
assert `LeakScan::Runtime::Probe.guards_installed?` is false.

## Layout

```
lib/leakscan/context.rb              the fiber-safe context (the fix)
lib/leakscan/bounded_cache.rb        the sanctioned shared cache
lib/leakscan/static/                 Ripper-based analyzer
lib/leakscan/runtime/probe.rb        request tagging + storage hooks
lib/leakscan/runtime/oracle.rb       response-identity detector
lib/leakscan/runtime/harness.rb      server-model workload driver
lib/leakscan/runtime/instrumenter.rb static findings -> runtime guards
lib/leakscan/reconciler.rb           static × runtime per sink
lib/leakscan/perf.rb                 overhead measurement and gate
demo/claim_portal/                   the incident, reproduced
demo/claim_portal_fixed/             the same app, fixed
```

`bin/leakscan verify` runs the acceptance suite.
