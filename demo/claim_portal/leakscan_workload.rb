# frozen_string_literal: true

# Workload for `leakscan audit`.
#
# Protocol:
#   callable.call(request, interleave) -> response
#     request    : the probe's request object (responds to #id, #label)
#     interleave : call mid-request to let another request run
#   callable.expects(response, request) -> {field => expected value}
#     declares whose data the response must contain; feeds the response oracle.
#
# The pool is deliberately infinite: every request gets a distinct user, so a
# response carrying anyone else's data is provably wrong.

require_relative "workloads"

LeakScan.workload = ClaimPortal::Workloads.claims_detail(count: 200)
LeakScanWorkload = LeakScan.workload

LeakScan.job_workload = ClaimPortal::Workloads.audit_jobs(count: 200)
