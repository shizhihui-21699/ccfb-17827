# frozen_string_literal: true

require_relative "workloads"

LeakScan.workload = ClaimPortal::Workloads.claims_detail(count: 200)
LeakScanWorkload = LeakScan.workload

# Jobs run with no ambient request; the job establishes its own context.
LeakScan.job_workload = ClaimPortal::Workloads.audit_jobs(count: 200)
