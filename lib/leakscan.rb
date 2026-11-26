# frozen_string_literal: true

require_relative "leakscan/version"
require_relative "leakscan/context"
require_relative "leakscan/bounded_cache"

module LeakScan
  class << self
    # The workload used by `stress`/`audit` when a file does not define
    # LeakScanWorkload. It must respond to #call(request, interleave) and
    # optionally #expects(response, request).
    attr_accessor :workload

    # Optional: the remediated version of the same workload, used by `bench` to
    # prove the fix itself costs no throughput.
    attr_accessor :fixed_workload

    # Optional: a job workload, used for the :job_workers server model.
    #
    # Job workers are a fundamentally different execution model: they have NO
    # request context until the job establishes one. Reusing the request
    # workload for them would test the wrong thing (and, if the request
    # workload assumes a middleware boundary, error out). When nil, :job_workers
    # uses the main workload -- correct only if that workload does not require
    # an ambient request.
    attr_accessor :job_workload
  end
end
