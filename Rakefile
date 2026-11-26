# frozen_string_literal: true

require "rake/testtask"

Rake::TestTask.new(:test) do |t|
  t.libs << "test" << "lib"
  t.test_files = FileList["test/test_*.rb"]
  t.warning = false
end

desc "Static scan of the demo app"
task :scan do
  ruby "-Ilib bin/leakscan scan demo/claim_portal/app"
end

desc "End-to-end audit of the vulnerable demo"
task :audit do
  ruby "-Ilib bin/leakscan audit demo/claim_portal/app " \
       "--workload demo/claim_portal/leakscan_workload.rb " \
       "--require demo/claim_portal/app/config/app.rb " \
       "--models fibers_1_thread,pooled_threads,pooled_fibers " \
       "--concurrency 8 --iterations 6 || true"
end

desc "Measure detector overhead"
task :bench do
  ruby "-Ilib bin/leakscan bench " \
       "--workload demo/claim_portal/leakscan_workload.rb " \
       "--require demo/claim_portal/app/config/app.rb " \
       "--concurrency 8 --iterations 300"
end

task default: :test
