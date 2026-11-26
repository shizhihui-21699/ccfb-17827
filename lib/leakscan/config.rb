# frozen_string_literal: true

module LeakScan
  # Repo-wide configuration, loaded from leakscan.yml (optional).
  #
  # The allowlist exists because "this class-level structure is legitimate"
  # is a decision only the team can make. Every entry must carry a reason and
  # an owner, so an allowlist cannot quietly become the incident again.
  class Config
    DEFAULT_PATHS = %w[app lib config].freeze
    DEFAULT_EXCLUDE = %w[vendor tmp log node_modules spec/fixtures].freeze

    AllowEntry = Struct.new(:file, :name, :reason, :owner, :expires, keyword_init: true)

    attr_reader :paths, :exclude, :taint_names, :taint_prefixes, :taint_suffixes,
                :allow, :min_severity, :server_models, :concurrency, :iterations

    def initialize(data = {})
      data ||= {}
      @paths = data.fetch("paths", DEFAULT_PATHS)
      @exclude = data.fetch("exclude", DEFAULT_EXCLUDE)
      @min_severity = data.fetch("min_severity", "medium").to_sym
      @taint_names = data.fetch("taint_names", [])
      @taint_prefixes = data.fetch("taint_prefixes", [])
      @taint_suffixes = data.fetch("taint_suffixes", [])
      @server_models = data.fetch("server_models", %w[fibers_1_thread pooled_threads pooled_fibers job_workers])
      @concurrency = data.fetch("concurrency", 8)
      @iterations = data.fetch("iterations", 4)
      @allow = build_allow(data.fetch("allow", []))
    end

    def self.load(path = "leakscan.yml")
      return new({}) unless File.file?(path)
      require "yaml"
      new(YAML.safe_load(File.read(path), permitted_classes: [], aliases: false) || {})
    end

    def self.default
      new({})
    end

    def configured_taint?
      !(@taint_names.empty? && @taint_prefixes.empty? && @taint_suffixes.empty?)
    end

    # Returns [entry, reason] when +sink+ is allowlisted, else nil.
    # An entry may be a full path, a path glob, or "path#SinkName".
    def allowed?(file, sink)
      allow.each do |entry|
        entry_file, entry_sink = split_entry(entry.file)
        next unless file_matches?(entry_file, file)
        next unless entry_sink.nil? || entry_sink == sink.to_s
        return entry
      end
      nil
    end

    def expired_allow
      today = Date.today
      allow.select { |e| e.expires && e.expires < today }
    end

    private

    def build_allow(list)
      list.map do |h|
        h = h.transform_keys(&:to_s) if h.is_a?(Hash)
        AllowEntry.new(
          file: h["file"], name: h["name"], reason: h["reason"] || "(no reason given)",
          owner: h["owner"] || "(unowned)",
          expires: h["expires"] ? Date.parse(h["expires"].to_s) : nil
        )
      end
    end

    def split_entry(entry)
      if entry.include?("#")
        file, sink = entry.split("#", 2)
        [file, sink]
      else
        [entry, nil]
      end
    end

    def file_matches?(pattern, file)
      return true if pattern == file
      File.fnmatch?(pattern, file, File::FNM_PATHNAME | File::FNM_EXTGLOB) ||
        File.fnmatch?(pattern, file.sub(%r{\A\./}, ""), File::FNM_PATHNAME | File::FNM_EXTGLOB)
    end
  end
end
