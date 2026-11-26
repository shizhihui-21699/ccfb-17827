# frozen_string_literal: true

require "ripper"
require_relative "sexp"
require_relative "taint"
require_relative "finding"

module LeakScan
  module Static
    # Static analyzer for request-context leakage.
    #
    # What it looks for (rule ids are stable, the runtime uses the same ids):
    #
    #   LS001  Thread.current[:key]                 fiber-local storage
    #   LS002  Thread#thread_variable_* / Thread.current.instance_variable_*
    #                                               thread-wide storage
    #   LS003  class variable (@@name) holding request data
    #   LS004  class-level instance variable (@name in class scope / def self.)
    #   LS005  mutable constant used as a cache
    #   LS006  class-level accessor for per-request state
    #   LS007  third-party request store (RequestStore / Fiber[] / Thread-local gems)
    #   LS008  process-wide singleton holding request data
    #   LS009  dynamic code (class_eval/define_method with a string) not analyzed
    #   LS010  unparseable file
    #
    # Three things keep the signal clean:
    #
    #   1. Taint: a sink only becomes critical when something request-derived
    #      (current_user, params, session, cookies, ...) is stored in or read
    #      from it, or when a local known to be request-derived is.
    #   2. Classification: frozen literals and load-time frozen config are
    #      recognised as immutable and are not reported.
    #   3. Aggregation: a cache is reported once, at its hottest write site,
    #      with all other sites as evidence -- not once per line.
    class Analyzer
      MECHANISMS = {
        thread_local: "Thread.current[] (fiber-local)",
        thread_var: "Thread#thread_variable_* (thread-wide)",
        thread_ivar: "Thread instance variable (thread-wide)",
        cvar: "class variable",
        class_ivar: "class-level instance variable",
        const: "constant",
        attr: "class-level accessor",
        known_store: "third-party request store",
        singleton: "process-wide singleton"
      }.freeze

      # Containers whose whole point is to be mutated.
      MUTABLE_CTORS = {
        "Hash" => :hash, "Array" => :array, "Set" => :set,
        "ActiveSupport::HashWithIndifferentAccess" => :hash,
        "Concurrent::Map" => :map, "WeakMap" => :map
      }.freeze

      # Constants that name an API/namespace rather than a data container.
      NON_DATA_CONSTS = %w[
        Thread Fiber RequestStore LeakScan Rails Rack JSON YAML Marshal Logger
        ActiveSupport Redis ActiveRecord
      ].freeze

      MUTATORS = %i[
        << []= store merge! update push unshift concat clear delete_if
        keep_if transform_values! transform_keys! replace write set
      ].freeze

      def initialize(options = {})
        @options = options
        @min_severity = options.fetch(:min_severity, :medium)
        @findings = []
        @sinks = {}
        @exempt = []
        @source_cache = {}
        @allow_lines = {}
        @declared_attrs = {}
      end

      # Accessors declared via attr_accessor / class_attribute / cattr_*.
      def declare_attr(owner, name)
        (@declared_attrs[owner] ||= {})[name.to_s] = true
      end

      def attr_declared?(owner, name)
        table = @declared_attrs[owner]
        return false unless table
        table[name.to_s] || table[name.to_s.sub(/=\z/, "")]
      end

      def declared_attrs
        @declared_attrs
      end

      # Hook used by the runtime: a sink key -> descriptor, so the runtime can
      # instrument exactly the places the static pass found.
      def sink_descriptors
        @sinks.values.map do |s|
          {
            key: s[:key],
            mechanism: s[:mechanism],
            owner: s[:owner],
            name: s[:name],
            file: s[:file],
            line: s[:line],
            container: s[:container],
            request_derived: s[:request_derived]
          }
        end
      end

      def analyze_files(paths)
        paths.each { |p| analyze_file(p) }
        finalize
      end

      def analyze_file(path, source = nil)
        source ||= (File.read(path) rescue nil)
        if source.nil?
          add_parse_error(path, 0, "file could not be read")
          return self
        end
        @source_cache[path] = source
        @allow_lines[path] = scan_allow_directives(source)

        sexp = Ripper.sexp(source, path)
        if sexp.nil? || sexp[0] != :program
          err = begin
            Ripper.sexp(source) # second attempt with messages suppressed
            "syntax not understood by Ripper"
          rescue StandardError => e
            e.message
          end
          add_parse_error(path, 0, err)
          return self
        end

        FileScope.new(self, path, source).run(sexp)
        self
      end

      def finalize
        return self if @finalized
        @finalized = true
        emit_findings
        self
      end

      def findings
        finalize
        @findings.reject(&:allowed?)
      end

      def all_findings
        finalize
        @findings
      end

      def exempt_notes
        @exempt
      end

      # -- internal API used by FileScope ---------------------------------

      def record_sink(key, mechanism:, owner:, name:, file:, line:, container: nil)
        sink = (@sinks[key] ||= {
          key: key, mechanism: mechanism, owner: owner, name: name,
          file: file, line: line, container: container,
          writes: [], reads: [], declarations: [], request_derived: false,
          max_severity: :low, scopes: []
        })
        sink[:container] ||= container
        sink
      end

      def note_write(sink, file:, line:, column:, taint:, value_class:, source_line:, key_node: nil, key: nil)
        sink[:writes] << {
          file: file, line: line, column: column, taint: taint,
          value_class: value_class, source: source_line, key: key_node || key
        }
        sink[:request_derived] ||= taint
        sink[:line] = [sink[:line], line].min if sink[:writes].size == 1
      end

      def note_read(sink, file:, line:, column:, taint:, source_line:)
        sink[:reads] << { file: file, line: line, column: column, taint: taint, source: source_line }
        sink[:request_derived] ||= taint
      end

      def note_declaration(sink, file:, line:, column:, classification:, source_line:)
        sink[:declarations] << {
          file: file, line: line, column: column,
          classification: classification, source: source_line
        }
        sink[:container] ||= classification[:container]
      end

      def add_finding(finding)
        @findings << finding
      end

      def add_exempt(file, line, kind, reason)
        @exempt << { file: file, line: line, kind: kind, reason: reason }
      end

      def source_line(file, line)
        src = @source_cache[file]
        return nil if src.nil? || line.nil? || line < 1
        src.lines[line - 1].to_s.chomp.strip
      end

      def allowed_line?(file, line)
        dirs = @allow_lines[file]
        return false unless dirs
        return true if dirs[:file]
        dirs[:lines].include?(line)
      end

      private

      def scan_allow_directives(source)
        lines = {}
        file_allow = false
        source.each_line.with_index(1) do |text, idx|
          if text =~ /leakscan:\s*allow-file/
            file_allow = true
          elsif text =~ /leakscan:\s*allow(?:[\s-]+(\w+))?/
            rule = Regexp.last_match(1)
            (lines[idx] ||= []) << (rule ? rule.to_sym : :all)
          end
        end
        { file: file_allow, lines: lines }
      end

      # Emit one finding per sink, at the most incriminating site.
      def emit_findings
        @sinks.each_value do |sink|
          finding = build_sink_finding(sink)
          next if finding.nil?
          next unless severity_at_least?(finding.severity)
          @findings << finding
        end
      end

      def severity_at_least?(severity)
        Finding::SEVERITY_ORDER.fetch(severity, 99) <=
          Finding::SEVERITY_ORDER.fetch(@min_severity, 2)
      end

      def build_sink_finding(sink)
        tainted = sink[:request_derived]
        mech = sink[:mechanism]
        decl_classes = sink[:declarations].map { |d| d[:classification][:kind] }.uniq

        # A constant holding a service/client/repository object (Repo.new,
        # Logger.new) is not a data cache; shared is what it is for.
        if service_constant?(sink)
          add_exempt(sink[:file], sink[:line], mech,
                     "service object constructed at load time; shared by design")
          return nil
        end

        # Immutable, load-time-frozen configuration: not a leak.
        if immutable_only?(sink)
          add_exempt(sink[:file], sink[:line], mech,
                     "immutable (#{decl_classes.join(', ')}); cannot be mutated at request time")
          return nil
        end

        severity, confidence = classify_severity(mech, tainted, sink)
        return nil if severity.nil?

        worst =
          (sink[:writes].select { |w| w[:taint] }.first) ||
          sink[:writes].first ||
          sink[:declarations].first ||
          sink[:reads].first ||
          { file: sink[:file], line: sink[:line], column: 0 }

        if @options[:verbose]
          # keep going; report_all below decides which sinks survive
        end

        rule = rule_for(mech)
        rule = :LS009 if sink.dig(:declarations, 0, :classification, :kind) == :dynamic

        loc_file = worst[:file]
        loc_line = worst[:line]
        return nil if allowed_line?(loc_file, loc_line)

        evidence = sink[:writes].first(8).map { |w| format_evidence(w) }
        evidence += sink[:declarations].first(3).map { |d| format_evidence(d) }
        evidence = evidence.uniq
        tainted_writes = sink[:writes].count { |w| w[:taint] }

        Finding.new(
          rule: rule,
          severity: severity,
          file: loc_file,
          line: loc_line,
          column: worst[:column] || 0,
          scope: sink[:owner],
          sink: "#{sink[:name]}",
          sink_key: sink[:key].inspect,
          taint: tainted,
          confidence: confidence,
          evidence: evidence,
          message: message_for(sink, tainted, tainted_writes),
          detail: detail_for(sink, tainted, tainted_writes),
          fix: fix_for(sink, tainted)
        )
      end

      def immutable_only?(sink)
        decls = sink[:declarations]
        return false if decls.empty?
        return false if sink[:writes].any? { |w| w[:taint] }
        kinds = decls.map { |d| d[:classification][:kind] }
        return false unless kinds.all? { |k| k == :frozen_literal || k == :frozen_loaded || k == :immutable_literal || k == :config_hash_frozen }
        # any mutation at all invalidates the "frozen" claim
        sink[:writes].empty? || sink[:writes].all? { |w| w[:value_class] == :load_time }
      end

      def classify_severity(mech, tainted, sink)
        case mech
        when :cvar, :class_ivar, :const, :singleton, :attr
          if tainted
            # A slot or a *shared* slot. If every request-derived write goes
            # through an id/param key, it behaves like a shared cache: cross
            # request data is possible but not guaranteed the way an unkeyed
            # "last request" slot is. Still report, at lower urgency.
            if keyed_only?(sink)
              # A request-keyed map: cross-request data is possible if two
              # requests share a key, but it is not the "last request wins"
              # shape. The value being request-derived still makes it serious.
              [:high, :medium]
            elsif sink[:tainted_key]
              # Keyed by request data *and* holding request data: two requests
              # can collide on the same key. Report as critical.
              [:critical, :high]
            else
              [:critical, :high]
            end
          elsif pii_sink?(sink)
            # A shared map that holds patient/claim/payment data. Keyed or
            # not, it is an unbounded retention surface for sensitive data.
            [:medium, :medium]
          elsif mutable_container?(sink)
            # A mutable process-wide dictionary. Only interesting if it is
            # actually mutated; boot-time-filled dictionaries are fine.
            if mutated_at_request_time?(sink)
              [:low, :medium]
            else
              [:low, :low]
            end
          else
            [:low, :medium]
          end
        when :thread_var, :thread_ivar
          tainted ? [:critical, :high] : [:medium, :medium]
        when :thread_local
          tainted ? [:high, :high] : [:low, :medium]
        when :known_store
          [:medium, :low]
        else
          [:low, :low]
        end
      end

      SERVICE_CTORS = %w[new instance open build connect].freeze

      def service_constant?(sink)
        return false unless sink[:mechanism] == :const
        return false if sink[:keyed]
        sink[:writes].all? do |w|
          src = w[:source].to_s
          src =~ /\A\s*[A-Z][A-Za-z0-9_:]*\s*=\s*[A-Z][A-Za-z0-9_:]*\.(#{SERVICE_CTORS.join('|')})\b/ ? true : false
        end
      end

      # Does any write's source text mention a sensitive field?
      def pii_sink?(sink)
        sources = sink[:writes].map { |w| w[:source].to_s } + (sink[:value_sources] || [])
        sources.any? do |src|
          Taint::PII_NAMES.any? { |n| src.include?(n) } ||
            Taint::PII_SUFFIXES.any? { |n| src.include?(n) }
        end
      end

      # True when every write carries a non-request-derived lookup key (an
      # id, a symbol, a static key), i.e. it is used as a map rather than as a
      # "current request" slot.
      def keyed_only?(sink)
        return false if sink[:writes].empty?
        sink[:writes].all? { |w| w[:key] == :id_keyed }
      end

      def mutable_container?(sink)
        c = sink[:container]
        return true if %i[hash array set map mutable dyn].include?(c)
        sink[:declarations].any? { |d| %i[mutable].include?(d[:classification][:kind]) }
      end

      def mutated_at_request_time?(sink)
        # Writes inside a method body are request-time. Writes at class body /
        # boot are not.
        sink[:writes].any? { |w| w[:value_class] == :request_time }
      end

      # A sink's owner-less scope marker ("<thread>", "<request scope>")
      # makes for unreadable output; the sink name already says it.
      def rule_for(mech)
        case mech
        when :thread_local then :LS001
        when :thread_var, :thread_ivar then :LS002
        when :cvar then :LS003
        when :class_ivar then :LS004
        when :const then :LS005
        when :attr then :LS006
        when :known_store then :LS007
        when :singleton then :LS008
        else :LS009
        end
      end

      def message_for(sink, tainted, tainted_writes)
        mech = MECHANISMS.fetch(sink[:mechanism], sink[:mechanism].to_s)
        base = "#{sink[:name]} is #{mech} shared across requests"
        if tainted
          "#{base}; #{tainted_writes.positive? ? "#{tainted_writes} write(s)" : 'reads'} carry request-derived data " \
            "(cross-user disclosure risk under concurrent/fiber scheduling)"
        else
          "#{base}; no request-derived data observed yet, but it is the same shape as the incident"
        end
      end

      def detail_for(sink, tainted, tainted_writes)
        lines = []
        lines << "owner scope: #{sink[:owner]}"
        lines << "sink: #{sink[:name]} (#{sink[:mechanism]})"
        unless sink[:declarations].empty?
          d = sink[:declarations].first
          lines << "declared: #{d[:classification][:kind]} at #{d[:file]}:#{d[:line]}"
        end
        lines << "request-derived writes/reads: #{tainted_writes} write(s), " \
                 "#{sink[:reads].count { |r| r[:taint] }} read(s)"
        unless tainted
          lines << "note: not request-derived. If this is a config/metadata dictionary that is " \
                   "frozen or only filled at boot, add `# leakscan:allow` to silence it."
        end
        lines.join("\n")
      end

      def fix_for(sink, tainted)
        case sink[:mechanism]
        when :thread_local
          "Replace #{sink[:name]} with LeakScan::Context (fiber-safe, inherited by child " \
            "fibers). Reads of a fiber-local inside a new Fiber or Thread return nil today."
        when :thread_var, :thread_ivar
          "Thread#thread_variable_* is shared by every fiber on the thread. Move the value into " \
            "LeakScan::Context and read it at the point of use; never carry request state on the thread."
        when :cvar
          "Delete the class variable. If it is a real cache, key it by a stable id AND keep it " \
            "request-independent (or use a bounded, thread-safe cache); request state belongs in " \
            "LeakScan::Context."
        when :class_ivar
          "Delete the class-level memo. Replace with LeakScan::Context for per-request data, or with " \
            "an explicit, size-bounded cache keyed by id for shared immutable lookups."
        when :const
          "A mutable constant is process-wide. Either freeze it (immutable config is fine) or replace " \
            "it with a request-scoped structure / bounded cache."
        when :attr
          "A class-level accessor for per-request state is shared by all requests. Read it from " \
            "LeakScan::Context instead."
        when :known_store
          "RequestStore / Fiber[] is fiber-local; nested fibers, Enumerators and threads will not see it. " \
            "Use LeakScan::Context, which propagates across fiber/thread boundaries."
        when :singleton
          "A process-wide singleton holding request data is shared by all requests. Scope it to the request."
        else
          "Move request-scoped state into LeakScan::Context."
        end
      end

      def format_evidence(site)
        taint = site[:taint] ? " [request-derived]" : ""
        key = site[:key] ? " key=#{site[:key]}" : ""
        "#{site[:file]}:#{site[:line]} #{site[:source]}#{taint}#{key}"
      end

      def add_parse_error(file, line, msg)
        @findings << Finding.new(
          rule: :LS010, severity: :medium, file: file, line: line, column: 0,
          scope: "", sink: "file", sink_key: nil, taint: false,
          confidence: :low, evidence: [msg],
          message: "could not parse #{file}: #{msg}",
          detail: "Unparsed files are blind spots for the static scan.",
          fix: "Check the file parses with `ruby -c`; dynamic code generation (eval of a string, " \
               "ERB templates) should be reviewed by hand or instrumented at runtime."
        )
      end
    end
  end
end

require_relative "file_scope"
