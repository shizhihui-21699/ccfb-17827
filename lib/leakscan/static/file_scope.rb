# frozen_string_literal: true

require_relative "sexp"
require_relative "taint"

module LeakScan
  module Static
    # Walks one file's Ripper S-expression, tracking:
    #   * lexical scope (class / module / def / defs / sclass / class_eval),
    #     which decides whether `@ivar` is class-level or per-instance;
    #   * taint: which local variables hold request-derived values;
    #   * every write to / read from a process-wide or thread-wide sink.
    #
    # All facts are handed to Analyzer, which aggregates them into one finding
    # per sink (so `Thread.current[:current_user]` used in 12 files is one
    # finding with 12 evidence sites, not 12 findings).
    class FileScope
      attr_reader :analyzer, :path, :src, :lines

      def initialize(analyzer, path, source)
        @analyzer = analyzer
        @path = path
        @src = source
        @lines = source.lines
      end

      def run(sexp)
        ctx = {
          owner: "",
          class_level: true,
          request_time: false,
          locals: {},
          def_name: nil,
          self_is_class: true
        }
        visit_statements(sexp[1], ctx)
      end

      private

      # -- traversal ------------------------------------------------------

      def visit_statements(stmts, ctx)
        return unless stmts.is_a?(Array)
        stmts.each { |s| visit(s, ctx) }
      end

      def visit(node, ctx)
        return unless node.is_a?(Array)
        return if Sexp.token?(node)

        case node[0]
        when :class
          visit_class(node, ctx)
        when :module
          name = Sexp.const_path(node[1]) || "<anon>"
          owner = qualify(ctx[:owner], name)
          visit_statements(Sexp.body_parts(node[2])[0],
                           ctx.merge(owner: owner, class_level: true,
                                     request_time: false, locals: {},
                                     def_name: nil, self_is_class: true))
        when :sclass
          target = Sexp.const_path(node[1])
          owner = target && target != "self" ? qualify(ctx[:owner], target) : ctx[:owner]
          visit_statements(Sexp.body_parts(node[2])[0],
                           ctx.merge(owner: owner, class_level: true,
                                     request_time: false, locals: {},
                                     def_name: nil, self_is_class: true,
                                     singleton_scope: true))
        when :def
          name = Sexp.token_text(node[1])
          # `def name` inside `class << self` defines a class method.
          visit_def(node[2], node[3], ctx, name,
                    instance: !ctx[:singleton_scope])
        when :defs
          name = Sexp.token_text(node[3])
          visit_def(node[4], node[5], ctx, "self.#{name}", instance: false)
        when :assign
          handle_assign(node, ctx)
        when :opassign
          handle_opassign(node, ctx)
        when :massign
          handle_massign(node, ctx)
        when :binary
          handle_binary(node, ctx)
        when :method_add_block
          handle_block(node, ctx)
        when :aref
          unless record_known_store_read(node, ctx) ||
                 record_thread_local_aref_read(node, ctx)
            visit(node[1], ctx)
            visit(node[2], ctx)
          end
        when :call, :command_call, :method_add_arg, :command, :fcall, :vcall
          handle_call(node, ctx)
        when :var_ref
          handle_var_ref(node, ctx)
        when :const_path_ref
          tok = node[2]
          if tok.is_a?(Array) && tok[0] == :@const
            note_const_read(Sexp.const_path(node), ctx, node)
          end
          node.each { |c| visit(c, ctx) unless c.is_a?(Symbol) }
        else
          node.each do |child|
            next if child.is_a?(Symbol)
            visit(child, ctx)
          end
        end
      end

      def visit_class(node, ctx)
        name = Sexp.const_path(node[1]) || "<anon>"
        owner = qualify(ctx[:owner], name)
        body = Sexp.body_parts(node[3])[0]
        visit_statements(body, ctx.merge(owner: owner, class_level: true,
                                         request_time: false, locals: {},
                                         def_name: nil, self_is_class: true))
      end

      def visit_def(params, bodystmt, ctx, def_name, instance:)
        locals = {}
        params_node = params
        params_node = params_node[1] if params_node.is_a?(Array) && params_node[0] == :paren
        # Parameters are not request data by themselves; only names that shadow
        # well-known request accessors are marked.
        if params_node.is_a?(Array) && params_node[0] == :params
          collect_param_names(params_node).each do |pname|
            locals[pname] = taint_name?(pname)
          end
        end
        inner = ctx.merge(
          class_level: !instance,          # defs bodies run with self == class
          request_time: true,
          locals: locals,
          def_name: def_name,
          self_is_class: !instance,
          singleton_scope: false
        )
        visit_statements(Sexp.body_parts(bodystmt)[0], inner)
      end

      def collect_param_names(params)
        names = []
        each_param(params) do |tok|
          names << Sexp.token_text(tok) if tok.is_a?(Array) && tok[0] == :@ident
        end
        names
      end

      def each_param(node, &blk)
        return unless node.is_a?(Array)
        if Sexp.token?(node)
          yield node
          return
        end
        node.each do |c|
          next if c.is_a?(Symbol)
          if c.is_a?(Array)
            if Sexp.token?(c)
              yield c
            else
              each_param(c, &blk)
            end
          end
        end
      end

      # -- blocks (class_eval / define_method / Class.new / Struct.new) ----

      def handle_block(node, ctx)
        call = Sexp.call_of(node[1])
        block = node[2]
        return visit(node[1], ctx) && visit(block, ctx) if call.nil?

        name = call.name
        recv = call.receiver && Sexp.receiver_name(call.receiver)
        is_class_body =
          (name == :class_eval || name == :module_eval || name == :class_exec) ||
          (name == :new && %w[Class Module].include?(recv.to_s)) ||
          (name == :new && recv.to_s == "Struct") ||
          (name == :class_methods) ||
          (name == :included && recv.to_s == "ActiveSupport::Concern")

        if is_class_body
          target_owner =
            if call.receiver.is_a?(Array) && call.receiver[0] == :var_ref
              Sexp.const_path(call.receiver)
            end
          owner = target_owner ? qualify(ctx[:owner], target_owner) : ctx[:owner]
          block_body = block_body_of(block)
          visit_statements(block_body, ctx.merge(owner: owner, class_level: true,
                                                 request_time: false, locals: {},
                                                 def_name: nil, self_is_class: true))
          return
        end

        if name == :define_method
          mname = call.args[0] && Sexp.symbol_of(call.args[0])
          block_body = block_body_of(block)
          inner = ctx.merge(class_level: false, request_time: true,
                            locals: {}, def_name: (mname || "<dynamic>").to_s,
                            self_is_class: false)
          visit_statements(block_body, inner)
          return
        end

        # Ordinary block: locals are shared with the enclosing scope; a write
        # inside the block still happens at request time if we are in a method.
        block_body = block_body_of(block)
        visit(block_body, ctx.merge(request_time: ctx[:request_time]))
        visit(node[1], ctx) if call.args.nil? || call.args.empty?
      end

      def block_body_of(block)
        return nil unless block.is_a?(Array)
        case block[0]
        when :brace_block, :do_block
          block[2]
        else
          nil
        end
      end

      # -- assignments ----------------------------------------------------

      def handle_assign(node, ctx)
        target = node[1]
        value = node[2]
        handled_children = false
        case target[0]
        when :var_field
          handle_var_field_write(target[1], value, ctx, :assign)
          bind_local(target, value, ctx)
        when :aref_field
          handled_children = handle_aref_write(target, value, ctx, :assign)
        when :field
          handle_attr_write(target, value, ctx)
        else
          visit(target, ctx)
        end
        visit(value, ctx) unless handled_children
      end

      def handle_opassign(node, ctx)
        target = node[1]
        value = node[3]
        handled_children = false
        case target[0]
        when :var_field
          handle_var_field_write(target[1], value, ctx, :opassign)
          bind_local(target, value, ctx)
        when :aref_field
          handled_children = handle_aref_write(target, value, ctx, :opassign)
        when :field
          handle_attr_write(target, value, ctx)
        else
          visit(target, ctx)
        end
        visit(value, ctx) unless handled_children
      end

      def handle_massign(node, ctx)
        targets = node[1]
        if targets.is_a?(Array)
          targets.each do |t|
            next unless t.is_a?(Array)
            if t[0] == :aref_field
              handle_aref_write(t, nil, ctx, :assign, unknown: true)
            elsif t[0] == :var_field && t[1].is_a?(Array)
              if t[1][0] == :@ivar && ctx[:class_level]
                record_ivar(t[1], ctx, write: true, taint: false, unknown: true)
              end
            end
          end
        end
        node[2..-1].each { |c| visit(c, ctx) }
      end

      # -- variable writes -------------------------------------------------

      def handle_var_field_write(tok, value, ctx, kind)
        return unless tok.is_a?(Array)
        case tok[0]
        when :@cvar
          write_cvar(tok, value, ctx, kind)
        when :@ivar
          if ctx[:class_level]
            write_class_ivar(tok, value, ctx, kind)
          end
        when :@const
          write_const(tok, value, ctx, kind)
        when :@ident
          # local variable assignment: propagate taint, no sink
          nil
        end
      end

      def write_cvar(tok, value, ctx, _kind)
        owner = ctx[:owner].to_s
        name = Sexp.token_text(tok)
        key = "cvar|#{owner}|#{name}"
        sink = analyzer.record_sink(
          key, mechanism: :cvar, owner: owner, name: name.to_s,
          file: path, line: line_of(tok), container: classify(value)[:container]
        )
        info = classify(value)
        analyzer.note_declaration(
          sink, file: path, line: line_of(tok), column: column_of(tok),
          classification: info, source_line: line_text(line_of(tok))
        )
        value_taint_kind = taint_with_kind(value, ctx)[1]
        analyzer.note_write(
          sink, file: path, line: line_of(tok), column: column_of(tok),
          taint: value_taint_kind == :value,
          value_class: ctx[:request_time] ? :request_time : :load_time,
          source_line: line_text(line_of(tok)), key_node: nil
        )
        sink[:request_derived] ||= value_taint_kind == :value
        sink[:max_severity] = :critical if value_taint_kind == :value
      end

      def write_class_ivar(tok, value, ctx, _kind)
        owner = ctx[:owner].to_s
        name = Sexp.token_text(tok)
        key = "class_ivar|#{owner}|#{name}"
        info = classify(value)
        sink = analyzer.record_sink(
          key, mechanism: :class_ivar, owner: owner, name: name.to_s,
          file: path, line: line_of(tok), container: info[:container]
        )
        analyzer.note_declaration(
          sink, file: path, line: line_of(tok), column: column_of(tok),
          classification: info, source_line: line_text(line_of(tok))
        )
        value_kind = taint_with_kind(value, ctx)[1]
        frozen = info[:frozen]
        analyzer.note_write(
          sink, file: path, line: line_of(tok), column: column_of(tok),
          taint: value_kind == :value,
          value_class: frozen ? :load_time : (ctx[:request_time] ? :request_time : :load_time),
          source_line: line_text(line_of(tok)), key_node: nil
        )
        sink[:frozen_value] = true if frozen && sink[:writes].size == 1
        sink[:request_derived] ||= value_kind == :value
      end

      def write_const(tok, value, ctx, _kind)
        owner = ctx[:owner].to_s
        name = Sexp.token_text(tok)
        # A constant holding a class/module/struct is a type, not a cache.
        info = classify(value)
        return if %i[class_def class_ref].include?(info[:kind])

        key = "const|#{owner}|#{name}"
        sink = analyzer.record_sink(
          key, mechanism: :const, owner: owner, name: name.to_s,
          file: path, line: line_of(tok), container: info[:container]
        )
        analyzer.note_declaration(
          sink, file: path, line: line_of(tok), column: column_of(tok),
          classification: info, source_line: line_text(line_of(tok))
        )
        value_kind = taint_with_kind(value, ctx)[1]
        analyzer.note_write(
          sink, file: path, line: line_of(tok), column: column_of(tok),
          taint: value_kind == :value,
          value_class: info[:frozen] ? :load_time : (ctx[:request_time] ? :request_time : :load_time),
          source_line: line_text(line_of(tok)), key_node: nil
        )
        sink[:request_derived] ||= value_kind == :value
      end

      # Target is `CONTAINER[key]` or `@@cv[key]` etc.
      def handle_aref_write(target, value, ctx, _kind, unknown: false)
        recv = target[1]
        key_node = target[2]
        kind = unknown ? :none : taint_with_kind(value, ctx)[1]
        key_taint = key_node ? taint_with_kind(key_node, ctx)[0] : false
        # A cache keyed by ANY expression that is not request state is a cache,
        # not a "current request" slot: `CACHE[id]`, `CACHE[params[:id]]`,
        # `CACHE[:latest]`. Only a request-derived *value* (unkeyed) is the
        # severe shape.
        key_is_id = key_node ? !key_taint : false

        if recv.is_a?(Array) && recv[0] == :var_ref
          tok = recv[1]
          if tok.is_a?(Array)
            case tok[0]
            when :@cvar
              record_container_write(:cvar, Sexp.token_text(tok), ctx, tok, value,
                                     taint_value: kind == :value, key_taint: key_taint,
                                     key_is_id: key_is_id, key_node: key_node)
            when :@ivar
              if ctx[:class_level]
                record_container_write(:class_ivar, Sexp.token_text(tok), ctx, tok, value,
                                       taint_value: kind == :value, key_taint: key_taint,
                                       key_is_id: key_is_id, key_node: key_node)
              end
            when :@const
              record_container_write(:const, Sexp.token_text(tok), ctx, tok, value,
                                     taint_value: kind == :value, key_taint: key_taint,
                                     key_is_id: key_is_id, key_node: key_node)
            end
          end
        elsif recv.is_a?(Array) && recv[0] == :const_path_ref &&
              Sexp.const_path(recv) == "LeakScan::Context"
          # Writing into the *fixed* store is the remediation, not a finding.
          nil
        elsif recv.is_a?(Array) && recv[0] == :const_path_ref
          record_container_write(:const, Sexp.const_path(recv), ctx, nil, value,
                                 taint_value: kind == :value, key_taint: key_taint,
                                 key_is_id: key_is_id, key_node: key_node,
                                 const_path: Sexp.const_path(recv))
        end

        # Thread.current[:k] = v  -> fiber-local sink
        if recv.is_a?(Array)
          rn = Sexp.receiver_name(recv)
          if rn == "Thread.current"
            record_thread_local_write(key_node, value, ctx, kind == :value)
          elsif rn == "RequestStore.store"
            record_known_store_write("RequestStore.store", key_node, value, ctx, kind == :value)
          elsif rn == "Fiber"
            record_known_store_write("Fiber[]", key_node, value, ctx, kind == :value)
          elsif recv[0] == :call || recv[0] == :var_ref
            recv_call = Sexp.call_of(recv)
            if recv_call && recv_call.name == :store &&
               Sexp.receiver_name(recv_call.receiver) == "RequestStore"
              record_known_store_write("RequestStore.store", key_node, value, ctx, kind == :value)
            end
          end
        end

        visit(key_node, ctx) if key_node
        true
      end

      def record_container_write(mech, name, ctx, tok, value, taint_value:, key_taint:,
                                 key_is_id:, key_node:, const_path: nil)
        if mech == :const
          root = (const_path || name.to_s).split("::").first
          return if LeakScan::Static::Analyzer::NON_DATA_CONSTS.include?(root)
        end
        owner, cname =
          if mech == :const && const_path
            parts = const_path.split("::")
            [parts[0..-2].join("::"), parts[-1]]
          else
            [ctx[:owner].to_s, name.to_s]
          end
        key = "#{mech}|#{owner}|#{cname}"
        line = tok ? line_of(tok) : line_text_index(value)
        sink = analyzer.record_sink(
          key, mechanism: mech, owner: owner, name: cname,
          file: path, line: line || 0, container: classify(value)[:container]
        )
        analyzer.note_write(
          sink, file: path, line: line || 0, column: tok ? column_of(tok) : 0,
          taint: taint_value,
          value_class: ctx[:request_time] ? :request_time : :load_time,
          source_line: line_text(line || 0),
          key: key_is_id ? :id_keyed : (key_taint ? :tainted_key : nil)
        )
        # `keyed` means the sink behaves like a map rather than a
        # "current request" slot. It lowers urgency, but a request-derived
        # *value* is still request-derived.
        sink[:request_derived] ||= taint_value
        sink[:keyed] = true
        sink[:id_keyed] = true if key_is_id
        sink[:tainted_key] = true if key_taint
        # Record what the value expression looks like so PII severity has
        # something to match even when the source line is a bare call.
        sink[:value_sources] ||= []
        sink[:value_sources] << value_source_text(value) if value
      end

      # -- thread storage ---------------------------------------------------

      def record_thread_local_write(key_node, value, ctx, tainted)
        sym = key_node && Sexp.aref_key(key_node)
        label = sym ? "Thread.current[:#{sym}]" : "Thread.current[<dynamic>]"
        key = "thread_local|#{sym || '<dynamic>'}"
        sink = analyzer.record_sink(
          key, mechanism: :thread_local, owner: "<request scope>", name: label,
          file: path, line: line_of(key_node) || 0
        )
        analyzer.note_write(
          sink, file: path, line: line_of(key_node) || 0, column: column_of(key_node) || 0,
          taint: tainted, value_class: :request_time,
          source_line: line_text(line_of(key_node) || 0)
        )
        sink[:request_derived] ||= tainted
      end

      def record_thread_var_write(kind, key_node, value, ctx, tainted)
        sym = key_node && (Sexp.aref_key(key_node) || Sexp.symbol_of(key_node))
        label = sym ? "Thread#thread_variable_set(:#{sym})" : "Thread#thread_variable_set(<dynamic>)"
        key = "#{kind}|#{sym || '<dynamic>'}"
        sink = analyzer.record_sink(
          key, mechanism: kind == :thread_ivar ? :thread_ivar : :thread_var,
          owner: "<thread>", name: label,
          file: path, line: line_of(key_node) || 0
        )
        analyzer.note_write(
          sink, file: path, line: line_of(key_node) || 0, column: column_of(key_node) || 0,
          taint: tainted, value_class: :request_time,
          source_line: line_text(line_of(key_node) || 0)
        )
        sink[:request_derived] ||= tainted
      end

      def record_known_store_write(store, key_node, value, ctx, tainted)
        sym = key_node && Sexp.aref_key(key_node)
        label = "#{store}[#{sym ? ":#{sym}" : '<dynamic>'}]"
        key = "known_store|#{store}|#{sym || '<dynamic>'}"
        sink = analyzer.record_sink(
          key, mechanism: :known_store, owner: "<request scope>", name: label,
          file: path, line: line_of(key_node) || 0
        )
        analyzer.note_write(
          sink, file: path, line: line_of(key_node) || 0, column: column_of(key_node) || 0,
          taint: tainted, value_class: :request_time,
          source_line: line_text(line_of(key_node) || 0)
        )
        sink[:request_derived] ||= tainted
      end

      # -- attribute writes (class-level accessors) ------------------------

      def handle_attr_write(target, value, ctx)
        recv = target[1]
        setter = Sexp.token_text(target[3])
        attr = setter.sub(/=\z/, "")
        rn = Sexp.receiver_name(recv)

        if class_level_receiver?(rn, ctx)
          owner = (rn == "self" || rn == "self.class") ? ctx[:owner].to_s : rn
          key = "attr|#{owner}|#{attr}"
          sink = analyzer.record_sink(
            key, mechanism: :attr, owner: owner, name: attr,
            file: path, line: line_of(target) || 0
          )
          kind = taint_with_kind(value, ctx)[1]
          analyzer.note_write(
            sink, file: path, line: line_of(target) || 0, column: column_of(target) || 0,
            taint: kind == :value, value_class: :request_time,
            source_line: line_text(line_of(target) || 0)
          )
          sink[:request_derived] ||= kind == :value
          sink[:class_level] = true
        end
        visit(value, ctx)
      end

      # `self.current_user = x` inside a class body / def self. method writes
      # class-level state; the same syntax inside an instance method writes
      # instance state and is not a leak.
      def class_level_receiver?(rn, ctx)
        return false if rn.nil?
        if rn == "self"
          # `self.foo = x` is class-level only in class bodies / class methods.
          ctx[:self_is_class] == true
        elsif rn == "self.class"
          # `self.class.foo = x` is class-level from anywhere, including an
          # instance method -- this is the classic "current user on the class"
          # bug.
          true
        elsif rn =~ /\A[A-Z]/
          true
        else
          false
        end
      end

      # `self.current_user = x` sometimes appears as a plain setter call node.
      def handle_setter_call(call, node, ctx)
        name = call.name
        return false unless name && name.to_s.end_with?("=")
        rn = Sexp.receiver_name(call.receiver)
        return false unless class_level_receiver?(rn, ctx)
        attr = name.to_s.sub(/=\z/, "")
        owner = (rn == "self" || rn == "self.class") ? ctx[:owner].to_s : rn
        key = "attr|#{owner}|#{attr}"
        sink = analyzer.record_sink(key, mechanism: :attr, owner: owner, name: attr,
                                    file: path, line: line_of(node) || 0)
        value = call.args[0]
        kind = taint_with_kind(value, ctx)[1]
        analyzer.note_write(sink, file: path, line: line_of(node) || 0,
                            column: column_of(node) || 0, taint: kind == :value,
                            value_class: :request_time,
                            source_line: line_text(line_of(node) || 0))
        sink[:request_derived] ||= kind == :value
        sink[:class_level] = true
        true
      end

      # -- reads ------------------------------------------------------------

      def handle_var_ref(node, ctx)
        tok = node[1]
        return unless tok.is_a?(Array)
        case tok[0]
        when :@cvar
          note_cvar_read(Sexp.token_text(tok), ctx, node)
        when :@ivar
          note_ivar_read(Sexp.token_text(tok), ctx, node) if ctx[:class_level]
        when :@const
          # bare constant reference: only interesting if it is a known mutable
          # const; declaration is handled when we see the assignment.
          nil
        end
      end

      def handle_call(node, ctx)
        call = Sexp.call_of(node)
        return unless call

        case call.name
        when :attr_accessor, :attr_writer, :attr_reader, :class_attribute,
             :cattr_accessor, :cattr_writer, :cattr_reader, :mattr_accessor
          declare_attrs(call, ctx)
          return
        when :class_variable_set
          tok = call.args[0]
          sym = tok && Sexp.symbol_of(tok)
          if sym
            fake = [:@cvar, sym.to_s, [(line_of(node) || 0), 0]]
            write_cvar(fake, call.args[1], ctx, :assign)
          end
          return
        when :class_variable_get
          tok = call.args[0]
          sym = tok && Sexp.symbol_of(tok)
          note_cvar_read(sym.to_s, ctx, node) if sym
          return
        when :thread_variable_set
          record_thread_var_write(:thread_var, call.args[0], call.args[1], ctx,
                                  taint_with_kind(call.args[1], ctx)[1] == :value)
          visit_children(call, ctx)
          return
        when :thread_variable_get
          record_thread_var_read(:thread_var, call.args[0], ctx, node)
          return
        when :instance_variable_set
          # Thread.current.instance_variable_set(:@user, v)
          rn = Sexp.receiver_name(call.receiver)
          if rn == "Thread.current" || (call.receiver.nil? && ctx[:class_level] == false && thread_ctx?(call))
            record_thread_var_write(:thread_ivar, call.args[0], call.args[1], ctx,
                                    taint_with_kind(call.args[1], ctx)[1] == :value)
            return
          end
        end

        # setter invocation written as a normal call: obj.foo = x is :assign,
        # but `send(:foo=, x)` or Foo.foo=(x) shows up here.
        if handle_setter_call(call, node, ctx)
          visit_children(call, ctx)
          return
        end

        # mutations of a process-wide container at request time
        if LeakScan::Static::Analyzer::MUTATORS.include?(call.name)
          handle_mutator(call, node, ctx)
        end

        visit_children(call, ctx)
      end

      def handle_mutator(call, node, ctx)
        recv = call.receiver
        return unless recv.is_a?(Array)
        # `RequestStore.store` reads like a mutator name but takes no args;
        # only treat the call as a mutation when it has arguments or a block.
        return if call.args.empty? && call.block.nil? && call.kind != :command
        taint = call.args.any? { |a| taint_with_kind(a, ctx)[1] == :value }

        if recv[0] == :var_ref && recv[1].is_a?(Array)
          tok = recv[1]
          case tok[0]
          when :@cvar
            record_container_write(:cvar, Sexp.token_text(tok), ctx, tok, nil,
                                   taint_value: taint, key_taint: false,
                                   key_is_id: true, key_node: nil)
          when :@const
            record_container_write(:const, Sexp.token_text(tok), ctx, tok, nil,
                                   taint_value: taint, key_taint: false,
                                   key_is_id: true, key_node: nil)
          when :@ivar
            if ctx[:class_level]
              record_container_write(:class_ivar, Sexp.token_text(tok), ctx, tok, nil,
                                     taint_value: taint, key_taint: false,
                                     key_is_id: true, key_node: nil)
            end
          end
        elsif recv[0] == :const_path_ref
          record_container_write(:const, Sexp.const_path(recv), ctx, nil, nil,
                                 taint_value: taint, key_taint: false,
                                 key_is_id: true, key_node: nil,
                                 const_path: Sexp.const_path(recv))
        end
      end

      def handle_binary(node, ctx)
        op = node[2]
        if op == :<< || op == :concat
          recv = node[1]
          taint = taint_with_kind(node[3], ctx)[1] == :value
          if recv.is_a?(Array) && recv[0] == :var_ref && recv[1].is_a?(Array)
            tok = recv[1]
            case tok[0]
            when :@cvar
              record_container_write(:cvar, Sexp.token_text(tok), ctx, tok, nil,
                                     taint_value: taint, key_taint: false,
                                     key_is_id: true, key_node: nil)
            when :@const
              record_container_write(:const, Sexp.token_text(tok), ctx, tok, nil,
                                     taint_value: taint, key_taint: false,
                                     key_is_id: true, key_node: nil)
            end
          end
        end
        node.each { |c| visit(c, ctx) unless c.is_a?(Symbol) }
      end

      def declare_attrs(call, ctx)
        call.args.each do |arg|
          sym = Sexp.symbol_of(arg)
          next unless sym
          analyzer.declare_attr(ctx[:owner].to_s, sym.to_s) if analyzer.respond_to?(:declare_attr)
          # `class_attribute :current_user` also generates a class-level slot
          if call.name.to_s.include?("attribute") || call.name == :cattr_accessor
            key = "attr|#{ctx[:owner]}|#{sym}"
            analyzer.record_sink(key, mechanism: :attr, owner: ctx[:owner].to_s,
                                 name: sym.to_s, file: path, line: line_of(arg) || 0)
          end
        end
      end

      # -- read recording ---------------------------------------------------

      def note_cvar_read(name, ctx, node)
        owner = ctx[:owner].to_s
        key = "cvar|#{owner}|#{name}"
        sink = analyzer.record_sink(key, mechanism: :cvar, owner: owner, name: name.to_s,
                                    file: path, line: line_of(node) || 0)
        analyzer.note_read(sink, file: path, line: line_of(node) || 0,
                           column: column_of(node) || 0, taint: false,
                           source_line: line_text(line_of(node) || 0))
      end

      def note_ivar_read(name, ctx, node)
        owner = ctx[:owner].to_s
        key = "class_ivar|#{owner}|#{name}"
        sink = analyzer.record_sink(key, mechanism: :class_ivar, owner: owner, name: name.to_s,
                                    file: path, line: line_of(node) || 0)
        analyzer.note_read(sink, file: path, line: line_of(node) || 0,
                           column: column_of(node) || 0, taint: false,
                           source_line: line_text(line_of(node) || 0))
      end

      def note_const_read(const_path, ctx, node)
        return if const_path.nil?
        parts = const_path.split("::")
        return if parts.empty? || parts.last !~ /\A[A-Z_][A-Z0-9_]*\z/
        owner, name = parts.size == 1 ? [ctx[:owner].to_s, parts[0]] : [parts[0..-2].join("::"), parts[-1]]
        key = "const|#{owner}|#{name}"
        sink = analyzer.record_sink(key, mechanism: :const, owner: owner, name: name,
                                    file: path, line: line_of(node) || 0)
        analyzer.note_read(sink, file: path, line: line_of(node) || 0,
                           column: column_of(node) || 0, taint: false,
                           source_line: line_text(line_of(node) || 0))
      end

      def record_thread_var_read(kind, key_node, ctx, node)
        sym = key_node && Sexp.symbol_of(key_node)
        key = "#{kind}|#{sym || '<dynamic>'}"
        sink = analyzer.record_sink(
          key, mechanism: kind, owner: "<thread>",
          name: "Thread#thread_variable_get(:#{sym || '<dynamic>'})",
          file: path, line: line_of(node) || 0
        )
        analyzer.note_read(sink, file: path, line: line_of(node) || 0,
                           column: column_of(node) || 0, taint: false,
                           source_line: line_text(line_of(node) || 0))
      end

      # Thread.current[:k] read
      def note_thread_local_read(key_node, ctx, node)
        sym = key_node && Sexp.aref_key(key_node)
        key = "thread_local|#{sym || '<dynamic>'}"
        sink = analyzer.record_sink(
          key, mechanism: :thread_local, owner: "<request scope>",
          name: sym ? "Thread.current[:#{sym}]" : "Thread.current[<dynamic>]",
          file: path, line: line_of(node) || 0
        )
        analyzer.note_read(sink, file: path, line: line_of(node) || 0,
                           column: column_of(node) || 0, taint: false,
                           source_line: line_text(line_of(node) || 0))
      end

      # -- taint -------------------------------------------------------------

      # Returns [boolean, :value|:key|:none] where :key means "request-derived
      # only as a lookup key" (a legitimate keyed cache) and :value means the
      # stored value itself is request data.
      def taint_with_kind(node, ctx)
        return [false, :none] if node.nil?
        return [false, :none] if Sexp.token?(node)
        return [false, :none] unless node.is_a?(Array)

        case node[0]
        when :vcall
          name = Sexp.token_text(node[1])
          t = taint_local?(name, ctx) || taint_name?(name)
          [t, t ? :value : :none]
        when :var_ref
          tok = node[1]
          if tok.is_a?(Array) && tok[0] == :@ident
            name = Sexp.token_text(tok)
            t = taint_local?(name, ctx) || taint_name?(name)
            [t, t ? :value : :none]
          elsif tok.is_a?(Array) && tok[0] == :@ivar
            [tainted_ivar?(Sexp.token_text(tok)), tainted_ivar?(Sexp.token_text(tok)) ? :value : :none]
          else
            [false, :none]
          end
        when :const_ref, :top_const_ref, :const_path_ref
          [false, :none]
        when :string_literal, :@tstring_content
          # A plain literal is not request data; an interpolated string is a
          # :dyna_symbol-like case handled below via taint_any?.
          t = taint_any?(node, ctx)
          [t, t ? :value : :none]
        when :symbol_literal, :@symbol
          [false, :none]
        when :dyna_symbol
          # "user_#{params[:id]}" is request-derived
          t = taint_any?(node, ctx)
          [t, t ? :value : :none]
        when :hash, :bare_assoc_hash
          vals = hash_values(node)
          t = vals.any? { |v| taint_with_kind(v, ctx)[1] == :value }
          [t, t ? :value : :none]
        when :array
          elems = node[1]
          t = elems.is_a?(Array) && elems.any? { |e| taint_with_kind(e, ctx)[1] == :value }
          [t, t ? :value : :none]
        when :aref
          # `session[:user_id]` -> receiver tainted. `CACHE[params[:id]]` ->
          # receiver not tainted, so the *result* is not assumed tainted.
          recv_t = taint_with_kind(node[1], ctx)[1] == :value
          if recv_t
            [true, :value]
          else
            [false, :none]
          end
        when :binary
          t = taint_with_kind(node[1], ctx)[1] == :value ||
              taint_with_kind(node[3], ctx)[1] == :value
          [t, t ? :value : :none]
        when :begin, :paren, :return, :args_add_block, :arg_paren, :method_add_arg
          t = taint_any?(node, ctx)
          [t, t ? :value : :none]
        when :call, :command_call, :command, :fcall, :super, :yield
          call = Sexp.call_of(node)
          return [false, :none] unless call
          name = call.name.to_s
          # request accessors
          if taint_name?(call.name)
            return [true, :value]
          end
          # receiver taint -> result taint (current_user.medical_record)
          if call.receiver && taint_with_kind(call.receiver, ctx)[1] == :value
            return [true, :value]
          end
          # lookup/mapping functions propagate arg taint
          if call.args.any? { |a| taint_with_kind(a, ctx)[1] == :value }
            if %w[to_s to_i to_sym to_f dup clone freeze].include?(name)
              return [false, :none]
            end
            return [true, :value]
          end
          [false, :none]
        when :method_add_block
          return taint_with_kind(node[1], ctx)
        else
          t = taint_any?(node, ctx)
          [t, t ? :value : :none]
        end
      end

      def taint_any?(node, ctx)
        found = false
        Sexp.walk(node) do |n|
          next if found
          case n[0]
          when :vcall, :var_ref
            tok = n[1]
            if tok.is_a?(Array) && %i[@ident @const @ivar @cvar].include?(tok[0])
              nm = Sexp.token_text(tok)
              found = true if taint_name?(nm) || taint_local?(nm, ctx)
              found = true if tok[0] == :@ivar && tainted_ivar?(nm)
            end
          when :call, :command_call, :fcall
            call = Sexp.call_of(n)
            found = true if call && taint_name?(call.name)
          end
        end
        found
      end

      def taint_local?(name, ctx)
        ctx[:locals] && ctx[:locals][name] == true
      end

      def taint_name?(name)
        Taint.name?(name) || Taint.configured_name?(name)
      end

      def hash_values(node)
        return [] unless node.is_a?(Array)
        list = node[0] == :hash ? node[1] : node
        return [] unless list.is_a?(Array)
        assocs = list[0] == :assoclist_from_args ? list[1] : list
        return [] unless assocs.is_a?(Array)
        assocs.select { |a| a.is_a?(Array) && a[0] == :assoc_new }.map { |a| a[2] }
      end

      def id_like?(node)
        return false unless node.is_a?(Array)
        if node[0] == :aref
          return true if taint_with_kind(node[1], ctx = nil)[1] == :none # receiver not tainted
        end
        case node[0]
        when :call
          c = Sexp.call_of(node)
          return false unless c
          return %i[id to_i to_s to_param].include?(c.name)
        when :aref
          c = Sexp.call_of(node[1])
          return false unless c
          return %i[params session cookies].include?(c.name) rescue false
        else
          false
        end
      end

      # -- local binding ------------------------------------------------------

      def bind_local(target, value, ctx)
        return unless target.is_a?(Array) && target[0] == :var_field
        tok = target[1]
        return unless tok.is_a?(Array)
        t = taint_with_kind(value, ctx)[1] == :value
        case tok[0]
        when :@ident
          (ctx[:locals] ||= {})[Sexp.token_text(tok)] = t
        when :@ivar
          # Per-instance ivars are request-scoped, but remembering that they
          # hold request data lets us catch `Thread.current[:x] = @claim`.
          tainted_ivars[Sexp.token_text(tok)] = true if t
        end
      end

      def tainted_ivars
        @tainted_ivars ||= {}
      end

      def tainted_ivar?(name)
        @tainted_ivars && @tainted_ivars[name] == true
      end

      # -- classification -----------------------------------------------------

      # Classify the value stored in a sink so the analyzer can tell frozen
      # configuration apart from a mutable per-request cache.
      def classify(node)
        base = { kind: :unknown, container: :dyn, frozen: false }
        return base if node.nil?
        return base if Sexp.token?(node)
        return base unless node.is_a?(Array)

        case node[0]
        when :hash
          base.merge(kind: :mutable_literal, container: :hash)
        when :array
          { kind: :mutable_literal, container: :array, frozen: false }
        when :string_literal, :@int, :@float, :@rational, :@imaginary, :symbol_literal, :@symbol
          { kind: :immutable_literal, container: :scalar, frozen: true }
        when :const_ref, :top_const_ref, :const_path_ref
          { kind: :class_ref, container: :scalar, frozen: true }
        when :call, :method_add_arg, :command, :command_call, :fcall
          call = Sexp.call_of(node)
          return base unless call
          if call.name == :freeze
            inner = classify(call.receiver)
            return inner.merge(kind: :frozen_loaded, frozen: true)
          end
          if call.name == :new
            recv = Sexp.receiver_name(call.receiver)
            if recv == "Hash"
              return { kind: :mutable_ctor, container: :hash, frozen: false }
            elsif recv == "Array"
              return { kind: :mutable_ctor, container: :array, frozen: false }
            elsif %w[Set Concurrent::Map Concurrent::Hash].include?(recv.to_s)
              return { kind: :mutable_ctor, container: :map, frozen: false }
            elsif %w[Class Module].include?(recv.to_s)
              return { kind: :class_def, container: :scalar, frozen: true }
            elsif recv.to_s == "Struct"
              return { kind: :class_def, container: :scalar, frozen: true }
            else
              return { kind: :unknown, container: :scalar, frozen: false }
            end
          end
          if %i[load_file parse safe_load load to_h].include?(call.name)
            return { kind: :loaded, container: :dyn, frozen: false }
          end
          if %i[freeze deep_freeze].include?(call.name)
            return { kind: :frozen_loaded, container: :scalar, frozen: true }
          end
          { kind: :unknown, container: :scalar, frozen: false }
        when :opassign
          classify(node[3])
        when :begin
          stmts = Sexp.body_parts(node[1])[0]
          last = stmts && stmts.last
          last ? classify(last) : base
        when :method_add_block
          call = Sexp.call_of(node[1])
          if call && call.name == :new
            recv = Sexp.receiver_name(call.receiver)
            return { kind: :mutable_ctor, container: :hash, frozen: false } if recv == "Hash"
            return { kind: :class_def, container: :scalar, frozen: true } if %w[Class Struct].include?(recv.to_s)
          end
          base
        when :ifop, :if, :unless, :case
          base
        else
          base
        end
      end

      # -- misc ---------------------------------------------------------------

      def qualify(parent, name)
        return name if parent.nil? || parent.empty? || name.start_with?("::")
        name.start_with?("#{parent}::") ? name : "#{parent}::#{name}"
      end

      def line_of(node)
        Sexp.line_of(node)
      end

      def column_of(node)
        tok = Sexp.first_token(node)
        tok && Sexp.token_column(tok)
      end

      def line_text(index)
        return nil if index.nil? || index < 1
        (lines[index - 1] || "").strip
      end

      # Concatenated identifiers/constants/method names from a value subtree,
      # e.g. "Patient.find(...).medical_record" -> "Patient find medical_record".
      def value_source_text(node)
        toks = Sexp.depth_first_tokens(node)
        toks.map { |t| t[1].to_s }.join(" ")
      rescue StandardError
        ""
      end

      def line_text_index(value)
        line_of(value) || 0
      end

      def visit_children(call, ctx)
        call.args.each { |a| visit(a, ctx) }
        visit(call.receiver, ctx) if call.receiver.is_a?(Array)
      end

      def thread_ctx?(_call)
        false
      end

      def Thread_current_node?(node)
        node.is_a?(Array) && Sexp.receiver_name(node) == "Thread.current"
      end

      # Reads of Thread.current[:k] / RequestStore.store[:k] / Fiber[:k].
      def record_thread_local_aref_read(node, ctx)
        recv = node[1]
        key_node = node[2]
        return false unless recv.is_a?(Array)
        return false unless Sexp.receiver_name(recv) == "Thread.current"
        note_thread_local_read(key_node, ctx, node)
        true
      end

      # A namespace-style request store: LeakScan::Context[:user] = v /
      # LeakScan::Context[:user]. Reading *from* a fiber-safe store is not a
      # bug, so a bare read is ignored; a write is recorded so that a later
      # regression to a leaky store still shows up in the timeline.
      def record_known_store_read(node, _ctx)
        recv = node[1]
        return false unless recv.is_a?(Array) && recv[0] == :const_path_ref
        return false unless Sexp.const_path(recv) == "LeakScan::Context"
        true
      end

      def record_known_store_aref_read(node, ctx)
        recv = node[1]
        key_node = node[2]
        return false unless recv.is_a?(Array)
        rn = Sexp.receiver_name(recv)
        store = case rn
                when "RequestStore.store" then "RequestStore.store"
                when "Fiber" then "Fiber[]"
                else return false
                end
        sym = key_node && Sexp.aref_key(key_node)
        key = "known_store|#{store}|#{sym || '<dynamic>'}"
        sink = analyzer.record_sink(
          key, mechanism: :known_store, owner: "<request scope>",
          name: "#{store}[#{sym ? ":#{sym}" : '<dynamic>'}]",
          file: path, line: line_of(node) || 0
        )
        analyzer.note_read(sink, file: path, line: line_of(node) || 0,
                           column: column_of(node) || 0, taint: false,
                           source_line: line_text(line_of(node) || 0))
        true
      end
    end
  end
end
