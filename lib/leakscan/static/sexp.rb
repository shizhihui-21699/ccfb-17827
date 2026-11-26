# frozen_string_literal: true

module LeakScan
  module Static
    # Thin, defensive helpers over Ripper's S-expression output.
    #
    # Ripper node shapes differ per syntactic form (call vs command vs fcall,
    # with or without parentheses, with or without a block). Everything else
    # in the analyzer goes through the normalized `Call` struct below, so the
    # rules never have to care.
    module Sexp
      Call = Struct.new(:kind, :name, :receiver, :args, :block, :node) do
        def line
          LeakScan::Static::Sexp.first_token(node)[2][0]
        end

        def column
          LeakScan::Static::Sexp.first_token(node)[2][1]
        end
      end

      module_function

      def node?(obj)
        obj.is_a?(Array) && obj[0].is_a?(Symbol) && !token?(obj)
      end

      def type(obj)
        obj.is_a?(Array) ? obj[0] : nil
      end

      def token?(obj)
        obj.is_a?(Array) && obj[0].is_a?(Symbol) && obj[0].to_s.start_with?("@")
      end

      def token_text(tok)
        tok[1].to_s
      end

      def token_line(tok)
        tok[2] && tok[2][0]
      end

      def token_column(tok)
        tok[2] && tok[2][1]
      end

      # Left-most token of a subtree, used for "where does this expression
      # start". For a call node that is the receiver or the method name.
      def first_token(obj)
        return nil if obj.nil?
        return obj if token?(obj)
        return nil unless obj.is_a?(Array)
        obj.each do |child|
          next if child.is_a?(Symbol)
          found = first_token(child)
          return found if found
        end
        nil
      end

      def line_of(obj)
        tok = first_token(obj)
        tok && token_line(tok)
      end

      # Pre-order traversal. Children that are plain arrays of nodes (e.g. a
      # statement list) are descended into transparently.
      def walk(obj, &blk)
        return unless obj.is_a?(Array)
        if token?(obj)
          return
        end
        yield obj
        obj.each do |child|
          next if child.is_a?(Symbol)
          walk(child, &blk)
        end
      end

      def statements(bodystmt)
        return [] unless bodystmt.is_a?(Array) && bodystmt[0] == :bodystmt
        body = bodystmt[1]
        return [] if body.nil?
        body.is_a?(Array) && body[0] != :void_stmt ? body : []
      end

      def body_parts(bodystmt)
        return [[], nil, nil, nil] unless bodystmt.is_a?(Array) && bodystmt[0] == :bodystmt
        stmts = bodystmt[1]
        stmts = [] if stmts.nil? || (stmts.is_a?(Array) && stmts[0] == :void_stmt)
        [stmts, bodystmt[2], bodystmt[3], bodystmt[4]]
      end

      # Normalize any call-ish node. Returns nil when the node is not a call.
      def call_of(obj)
        return nil unless obj.is_a?(Array)
        case obj[0]
        when :method_add_block
          call = call_of(obj[1])
          return nil unless call
          call.block = obj[2]
          call.node = obj
          call
        when :method_add_arg
          call = call_of(obj[1])
          return nil unless call
          call.args = arg_list(obj[2])
          call.node = obj
          call
        when :call
          Call.new(:call, ident_text(obj[3]), obj[1], [], nil, obj)
        when :command_call
          Call.new(:command_call, ident_text(obj[3]), obj[1], arg_list(obj[4]), nil, obj)
        when :command
          Call.new(:command, ident_text(obj[1]), nil, arg_list(obj[2]), nil, obj)
        when :fcall, :vcall
          Call.new(obj[0], ident_text(obj[1]), nil, [], nil, obj)
        when :aref
          Call.new(:aref, :[], obj[1], arg_list(obj[2]), nil, obj)
        when :aref_field
          Call.new(:aref_field, :[], obj[1], arg_list(obj[2]), nil, obj)
        when :field
          Call.new(:setter, :"#{ident_text(obj[3])}=", obj[1], [], nil, obj)
        when :super
          Call.new(:super, :super, nil, arg_list(obj[1]), nil, obj)
        when :zsuper
          Call.new(:super, :super, nil, [], nil, obj)
        when :yield0
          Call.new(:yield, :yield, nil, [], nil, obj)
        when :yield
          Call.new(:yield, :yield, nil, arg_list(obj[1]), nil, obj)
        end
      end

      def arg_list(obj)
        return [] if obj.nil?
        case obj[0]
        when :arg_paren
          arg_list(obj[1])
        when :args_add_block
          list = obj[1]
          list = [] unless list.is_a?(Array)
          list
        when :bare_assoc_hash, :hash
          [obj]
        when :args_add_star
          arg_list(obj[1])
        when Array
          obj
        else
          [obj]
        end
      end

      def ident_text(tok)
        return nil unless tok.is_a?(Array)
        # [:@ident, "name", [line, col]] or [:@const, ...] etc.
        if token?(tok)
          tok[1].to_sym
        else
          nil
        end
      end

      # :user / :"user-id" / "user".to_sym
      def symbol_of(obj)
        return nil unless obj.is_a?(Array)
        case obj[0]
        when :symbol_literal
          inner = obj[1]
          if inner && inner[0] == :symbol
            tok = inner[1]
            return token_text(tok).to_sym if token?(tok)
          elsif token?(inner)
            return token_text(inner).to_sym
          end
          nil
        when :symbol
          tok = obj[1]
          tok = tok[0] if tok.is_a?(Array) && !token?(tok)
          return token_text(tok).to_sym if token?(tok)
          nil
        when :dyna_symbol
          nil # interpolated symbol: not a static key
        when :string_literal
          str = literal_string(obj)
          str && str.to_sym
        when :@label
          token_text(obj).sub(/:\z/, "").to_sym
        when :@ident
          token_text(obj).to_sym
        when :@const
          token_text(obj).to_sym
        when :@ivar
          token_text(obj).to_sym
        when :@cvar
          token_text(obj).to_sym
        when :@kw
          token_text(obj).to_sym
        else
          nil
        end
      end

      # `Thread.current[:user]` stores its key inside :args_add_block, so
      # unwrap one level before looking for a symbol/string literal.
      def aref_key(obj)
        return nil if obj.nil?
        obj = arg_list(obj)[0] if obj.is_a?(Array) && %i[args_add_block arg_paren].include?(obj[0])
        symbol_of(obj)
      end

      def literal_string(obj)
        return nil unless obj.is_a?(Array) && obj[0] == :string_literal
        content = obj[1]
        return nil unless content
        return "" if content == []
        if content[0] == :string_content
          parts = content[1..-1] || []
          return nil unless parts.all? { |p| p.is_a?(Array) && p[0] == :@tstring_content }
          parts.map { |p| p[1] }.join
        elsif content[0] == :@tstring_content
          content[1]
        end
      end

      def const_path(obj)
        return nil unless obj.is_a?(Array)
        case obj[0]
        when :var_ref
          tok = obj[1]
          return token_text(tok) if tok.is_a?(Array) && tok[0] == :@const
          return "self" if tok.is_a?(Array) && tok[0] == :@kw && tok[1] == "self"
          nil
        when :top_const_ref, :top_const_field
          "::#{token_text(obj[1])}"
        when :const_path_ref, :const_path_field
          parent = const_path(obj[1])
          child = obj[2]
          child_name = child.is_a?(Array) && child[0] == :@const ? token_text(child) : nil
          parent && child_name ? "#{parent}::#{child_name}" : nil
        when :const_ref
          token_text(obj[1])
        when :var_field
          const_path(obj[1])
        else
          nil
        end
      end

      # `Foo.bar` / `Foo.bar(args)` receiver analysis: returns "Foo" for a
      # bare constant receiver, "self.class" for self.class, etc.
      def receiver_name(node)
        return nil if node.nil?
        call = call_of(node)
        if call
          if call.name == :class && receiver_name(call.receiver) == "self"
            return "self.class"
          end
          if call.name == :current && receiver_name(call.receiver) == "Thread"
            return "Thread.current"
          end
          if call.name == :store && receiver_name(call.receiver) == "RequestStore"
            return "RequestStore.store"
          end
          return nil
        end
        const_path(node)
      end

      def depth_first_tokens(obj, acc = [])
        return acc unless obj.is_a?(Array)
        if token?(obj)
          acc << obj
          return acc
        end
        obj.each do |child|
          next if child.is_a?(Symbol)
          depth_first_tokens(child, acc)
        end
        acc
      end
    end
  end
end
