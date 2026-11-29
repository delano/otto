# lib/otto/mcp/tool.rb
#
# frozen_string_literal: true

require 'json'

require_relative '../security/constant_resolver'
require_relative 'schema_validation'

class Otto
  module MCP
    # One tool an MCP endpoint offers: what clients are told about it, what
    # may be passed to it, what it may return and who may call it.
    #
    # A tool is either declared or undeclared.
    #
    # A declared tool comes from {Otto::MCP::Core#register_mcp_tool}. Otto
    # validates its arguments against the input schema before the handler
    # runs, validates the handler's return value against the output schema
    # when there is one, and calls it only for a caller whose verified scopes
    # cover its scopes.
    #
    # An undeclared tool comes from a +TOOL+ route line or from the
    # four-argument {Otto::MCP::Registry#register_tool}. Otto advertises the
    # schema it was given, passes the arguments through unchecked and returns
    # the handler's value as text.
    class Tool
      # Letters, digits, underscore, hyphen and dot, 1 to 128 characters.
      NAME = /\A[A-Za-z0-9_.-]{1,128}\z/

      # An OAuth scope token (RFC 6749 section 3.3): printable ASCII without
      # space, double quote or backslash.
      SCOPE = /\A[\x21\x23-\x5B\x5D-\x7E]+\z/

      # At most this many argument violations are reported to the caller.
      MAX_REPORTED_VIOLATIONS = 10

      # The behavior hints MCP defines for a tool, each true or false. The
      # only other annotation is +title+, a String.
      ANNOTATION_HINTS = %w[readOnlyHint destructiveHint idempotentHint openWorldHint].freeze

      BOOLEANS = [true, false].freeze

      attr_reader :name, :title, :description, :input_schema, :output_schema, :scopes, :annotations, :handler

      # Build the tool a +TOOL+ route line or a positional registration
      # describes. Nothing is validated or enforced.
      #
      # @return [Otto::MCP::Tool]
      def self.undeclared(name, description, input_schema, handler)
        allocate.tap { |tool| tool.send(:initialize_undeclared, name, description, input_schema, handler) }
      end

      # @param scopes [String, Array<String>, Set<String>] value given as
      #   +scopes:+
      # @param label [String] names the owner in the error message
      # @return [Array<String>] frozen, without duplicates
      # @raise [ArgumentError] unless it is a String, an Array or a Set of
      #   OAuth scope tokens
      def self.normalize_scopes(scopes, label)
        listed = scopes.is_a?(String) || scopes.is_a?(Array) || scopes.is_a?(Set)
        raise ArgumentError, "#{label} scopes must be a String or an Array of OAuth scope tokens, got #{scopes.class}" unless listed

        list    = scopes.is_a?(String) ? [scopes] : scopes.to_a
        invalid = list.reject { |scope| scope.is_a?(String) && scope.match?(SCOPE) }.map(&:inspect)
        raise ArgumentError, "#{label} scopes must be OAuth scope tokens, got #{invalid.join(', ')}" unless invalid.empty?

        list.uniq.map(&:freeze).freeze
      end

      # @param name [String]
      # @param handler [#call, String] takes +(arguments, env)+; a String
      #   names a class method as +"Namespace::Class.method"+
      # @param description [String] what the tool does, for the model
      # @param input_schema [Hash] JSON Schema for the arguments; its root
      #   type must be +object+
      # @param output_schema [Hash, nil] JSON Schema for the return value
      # @param scopes [Array<String>, nil] scopes a caller must have
      # @param title [String, nil] display name
      # @param annotations [Hash, nil] passed to clients: +title+ (a String)
      #   and the {ANNOTATION_HINTS} (true or false), with Symbol or String
      #   keys
      # @raise [ArgumentError] for an invalid name, handler, schema, scope or
      #   annotation
      # @raise [Otto::OptionalDependencyError] if json_schemer is not installed
      # rubocop:disable-next Metrics/ParameterLists -- a keyword-only definition
      def initialize(name:, handler:, description:, input_schema:,
                     output_schema: nil, scopes: nil, title: nil, annotations: nil)
        named = name.is_a?(String) && name.match?(NAME)
        raise ArgumentError, "MCP tool name #{name.inspect} must match #{NAME.inspect}" unless named

        @declared    = true
        @name        = name.dup.freeze
        @title       = title&.to_s&.freeze
        @description = text!(description, "MCP tool #{name} description")
        @handler     = handler!(handler)
        @scopes      = self.class.normalize_scopes(scopes.nil? ? [] : scopes, "MCP tool #{name}")
        @scopes_stated = !scopes.nil?
        @annotations = annotations.nil? ? nil : annotations!(annotations)

        Validator.ensure_available!
        @input_schema  = Schema.input(input_schema, "MCP tool #{name} input_schema")
        @output_schema = output_schema.nil? ? nil : Schema.output(output_schema, "MCP tool #{name} output_schema")
        @input_check   = Schema.compile(@input_schema, "MCP tool #{name} input_schema")
        @output_check  = @output_schema && Schema.compile(@output_schema, "MCP tool #{name} output_schema")
        freeze
      end

      # @return [Boolean] true when Otto enforces this tool's schemas
      def declared?
        @declared
      end

      # @return [Boolean] true when the definition gave +scopes:+, which
      #   +scopes: []+ does and an omitted or nil +scopes:+ does not
      def scopes_stated?
        @scopes_stated == true
      end

      # @param auth [Otto::MCP::Auth::Context, nil] the verified caller
      # @return [Boolean] true when the caller may list and call this tool
      def permits?(auth)
        scopes.empty? || (!auth.nil? && auth.grants?(scopes))
      end

      # @return [Hash] the entry for this tool in a +tools/list+ result
      def listing
        return { name: name, description: description, inputSchema: input_schema } unless declared?

        {
                  name: name, title: title, description: description, inputSchema: input_schema,
          outputSchema: output_schema, annotations: annotations
        }.compact
      end

      # @param arguments [Object] the +arguments+ member of a +tools/call+
      # @return [Array<String>] one message per violation, naming the
      #   location and the rule but never the value; empty when valid
      def input_violations(arguments)
        @input_check.validate(arguments).first(MAX_REPORTED_VIOLATIONS).map { |violation| violation['error'] }
      end

      # @param value [Object] a handler's return value, as JSON types
      # @return [Array<Hash>] the keyword and schema location of each
      #   violation; empty when valid or when there is no output schema
      def output_violations(value)
        return [] unless @output_check

        @output_check.validate(value).first(MAX_REPORTED_VIOLATIONS).map do |violation|
          { keyword: violation['type'], schema_pointer: violation['schema_pointer'] }
        end
      end

      # Run the handler.
      #
      # @param arguments [Hash]
      # @param env [Hash] Rack env of the MCP request
      # @return [Object] whatever the handler returns
      def invoke(arguments, env)
        return handler.call(arguments, env) if handler.respond_to?(:call)
        raise "Invalid tool handler: #{handler}" unless handler.is_a?(String) && handler.include?('.')

        *namespace, method_name = handler.split('.')
        Otto::Security::ConstantResolver.safe_const_get(namespace.join('::')).public_send(method_name, arguments, env)
      end

      private

      def text!(value, label)
        raise ArgumentError, "#{label} must be a non-blank String" unless value.is_a?(String) && !value.strip.empty?

        value.dup.freeze
      end

      # Annotations reach clients as they are given, so a misspelled or
      # mistyped hint would be passed on as if it meant something.
      def annotations!(annotations)
        raise ArgumentError, "MCP tool #{name} annotations must be a Hash, got #{annotations.class}" unless annotations.is_a?(Hash)

        repeated = annotations.keys.group_by(&:to_s).select { |_key, spellings| spellings.size > 1 }.keys
        raise ArgumentError, "MCP tool #{name} annotations name #{repeated.join(', ')} more than once" unless repeated.empty?

        given   = annotations.transform_keys(&:to_s)
        invalid = given.reject do |key, value|
          key == 'title' ? value.is_a?(String) : ANNOTATION_HINTS.include?(key) && BOOLEANS.include?(value)
        end
        unless invalid.empty?
          raise ArgumentError,
                "MCP tool #{name} annotations are title (a String) and #{ANNOTATION_HINTS.join(', ')} (true or false), " \
                "got #{invalid.keys.join(', ')}"
        end

        JSON.parse(JSON.generate(given), freeze: true)
      end

      def handler!(handler)
        return handler if handler.respond_to?(:call)
        return handler.dup.freeze if handler.is_a?(String) && handler.match?(/\A[A-Z][\w:]*\.\w+[?!]?\z/)

        raise ArgumentError, "MCP tool #{name} handler must respond to #call or name a class method as 'Class.method'"
      end

      def initialize_undeclared(name, description, input_schema, handler)
        @declared     = false
        @name         = name
        @description  = description
        @input_schema = input_schema
        @handler      = handler
        @scopes       = [].freeze
        freeze
      end

      # Normalizes, checks and compiles the JSON Schemas of declared tools.
      # @api private
      module Schema
        NETWORK_REF = %r{\A[a-z][a-z0-9+.-]*://}i

        # A root that states either of these says what it does with
        # properties it does not name.
        ROOT_CLOSERS = %w[additionalProperties unevaluatedProperties].freeze

        # Keywords through which a root takes members from other subschemas.
        # additionalProperties sees only the properties beside it, and would
        # refuse those members, so such a root is closed with
        # unevaluatedProperties, which sees them as evaluated.
        COMPOSING = %w[allOf anyOf oneOf $ref $dynamicRef if then else dependentSchemas].freeze

        # The dialects that have unevaluatedProperties. Another dialect
        # ignores it, so a root there is closed with additionalProperties
        # whether or not it states unevaluatedProperties. That can refuse
        # members its composition allows, but never admits one it does not.
        UNEVALUATED_DIALECTS = %w[
          https://json-schema.org/draft/2020-12/schema
          https://json-schema.org/draft/2020-12/schema#
          https://json-schema.org/draft/2019-09/schema
          https://json-schema.org/draft/2019-09/schema#
        ].freeze

        # @return [Hash] a deep-frozen, String-keyed copy whose root rejects
        #   properties it does not name, unless it says otherwise (see
        #   {COMPOSING})
        def self.input(schema, label)
          copy = plain(schema, label)
          raise ArgumentError, "#{label} must have type \"object\" at its root" unless copy['type'] == 'object'

          normalize(close_root(copy), label)
        end

        # @return [Hash] a deep-frozen, String-keyed copy. A root whose type
        #   is or includes +object+ rejects properties it does not name,
        #   unless it says otherwise.
        def self.output(schema, label)
          copy = plain(schema, label)
          normalize(Array(copy['type']).include?('object') ? close_root(copy) : copy, label)
        end

        def self.close_root(copy)
          unevaluated = !copy.key?('$schema') || UNEVALUATED_DIALECTS.include?(copy['$schema'])
          closers     = unevaluated ? ROOT_CLOSERS : %w[additionalProperties]
          return copy if closers.any? { |keyword| copy.key?(keyword) }

          composed = unevaluated && COMPOSING.any? { |keyword| copy.key?(keyword) }
          copy[composed ? 'unevaluatedProperties' : 'additionalProperties'] = false
          copy
        end
        private_class_method :close_root

        # @return [Hash] a deep-frozen, String-keyed copy
        def self.normalize(schema, label)
          copy = plain(schema, label)
          reject_unsupported!(copy, label)
          raise ArgumentError, "#{label} is not a valid JSON Schema" unless usable(label) { JSONSchemer.valid_schema?(copy) }

          JSON.parse(JSON.generate(copy), freeze: true)
        end

        # @return [JSONSchemer::Schema] compiled once, at registration, with
        #   every +$ref+ in it resolved, so a reference to nothing fails the
        #   registration and not the first call that reaches it. A +pattern+
        #   is read as an ECMA-262 regular expression, so +^+ and +$+ match at
        #   the start and end of the string only, and not beside a newline in
        #   it, as they would in a Ruby one.
        def self.compile(schema, label)
          usable(label) do
            JSONSchemer.schema(schema, regexp_resolver: 'ecma').tap do |compiled|
              references(schema).each { |reference| compiled.ref(reference) }
              compiled.validate({}).first
            end
          end
        end

        def self.references(node)
          case node
          when Hash then node.flat_map { |key, value| key == '$ref' && value.is_a?(String) ? [value] : references(value) }
          when Array then node.flat_map { |value| references(value) }
          else []
          end
        end
        private_class_method :references

        # json_schemer raises its own StandardError subclasses for a dialect
        # or reference it cannot resolve. They become a registration failure.
        def self.usable(label)
          yield
        rescue StandardError => e
          # The original's message can quote a reference, which could be a
          # URL with a password in it.
          raise ArgumentError, "#{label} cannot be used: #{e.class.name.split('::').last}", cause: nil
        end
        private_class_method :usable

        def self.plain(schema, label)
          raise ArgumentError, "#{label} must be a Hash" unless schema.is_a?(Hash)

          JSON.parse(JSON.generate(schema))
        end
        private_class_method :plain

        # A schema that names an HTTP header for an argument obliges the
        # server to check that header against the body on every call, which
        # Otto does not do. A +$ref+ to a network address is never fetched,
        # so it could not be enforced either. Both fail the registration.
        def self.reject_unsupported!(node, label)
          case node
          when Hash
            raise ArgumentError, "#{label} uses x-mcp-header, which Otto does not support" if node.key?('x-mcp-header')

            remote = node['$ref'].is_a?(String) && node['$ref'].match?(NETWORK_REF)
            raise ArgumentError, "#{label} has a $ref to a network address, which Otto does not fetch" if remote

            node.each_value { |value| reject_unsupported!(value, label) }
          when Array
            node.each { |value| reject_unsupported!(value, label) }
          end
        end
        private_class_method :reject_unsupported!
      end
    end
  end
end
