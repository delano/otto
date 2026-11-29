# lib/otto/mcp/schema_validation.rb
#
# frozen_string_literal: true

require 'json'

require_relative '../optional_dependency'
require_relative 'endpoint'
require_relative 'error_response'
require_relative 'json_body'

class Otto
  module MCP
    class ValidationError < Otto::BadRequestError; end

    # JSON Schema validator for MCP protocol requests
    class Validator
      JSON_SCHEMER_REQUIREMENT = '~> 2.0'

      # Resolves nothing: a reference that is not inside the schema fails.
      UNRESOLVED = proc { |uri| raise JSONSchemer::UnknownRef, uri.to_s }
      private_constant :UNRESOLVED

      def self.ensure_available!
        Otto::OptionalDependency.require!(
          'json_schemer',
          JSON_SCHEMER_REQUIREMENT,
          require_path: 'json_schemer',
          feature: 'MCP JSON Schema validation',
          alternative: 'Or pass `enable_validation: false` when enabling MCP.'
        )
      end

      # The json_schemer options of every schema Otto compiles or checks. A
      # reference or a +$schema+ dialect that is not inside the schema or
      # known to json_schemer is never fetched, and a +pattern+ is an
      # ECMA-262 regular expression.
      #
      # From json_schemer 2.2, an option that is not passed is read from
      # its global configuration (JSONSchemer.configure), so a resolver, a
      # default dialect or an output format set there would apply to Otto's
      # schemas too. Otto passes a configuration of its own instead, and no
      # global setting applies. Before 2.2 there is no global configuration,
      # and the options are passed as they are.
      #
      # @return [Hash] frozen
      # @raise [Otto::OptionalDependencyError] if json_schemer is not installed
      def self.schemer_options
        @schemer_options ||= begin
          ensure_available!
          options = { ref_resolver: UNRESOLVED, regexp_resolver: 'ecma' }
          options = { configuration: JSONSchemer::Configuration.new(**options).freeze } if defined?(JSONSchemer::Configuration)
          options.freeze
        end
      end

      def initialize
        self.class.ensure_available!
        @schemas = {}
      end

      def validate_request(data)
        schema            = mcp_request_schema
        validation_errors = schema.validate(data).to_a

        unless validation_errors.empty?
          error_messages = validation_errors.map { |error| error['details'] || error['error'] || error.to_s }.join(', ')
          raise ValidationError, "Invalid MCP request: #{error_messages}"
        end

        true
      end

      def validate_tool_arguments(tool_name, arguments, schema)
        return true unless schema

        schemer           = JSONSchemer.schema(schema, **self.class.schemer_options)
        validation_errors = schemer.validate(arguments).to_a

        unless validation_errors.empty?
          error_messages = validation_errors.map { |error| error['details'] || error['error'] || error.to_s }.join(', ')
          raise ValidationError, "Invalid arguments for tool #{tool_name}: #{error_messages}"
        end

        true
      end

      private

      def mcp_request_schema
        @schemas[:mcp_request] ||= JSONSchemer.schema(MCP_REQUEST_SCHEMA, **self.class.schemer_options)
      end

      MCP_REQUEST_SCHEMA = {
        type: 'object',
        required: %w[jsonrpc method id],
        properties: {
          jsonrpc: { const: '2.0' },
          method: { type: 'string' },
          id: {},
          params: { type: 'object' },
        },
        additionalProperties: false,
      }.freeze
      private_constant :MCP_REQUEST_SCHEMA
    end

    # Middleware for validating MCP protocol requests using JSON schema
    # Validates JSON-RPC 2.0 structure and tool argument schemas
    class SchemaValidationMiddleware
      # @param app [#call]
      # @param protocol_versions [Array<String>] the revisions the endpoint
      #   serves, which with the request decide the id of an error whose
      #   request id is unknown
      def initialize(app, _security_config = nil, protocol_versions: MODERN_PROTOCOL_VERSIONS)
        @app               = app
        @validator         = Validator.new
        @protocol_versions = protocol_versions
      end

      def call(env)
        # Only validate MCP endpoints
        return @app.call(env) unless mcp_endpoint?(env)

        request = Otto::Request.new(env)

        if request.post? && request.content_type&.include?('application/json')
          begin
            body = request.body.read
            data = JSONBody.parse(body)
            @validator.validate_request(data)

            # Reset body for downstream middleware
            request.body.rewind if request.body.respond_to?(:rewind)
          rescue JSON::ParserError => e
            return validation_error_response(env, nil, "Invalid JSON: #{e.message}")
          rescue ValidationError => e
            # A body that is valid JSON but not an object (a batch, a string)
            # has no id to echo.
            return validation_error_response(env, data, e.message)
          end
        end

        @app.call(env)
      end

      private

      # Exact endpoint only, normalized as the router normalizes it (see
      # Otto::MCP.endpoint_path?); sibling paths are never parsed or rejected.
      def mcp_endpoint?(env)
        endpoint = env['otto.mcp_http_endpoint'] || '/_mcp'
        Otto::MCP.endpoint_path?(env['PATH_INFO'], endpoint)
      end

      # Only a String or an Integer id is returned. Any other id, a Boolean
      # for one, is unknown, as is the id of a body that could not be read.
      # An unknown id is left out for a request served under 2026-07-28 and
      # null for any other (see Otto::MCP::ErrorResponse.after_read).
      def validation_error_response(env, body, message)
        ErrorResponse.after_read(env, body, @protocol_versions, 400, { code: -32_600, message: 'Invalid Request', data: message })
      end
    end
  end
end
