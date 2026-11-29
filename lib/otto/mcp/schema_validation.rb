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

      def self.ensure_available!
        Otto::OptionalDependency.require!(
          'json_schemer',
          JSON_SCHEMER_REQUIREMENT,
          require_path: 'json_schemer',
          feature: 'MCP JSON Schema validation',
          alternative: 'Or pass `enable_validation: false` when enabling MCP.'
        )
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

        schemer           = JSONSchemer.schema(schema)
        validation_errors = schemer.validate(arguments).to_a

        unless validation_errors.empty?
          error_messages = validation_errors.map { |error| error['details'] || error['error'] || error.to_s }.join(', ')
          raise ValidationError, "Invalid arguments for tool #{tool_name}: #{error_messages}"
        end

        true
      end

      private

      def mcp_request_schema
        @schemas[:mcp_request] ||= JSONSchemer.schema({
                                                        type: 'object',
          required: %w[jsonrpc method id],
          properties: {
            jsonrpc: { const: '2.0' },
            method: { type: 'string' },
            id: {},
            params: { type: 'object' },
          },
          additionalProperties: false,
                                                      })
      end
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
