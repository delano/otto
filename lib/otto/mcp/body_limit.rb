# lib/otto/mcp/body_limit.rb
#
# frozen_string_literal: true

require 'json'

require_relative 'endpoint'
require_relative 'errors'
require_relative 'json_body'

class Otto
  module MCP
    # Refuses a request to the MCP endpoint whose body is longer than the
    # endpoint's +max_body_bytes+, with HTTP 413.
    #
    # A request that declares a longer Content-Length is refused before its
    # body is read. Any other body, including one sent with no Content-Length,
    # is read once up to one byte past the limit and refused when there is
    # more (see Otto::MCP::JSONBody.buffer!). A body within the limit replaces
    # +rack.input+ as a rewindable buffer.
    #
    # Otto::MCP::Server pins it, with the Origin check, outside the
    # middleware an application adds, so the limit applies whatever is added
    # after MCP is enabled. It runs before authentication, so a caller
    # without a token cannot make the endpoint read more than the limit.
    class BodyLimit
      # Used when +max_body_bytes+ is not given.
      DEFAULT_MAX_BYTES = 1_048_576

      # @param app [#call]
      # @param endpoint [String] the MCP endpoint path
      # @param max_bytes [Integer]
      # @param omit_null_id [Boolean] true when the endpoint serves no
      #   revision with a null id
      def initialize(app, endpoint, max_bytes, omit_null_id: false)
        @app          = app
        @endpoint     = endpoint
        @max_bytes    = max_bytes
        @omit_null_id = omit_null_id
      end

      def call(env)
        return @app.call(env) unless Otto::MCP.endpoint_path?(env['PATH_INFO'], @endpoint)

        declared = JSONBody.declared_length(env)
        return too_large(env) if declared && declared > @max_bytes
        return too_large(env) unless JSONBody.buffer!(env, @max_bytes)

        @app.call(env)
      end

      private

      # The body was not parsed, so there is no id to return. An endpoint
      # that serves no revision with a null id leaves the member out, as the
      # static-token 401 does.
      def too_large(env)
        Otto.structured_log(:warn, 'MCP request body too large',
          Otto::LoggingHelpers.request_context(env).merge(max_body_bytes: @max_bytes))

        error = { code: CONTENT_TOO_LARGE, message: 'Content Too Large', data: "Request body exceeds #{@max_bytes} bytes" }
        body  = @omit_null_id ? { jsonrpc: '2.0', error: error } : { jsonrpc: '2.0', id: nil, error: error }
        [413, { 'content-type' => 'application/json' }, [JSON.generate(body)]]
      end
    end
  end
end
