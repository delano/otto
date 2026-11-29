# lib/otto/mcp/body_limit.rb
#
# frozen_string_literal: true

require 'json'

require_relative 'endpoint'
require_relative 'error_response'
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
      # @param protocol_versions [Array<String>] the revisions the endpoint
      #   serves, which decide the body of the 413
      def initialize(app, endpoint, max_bytes, protocol_versions: MODERN_PROTOCOL_VERSIONS)
        @app               = app
        @endpoint          = endpoint
        @max_bytes         = max_bytes
        @protocol_versions = protocol_versions
      end

      def call(env)
        return @app.call(env) unless Otto::MCP.endpoint_path?(env['PATH_INFO'], @endpoint)

        declared = JSONBody.declared_length(env)
        return too_large(env) if declared && declared > @max_bytes
        return too_large(env) unless JSONBody.buffer!(env, @max_bytes)

        @app.call(env)
      end

      private

      # The body was not parsed, so there is no id to return.
      def too_large(env)
        Otto.structured_log(:warn, 'MCP request body too large',
          Otto::LoggingHelpers.request_context(env).merge(max_body_bytes: @max_bytes))

        error = { code: CONTENT_TOO_LARGE, message: 'Content Too Large', data: "Request body exceeds #{@max_bytes} bytes" }
        ErrorResponse.before_id(env, @protocol_versions, 413, error)
      end
    end
  end
end
