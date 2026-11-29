# lib/otto/mcp/origin_guard.rb
#
# frozen_string_literal: true

require 'json'

require_relative 'endpoint'
require_relative 'error_response'
require_relative 'errors'

class Otto
  module MCP
    # Rejects a request to the MCP endpoint whose +Origin+ header is not on
    # the endpoint's allowlist.
    #
    # A browser attaches +Origin+ to cross-site requests, and a page that has
    # rebound its own hostname to this server's address still reports its own
    # origin. Comparing +Origin+ with the request's +Host+ therefore proves
    # nothing; only a configured list does. A request with no +Origin+ header
    # is not a browser cross-site request and passes.
    #
    # The guard matches the exact endpoint path, like the other MCP
    # middleware, and runs before authentication and request parsing.
    class OriginGuard
      # +scheme://host+ with an optional port, and nothing after it.
      ORIGIN = %r{\A[a-z][a-z0-9+.-]*://[^/?#\s]+\z}i

      # The port a browser leaves out of an origin it sends.
      DEFAULT_PORTS = { 'http' => 80, 'https' => 443 }.freeze

      # An origin in lower case, without the port when it is the scheme's
      # default, so +https://ui.example:443+ and +https://ui.example+ compare
      # equal. Both the allowlist and the request's +Origin+ are read this way.
      #
      # @param origin [String]
      # @return [String] the origin in the form it is compared in
      def self.normalize(origin)
        text    = origin.to_s.scrub.strip.downcase
        default = DEFAULT_PORTS[text[%r{\A([a-z]+)://}, 1]]
        port    = text[%r{\A[a-z]+://[^/]*[^/:]:(\d+)\z}, 1]
        default && port&.to_i == default ? text.delete_suffix(":#{port}") : text
      end

      # @param app [#call]
      # @param endpoint [String] the MCP endpoint path
      # @param allowed_origins [Array<String>] normalized origins
      # @param protocol_versions [Array<String>] the revisions the endpoint
      #   serves, which decide the body of the 403
      def initialize(app, endpoint, allowed_origins = [], protocol_versions: MODERN_PROTOCOL_VERSIONS)
        @app               = app
        @endpoint          = endpoint
        @allowed           = allowed_origins.to_set.freeze
        @protocol_versions = protocol_versions
      end

      def call(env)
        return @app.call(env) unless Otto::MCP.endpoint_path?(env['PATH_INFO'], @endpoint)

        origin = env['HTTP_ORIGIN']
        return @app.call(env) if origin.nil? || @allowed.include?(self.class.normalize(origin))

        Otto.structured_log(:warn, 'MCP request origin rejected', Otto::LoggingHelpers.request_context(env))
        # The body has not been read, so the id is unknown.
        error = { code: Otto::MCP::FORBIDDEN, message: 'Forbidden', data: 'Origin not allowed' }
        ErrorResponse.before_id(env, @protocol_versions, 403, error)
      end
    end
  end
end
