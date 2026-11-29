# lib/otto/mcp/core.rb
#
# frozen_string_literal: true

class Otto
  module MCP
    # Core MCP (Model Context Protocol) methods included in the Otto class.
    # Provides the public API for enabling and querying MCP server support.
    module Core
      # Enable MCP (Model Context Protocol) server support
      #
      # Options are normalized by Otto::MCP::Server.normalize_options under the
      # :explicit scope. That scope accepts the canonical keys below and their
      # mcp_-prefixed spellings (:mcp_endpoint, :mcp_auth_tokens, ...), as
      # String or Symbol keys, so one hash can feed both Otto.new and this
      # method.
      #
      # It is STRICT: any other key raises ArgumentError rather than being
      # ignored, so a typo such as `enable_mcp!(auth_token: 'x')` fails at boot
      # instead of quietly leaving the endpoint unauthenticated. That includes
      # the constructor-only gating keys (:mcp_enabled, :mcp_http, :mcp_stdio):
      # this method always enables the HTTP endpoint, so it cannot honour them.
      #
      # @param options [Hash] MCP configuration options
      # @option options [String] :http_endpoint HTTP endpoint path, of which
      #   Otto keeps a frozen copy (default: '/_mcp')
      # @option options [Array<String>, String] :auth_tokens Bearer tokens required
      #   on the MCP endpoint (default: none, which logs a warning)
      # @option options [Boolean] :allow_unauthenticated Acknowledge an
      #   intentionally unauthenticated endpoint, silencing that warning (default: false)
      # @option options [Boolean] :enable_validation Enable JSON schema validation (default: true)
      # @option options [Boolean] :enable_rate_limiting Enable rate limiting (default: true)
      # @option options [Integer] :requests_per_minute MCP endpoint limit per
      #   IP address (default: 60, or 600 with caller rate limits)
      # @option options [Integer, false] :tools_per_minute tools/call limit per
      #   IP address, false for none (default: 20, or false with caller rate
      #   limits)
      # @option options [Array<String>, String] :protocol_versions MCP
      #   revisions to serve (default: '2026-07-28'; '2024-11-05' only when
      #   named, which hosted refuses)
      # @option options [#call] :authenticator takes (token, env) and returns
      #   an Otto::MCP::Auth::Context for a token it accepts, nil otherwise.
      #   Otto's #inspect output shows it as [REDACTED].
      # @option options [Boolean] :hosted Require the authenticator, resource
      #   URI, https URLs, request state secret and declared tools a public
      #   endpoint needs (default: false)
      # @option options [String] :resource_uri Canonical URI of this endpoint;
      #   a token must have been issued for it. https with no fragment; http
      #   is accepted for localhost, 127.0.0.1 and [::1] when not hosted.
      # @option options [Array<String>] :authorization_servers Issuers of the
      #   tokens this endpoint accepts; a token whose issuer is not one of
      #   them is refused. Each https with no query or fragment; http is
      #   accepted for localhost, 127.0.0.1 and [::1] when not hosted.
      # @option options [Array<String>] :scopes_supported Scopes named in the
      #   challenge to an unauthenticated request and in the metadata document
      # @option options [Array<String>] :allowed_origins Origins a browser
      #   may call the endpoint from, compared without case or the scheme's
      #   default port (443 for https, 80 for http). Every endpoint answers
      #   403 to a request whose Origin header is not listed, and passes one
      #   without the header (default: [])
      # @option options [String] :request_state_secret Key material, at least
      #   32 bytes, for the requestState of input requests (default: generated
      #   per process; required when hosted)
      # @option options [Hash] :server_info name and version reported to clients
      # @option options [String] :instructions Guidance for the model, sent
      #   in server/discover
      # @option options [Integer] :cache_ttl_ms How long clients may reuse
      #   list and discover results (default: 0)
      # @option options [Hash{String => Array<String>, String}] :implied_scopes
      #   each scope and the narrower scopes it implies (default: none)
      # @option options [Hash, false] :caller_rate_limits Limits per verified
      #   caller and minute, counted after authentication: :requests_per_minute
      #   and :tool_calls_per_minute, and optionally
      #   :tenant_requests_per_minute and :tenant_tool_calls_per_minute
      #   (default: { requests_per_minute: 120, tool_calls_per_minute: 20 }
      #   with an authenticator; false turns them off, which hosted refuses)
      # @option options [#call] :rate_limit_counter takes (key, period_seconds),
      #   increments that key's count for the current period in one operation
      #   and returns the new count; one that raises or returns anything but
      #   an Integer refuses the request with 503 (default: the increment of
      #   Rack::Attack.cache.store when it has one). Otto's #inspect output
      #   shows it as [REDACTED].
      # @option options [Integer, false] :max_body_bytes Largest request body
      #   the endpoint reads; a longer one gets 413 (default: 1048576; false
      #   turns the limit off, which hosted refuses)
      # @option options [#call] :audit takes the frozen Hash of each
      #   tools/call and resources/read audit line, with [unregistered] in
      #   place of a tool name or resource URI the endpoint did not register.
      #   Otto's #inspect output shows it as [REDACTED].
      # @option options [Array<String>] :input_request_origins Origins an
      #   input request URL may point to; required on a hosted endpoint that
      #   sends input requests
      # @example
      #   otto.enable_mcp!(http_endpoint: '/api/mcp', auth_tokens: ['secret'])
      def enable_mcp!(options = {})
        ensure_not_frozen!
        @mcp_server ||= Otto::MCP::Server.new(self)

        @mcp_server.enable!(Otto::MCP::Server.normalize_options(options))
        Otto.logger.info '[MCP] Enabled MCP server' if Otto.debug
      end

      # Check if MCP is enabled
      # @return [Boolean]
      def mcp_enabled?
        @mcp_server&.enabled?
      end

      # Register a tool whose arguments, return value and callers Otto checks
      # on every call. Must be called after MCP is enabled and before the
      # first request.
      #
      # @param name [String] letters, digits, underscore, hyphen and dot
      # @param handler [#call, String, nil] takes +(arguments, env)+ and
      #   returns the result; the block when nil. A String names a class
      #   method as +"Namespace::Class.method"+.
      # @param definition [Hash] +description:+ and +input_schema:+, and
      #   optionally +output_schema:+, +scopes:+, +title:+ and +annotations:+
      #   (see Otto::MCP::Tool#initialize)
      # @return [Otto::MCP::Tool]
      # @raise [FrozenError] after the first request
      # @raise [ArgumentError] if MCP is not enabled or the definition is
      #   refused (see Otto::MCP::Server#define_tool)
      # @example
      #   otto.register_mcp_tool('get_delivery_status',
      #     description: 'Report where a handoff stands.',
      #     input_schema: { type: 'object', properties: { operation_id: { type: 'string' } },
      #                     required: ['operation_id'] },
      #     output_schema: { type: 'object', properties: { state: { type: 'string' } },
      #                      required: ['state'], additionalProperties: false },
      #     scopes: ['handoff:read'],
      #   ) do |arguments, env|
      #     { state: Handoff.state_for(arguments['operation_id'], env['otto.mcp.auth']) }
      #   end
      def register_mcp_tool(name, handler = nil, **definition, &)
        ensure_not_frozen!
        mcp_server_for_registration.define_tool(name, handler, **definition, &)
      end

      # Register a resource with the scopes a caller needs to list and read
      # it. Must be called after MCP is enabled and before the first request.
      #
      # @param uri [String]
      # @param handler [#call, nil] takes no argument or the Rack env and
      #   returns the text; the block when nil
      # @param definition [Hash] +description:+, and optionally +name:+,
      #   +mime_type:+ and +scopes:+
      # @return [void]
      # @raise [FrozenError] after the first request
      # @raise [ArgumentError] if MCP is not enabled or the definition is
      #   refused (see Otto::MCP::Server#define_resource)
      def register_mcp_resource(uri, handler = nil, **definition, &)
        ensure_not_frozen!
        mcp_server_for_registration.define_resource(uri, handler, **definition, &)
      end

      private

      def mcp_server_for_registration
        return @mcp_server if mcp_enabled?

        raise ArgumentError, 'MCP is not enabled. Call enable_mcp! or pass mcp_enabled: true to Otto.new first.'
      end
    end
  end
end
