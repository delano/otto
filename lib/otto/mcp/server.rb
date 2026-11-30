# lib/otto/mcp/server.rb
#
# frozen_string_literal: true

require 'securerandom'

require_relative 'protocol'
require_relative 'registry'
require_relative 'route_parser'
require_relative 'auth/bearer'
require_relative 'auth/token'
require_relative 'body_limit'
require_relative 'caller_limiter'
require_relative 'error_response'
require_relative 'origin_guard'
require_relative 'request_state'
require_relative 'schema_validation'
require_relative 'rate_limiting'
require_relative 'registration'
require_relative 'options'
require_relative 'settings'
require_relative '../security/constant_resolver'
require_relative '../core/redacted_inspect'

class Otto
  module MCP
    # MCP server implementation providing Model Context Protocol endpoints
    class Server
      include Otto::Core::RedactedInspect
      include Otto::MCP::Registration

      attr_reader :protocol, :otto_instance

      # The document this endpoint publishes so an OAuth client can find its
      # authorization servers (RFC 9728), or nil when the endpoint was not
      # given a resource URI. Otto serves it at the well-known path beside
      # the endpoint. An application mounted under a path prefix serves this
      # Hash itself from the well-known path at the root of its origin.
      #
      # @return [Hash, nil] frozen, String-keyed
      attr_reader :protected_resource_metadata

      # Normalize raw options into the canonical MCP option hash.
      #
      # @param opts [Hash] raw options
      # @param scope [Symbol] :explicit (strict, for #enable_mcp!) or
      #   :constructor (ignores non-MCP keys, for Otto.new)
      # @see Otto::MCP::Options.normalize
      def self.normalize_options(opts = {}, scope = :explicit)
        Otto::MCP::Options.normalize(opts, scope)
      end

      def initialize(otto_instance)
        @otto_instance = otto_instance
        @protocol      = Protocol.new(otto_instance)
        @enabled       = false
      end

      # Warning emitted when the MCP HTTP endpoint is exposed with no token
      # authentication. Unconditional (not gated on Otto.debug): an
      # unauthenticated MCP endpoint lets any caller invoke every registered
      # tool, so it must be visible in normal boot output.
      UNAUTHENTICATED_WARNING = <<~MSG.gsub(/\s+/, ' ').strip.freeze
        [MCP] HTTP endpoint %s is enabled without authentication:
        any caller can list and invoke MCP tools and resources.
        Pass auth_tokens: ['<token>'] to require a bearer token, or
        allow_unauthenticated: true to acknowledge this intentionally.
      MSG

      # Logged the first time an endpoint issues a requestState under a key it
      # generated for itself.
      GENERATED_STATE_SECRET_WARNING = <<~MSG.gsub(/\s+/, ' ').strip.freeze
        [MCP] request_state_secret is not set, so this process generated its
        own key. A client that retries a call on another process, or after a
        restart, will have its requestState refused. Set request_state_secret
        to a stable value of at least 32 bytes.
      MSG

      # Enable the MCP server.
      #
      # Enabling is one-shot. Each call appends a route, an endpoint-setting
      # proc and the MCP middleware to the Otto instance without removing the
      # previous set, so a second call with a different endpoint would leave
      # the first endpoint routed but guarded by nothing (the auth middleware
      # only matches the newest endpoint). Rather than try to unwind that,
      # a second call raises.
      #
      # @param options [Hash] canonical or aliased options; normalized via
      #   {.normalize_options}, so both the canonical keys (:http_endpoint,
      #   :auth_tokens, ...) and their mcp_-prefixed spellings
      #   (:mcp_endpoint, :mcp_auth_tokens, ...) are accepted.
      # @raise [ArgumentError] if the server is already enabled
      def enable!(options = {})
        if @enabled
          raise ArgumentError,
                "MCP server is already enabled on #{@http_endpoint}; pass all MCP options " \
                'in a single Otto.new or enable_mcp! call'
        end

        options = self.class.normalize_options(options)
        # The served revisions are resolved once, so the caller limiter and the
        # protocol settings agree on them.
        options[:protocol_versions] ||= Settings.default.protocol_versions

        Validator.ensure_available! if options[:enable_validation]
        Otto::Security::RateLimiting.ensure_available! if options[:enable_rate_limiting]
        # A hosted endpoint without a counter for its caller rate limits
        # does not boot, so this is read before anything changes.
        caller_limiter = CallerLimiter.for_endpoint(options, pending_cache_store(options))
        # The limits per IP address default to what the endpoint can count:
        # without a caller limiter, tool calls are counted per address.
        options = options.merge(Options.per_ip_limits(options, caller_limits: !caller_limiter.nil?))

        # Before anything else changes: a hosted endpoint must not inherit a
        # tool or resource that was registered while nothing was checked.
        @protocol.registry.require_declarations! if options.fetch(:hosted, false)

        @enabled               = true
        @http_endpoint         = options[:http_endpoint]
        @auth_tokens           = Otto::Core::RedactedInspect.secret(options[:auth_tokens])
        @enable_validation     = options[:enable_validation]
        @enable_rate_limiting  = options[:enable_rate_limiting]
        @allow_unauthenticated = options[:allow_unauthenticated]
        @hosted                = options.fetch(:hosted, false)
        @max_body_bytes        = options.fetch(:max_body_bytes, BodyLimit::DEFAULT_MAX_BYTES)
        @authenticator         = build_authenticator(options)
        @refusal_limit         = build_refusal_limit(options)

        @protected_resource_metadata = build_protected_resource_metadata(options)
        @protocol.configure(build_settings(options, caller_limiter))

        # Every endpoint checks Origin, whichever revisions it serves, with an
        # empty default list. For Streamable HTTP, 2026-07-28 says "Servers
        # **MUST** validate the `Origin` header on all incoming connections to
        # prevent DNS rebinding attacks."
        # (basic/transports/streamable-http.mdx:58-59). 2024-11-05 has the same
        # sentence only for HTTP with SSE (basic/transports.mdx:53-55), which
        # this endpoint is not, so the check there is Otto's own rule.
        @allowed_origins = options.fetch(:allowed_origins, [])

        apply_rate_limits(options)

        # Configure middleware
        configure_middleware(options)

        # Add MCP endpoint route to Otto
        add_mcp_endpoint_route
        add_protected_resource_metadata_route

        warn_if_unauthenticated!

        Otto.logger.info "[MCP] Server enabled with HTTP endpoint: #{@http_endpoint}" if Otto.debug
      end

      def enabled?
        @enabled
      end

      # @return [Boolean] true when the endpoint was enabled with
      #   +hosted: true+
      def hosted?
        @hosted == true
      end

      private

      # #inspect shows the bearer tokens as [REDACTED] with their count.
      def redacted_inspect_value(ivar, value)
        ivar == :@auth_tokens ? redacted_placeholder(value) : super
      end

      # Publish the per-minute limits under the keys RateLimitMiddleware /
      # RateLimiter.configure_rack_attack! already read, via Otto's sanctioned
      # rate-limiting configuration entry point. Before this, the values passed
      # to enable! were dead and the hardcoded 60/20 always won.
      #
      # The endpoint travels with them. Rack::Attack is mounted by the host app
      # OUTSIDE Otto and runs before any of Otto's middleware, so the
      # env['otto.mcp_http_endpoint'] set by add_mcp_endpoint_route is not yet
      # present when the throttles are evaluated; without this, a custom
      # endpoint was compared against the '/_mcp' fallback and never throttled.
      def apply_rate_limits(options)
        return unless @enable_rate_limiting

        @otto_instance.configure_rate_limiting(
          mcp_http_endpoint: @http_endpoint,
          mcp_protocol_versions: @protocol.settings.protocol_versions,
          mcp_max_body_bytes: @max_body_bytes || nil,
          mcp_requests_per_minute: options[:requests_per_minute],
          tool_calls_per_minute: options[:tools_per_minute]
        )
      end

      # The limit on refused credentials per IP address, which applies with
      # the other limits per address.
      def build_refusal_limit(options)
        limit = options.fetch(:refused_tokens_per_minute, Auth::RefusalLimit::DEFAULT_LIMIT)
        return nil unless @enable_rate_limiting && limit

        Auth::RefusalLimit.new(limit, @http_endpoint, protocol_versions: options[:protocol_versions])
      end

      def warn_if_unauthenticated!
        return if @auth_tokens.any? || @authenticator || @allow_unauthenticated

        Otto.logger.warn format(UNAUTHENTICATED_WARNING, @http_endpoint)
      end

      # Otto's rate limiting gives Rack::Attack its configured cache_store
      # when its middleware is built, which is after the endpoint is enabled.
      def pending_cache_store(options)
        @otto_instance.security_config.rate_limiting_config[:cache_store] if options[:enable_rate_limiting]
      end

      def configure_middleware(_options)
        # Target EXECUTION order (outermost first, i.e. what a request meets in
        # turn), security-optimal:
        #   1. Origin check:   one header
        #   2. Body limit:     read no more than max_body_bytes
        #   3. Rate limiting:  configures Rack::Attack, which runs before Otto
        #   4. Authentication: reject anonymous callers before parsing bodies
        #   5. Caller limits:  charge the verified caller's request limits
        #   6. Validation:     expensive JSON schema check only on requests
        #                      that already proved themselves
        # The tool call limits are charged in the protocol handler, once it
        # has read the body.
        #
        # MiddlewareStack stores entries in the REVERSE of execution order
        # (#wrap folds with reduce, so a later array entry is a further-out
        # wrapper). Registration therefore runs innermost-first: validation is
        # pinned :innermost, then the caller limits and auth are appended,
        # then rate limiting. The previous code read the positions as
        # execution order and produced the exact inverse: validation ran
        # ahead of auth, so unauthenticated callers reached the schema
        # validator.
        #
        # The Origin check and the body limit are pinned :outermost, so they
        # run before any middleware the application adds, whether it adds it
        # before or after enabling MCP. Within that tier the later entry runs
        # first.

        middleware = @otto_instance.instance_variable_get(:@middleware)

        # Innermost (last to execute): schema validation, closest to the app.
        if @enable_validation
          middleware.add_with_position(
            Otto::MCP::SchemaValidationMiddleware,
            protocol_versions: @protocol.settings.protocol_versions,
            position: :innermost
          )
          Otto.logger.debug '[MCP] Schema validation enabled (executes last)' if Otto.debug
        end

        # Inside authentication: the caller's request limits, once the caller
        # is verified and before the body is read.
        if @protocol.settings.caller_limiter
          @otto_instance.use Otto::MCP::CallerLimitMiddleware, @http_endpoint, @protocol
          Otto.logger.debug '[MCP] Caller rate limits enabled (executes after authentication)' if Otto.debug
        end

        # Middle: authentication, outside validation and inside rate limiting.
        if @authenticator || @auth_tokens.any?
          @auth = @authenticator || Otto::MCP::Auth::TokenAuth.new(@auth_tokens)
          @otto_instance.security_config.mcp_auth = @auth
          # Pass security_config explicitly: TokenMiddleware is not in
          # MiddlewareStack#middleware_needs_config?, so #wrap would build it
          # with a nil config and — now that the middleware fails closed —
          # reject every request, valid token included.
          @otto_instance.use Otto::MCP::Auth::TokenMiddleware, @otto_instance.security_config,
            protocol_versions: @protocol.settings.protocol_versions, refusal_limit: @refusal_limit
          Otto.logger.debug '[MCP] Token authentication enabled (executes after rate limiting)' if Otto.debug
        end

        # Pinned outside everything but IP privacy: the body limit, so no
        # caller makes the endpoint read more than max_body_bytes.
        if @max_body_bytes
          middleware.add_with_position(Otto::MCP::BodyLimit, @http_endpoint, @max_body_bytes,
            protocol_versions: @protocol.settings.protocol_versions, position: :outermost)
          Otto.logger.debug '[MCP] Body limit enabled (executes before authentication)' if Otto.debug
        end

        # Pinned outside the body limit: the Origin check.
        middleware.add_with_position(Otto::MCP::OriginGuard, @http_endpoint, @allowed_origins,
          protocol_versions: @protocol.settings.protocol_versions, position: :outermost)
        Otto.logger.debug '[MCP] Origin validation enabled (executes before authentication)' if Otto.debug

        # Outside authentication: rate limiting.
        if @enable_rate_limiting
          middleware.add_with_position(
            Otto::MCP::RateLimitMiddleware,
            @otto_instance.security_config,
            position: :last
          )
          Otto.logger.debug '[MCP] Rate limiting enabled (executes first)' if Otto.debug
        end

        # Validate execution order (should pass with the positioning above).
        warnings = middleware.validate_mcp_middleware_order
        warnings.each { |warning| Otto.logger.warn warning }
      end

      def add_mcp_endpoint_route
        add_literal_route('POST', @http_endpoint, 'Otto::MCP::InternalHandler.handle_request')

        # 2026-07-28 has no GET stream and no session to DELETE. A client of
        # an earlier revision that tries either is told so with 405.
        if @protocol.settings.modern?
          %w[GET DELETE].each do |verb|
            add_literal_route(verb, @http_endpoint, 'Otto::MCP::InternalHandler.method_not_allowed')
          end
        end

        # Ensure env carries endpoint for middlewares. Close over a local copy:
        # the proc must keep announcing the endpoint it was registered for even
        # if the ivar is ever reassigned.
        endpoint = @http_endpoint
        @otto_instance.use proc { |app|
          lambda { |env|
            env['otto.mcp_http_endpoint'] = endpoint
            app.call(env)
          }
        }
      end

      # Keyed by the normalized path, as the router keys every literal route
      # and normalizes PATH_INFO before the lookup: a configured trailing
      # slash ('/a/') or the root ('/') otherwise registers a key the lookup
      # can never hit, while Otto::MCP.endpoint_path? still claims the path.
      #
      # With pattern: false the route is left out of the list the router
      # matches as patterns, so only that exact path reaches it.
      def add_literal_route(verb, path, definition, pattern: true)
        route      = Otto::Route.new(verb, path, definition)
        route.otto = @otto_instance

        key = verb.to_sym
        if pattern
          @otto_instance.routes[key] ||= []
          @otto_instance.routes[key] << route
        end
        @otto_instance.routes_literal[key] ||= {}
        @otto_instance.routes_literal[key][Otto::Utils.normalize_path(path)] = route
      end

      # The metadata document sits at the path of the URL the challenge
      # names: the well-known path followed by the path of resource_uri. A
      # client reaches it there when the application is mounted at the root
      # of the origin in resource_uri. That path can have any character a URI
      # path allows, so it is looked up as exactly that path and never
      # compiled into a pattern.
      def add_protected_resource_metadata_route
        return unless @protected_resource_metadata

        url = Auth::Challenge.metadata_url(@protected_resource_metadata['resource'])
        add_literal_route('GET', URI.parse(url).path, 'Otto::MCP::InternalHandler.protected_resource_metadata',
          pattern: false)
      end

      def build_authenticator(options)
        return nil unless options[:authenticator]

        Auth::BearerAuth.new(options[:authenticator],
          resource_uri: options[:resource_uri],
          authorization_servers: options[:authorization_servers],
          challenge_scopes: options.fetch(:scopes_supported, []),
          implied_scopes: options.fetch(:implied_scopes, {}))
      end

      def build_protected_resource_metadata(options)
        return nil unless options[:resource_uri]

        {
          'resource' => options[:resource_uri],
          'authorization_servers' => options[:authorization_servers],
          'scopes_supported' => options[:scopes_supported],
          'bearer_methods_supported' => ['header'].freeze,
        }.compact.freeze
      end

      def build_settings(options, caller_limiter)
        defaults = Settings.default
        versions = options[:protocol_versions]

        Settings.new(
          protocol_versions: versions,
          hosted: hosted?,
          auth: @authenticator,
          server_info: options.fetch(:server_info, defaults.server_info),
          instructions: options[:instructions],
          cache_ttl_ms: options.fetch(:cache_ttl_ms, defaults.cache_ttl_ms),
          request_state: (build_request_state(options[:request_state_secret]) if versions.intersect?(MODERN_PROTOCOL_VERSIONS)),
          http_endpoint: @http_endpoint,
          caller_limiter: caller_limiter,
          audit: options[:audit],
          input_request_origins: options[:input_request_origins]
        )
      end

      def build_request_state(secret)
        return RequestState.new(secret) if secret

        RequestState.new(SecureRandom.random_bytes(32),
          on_first_seal: -> { Otto.logger.warn GENERATED_STATE_SECRET_WARNING })
      end
    end

    # Internal handler class for MCP protocol endpoints
    class InternalHandler
      def self.handle_request(req, res)
        mcp_server, refusal = server_for_request
        return refusal if refusal

        status, headers, body = mcp_server.protocol.handle_request(req.env)

        res.status                   = status
        headers.each { |k, v| res[k] = v }
        res.body                     = body
        res.finish
      end

      # GET and DELETE on an endpoint that serves 2026-07-28. The request
      # has no body, so its id is unknown: the 405 follows
      # Otto::MCP::ErrorResponse.before_id, and keeps its Allow header with
      # or without a body.
      def self.method_not_allowed(req, res)
        mcp_server, refusal = server_for_request
        return refusal if refusal

        error = { code: -32_600, message: 'Invalid Request', data: 'Send JSON-RPC requests with POST' }
        status, headers, body = ErrorResponse.before_id(req.env, mcp_server.protocol.settings.protocol_versions, 405,
          error, { 'allow' => 'POST' })

        res.status = status
        headers.each { |key, value| res[key] = value }
        res.body = body
        res.finish
      end

      # The OAuth protected resource metadata document. It is public: a
      # client reads it before it has a token.
      def self.protected_resource_metadata(_req, res)
        mcp_server, refusal = server_for_request
        return refusal if refusal

        res.status          = 200
        res['content-type'] = 'application/json'
        res.body            = [JSON.generate(mcp_server.protected_resource_metadata)]
        res.finish
      end

      # @return [Array] the MCP server of the Otto that dispatched this
      #   request and nil, or nil and the response to send instead
      def self.server_for_request
        # The route dispatcher binds its owning Otto to this request's fiber.
        otto_instance = otto if respond_to?(:otto)

        if otto_instance.nil?
          return [nil, [500, { 'content-type' => 'application/json' },
                        [JSON.generate({ error: 'Otto instance not available' })]]]
        end

        mcp_server = otto_instance.mcp_server
        return [mcp_server, nil] if mcp_server&.enabled?

        [nil, [404, { 'content-type' => 'application/json' }, [JSON.generate({ error: 'MCP not enabled' })]]]
      end
      private_class_method :server_for_request
    end
  end
end
