# lib/otto/mcp/auth/token.rb
#
# frozen_string_literal: true

require 'json'
require 'rack/utils'

require_relative '../endpoint'
require_relative '../error_response'
require_relative '../errors'
require_relative 'context'
require_relative 'refusal_limit'
require_relative '../../core/redacted_inspect'

class Otto
  module MCP
    module Auth
      # Token-based authentication for MCP protocol endpoints
      class TokenAuth
        include Otto::Core::RedactedInspect

        def initialize(tokens)
          # A frozen SecretSet of frozen SecretStrings. Otto::Core::Freezable
          # only shallow-freezes a TokenAuth, and nothing here mutates the
          # tokens after construction, so they are frozen now.
          @tokens = Otto::Core::RedactedInspect.secret(Array(tokens).to_set).freeze
        end

        # A refusal is logged: a request with no credential at info, since it
        # can be a client finding out that the endpoint needs one, and an
        # Authorization header of another scheme or a token that matches none
        # as a warning.
        def authenticate(env)
          token = extract_token(env)
          return true if token && valid_token?(token)
          return refused(:warn, 'MCP token refused', env) if token
          return refused(:info, 'MCP request has no token', env) if env['HTTP_AUTHORIZATION'].to_s.empty?

          refused(:warn, 'MCP Authorization header is not a usable token', env)
        end

        # The nonempty credential selected by this authenticator, or nil.
        # @api private
        def credential_for_limit(env)
          token = extract_token(env)
          token unless token.to_s.empty?
        end

        private

        # #inspect shows the tokens as [REDACTED] with their count.
        def redacted_inspect_value(ivar, value)
          ivar == :@tokens ? redacted_placeholder(value) : super
        end

        def valid_token?(candidate)
          # Constant-time membership: compare against every configured token without
          # short-circuiting on the first match, so neither match position nor
          # membership leaks via timing. Rack::Utils.secure_compare itself is
          # constant-time for equal-length strings.
          @tokens.reduce(false) do |matched, token|
            Rack::Utils.secure_compare(token, candidate) || matched
          end
        end

        def refused(level, message, env)
          Otto.structured_log(level, message, Otto::LoggingHelpers.request_context(env))
          false
        end

        def extract_token(env)
          # Try Authorization header first (Bearer token)
          auth_header = env['HTTP_AUTHORIZATION']
          return auth_header[7..] if auth_header&.start_with?('Bearer ')

          # Try X-MCP-Token header
          env['HTTP_X_MCP_TOKEN']
        end
      end

      # Middleware that authenticates requests to the MCP endpoint.
      #
      # It serves both authenticators: {TokenAuth}, whose #authenticate
      # answers true or false for a static token, and {BearerAuth}, whose
      # #authenticate returns the verified caller as an
      # {Otto::MCP::Auth::Context}. A Context is stored in
      # +env['otto.mcp.auth']+ for the protocol handler and for tool and
      # resource handlers. Any value already under that key is removed first,
      # so an outer application cannot supply the caller.
      #
      # Once the authenticator has answered, or raised, the headers a token
      # can be sent in are removed from env, so handlers, error handlers and
      # request completion hooks do not see the token. An authenticator that
      # needs to pass something on puts it in the Context it returns.
      class TokenMiddleware
        AUTH_ENV_KEY = 'otto.mcp.auth'

        # The env keys of the headers TokenAuth reads a token from. BearerAuth
        # reads the first.
        CREDENTIAL_ENV_KEYS = %w[HTTP_AUTHORIZATION HTTP_X_MCP_TOKEN].freeze

        # The authenticator object that produced the context. The protocol
        # handler uses a context only when this is its own authenticator, so
        # a context cannot arrive from another application or from a request
        # that did not pass through this middleware.
        VOUCHER_ENV_KEY = 'otto.mcp.auth.voucher'

        # @param app [#call]
        # @param security_config [Otto::Security::Config, nil] whose mcp_auth
        #   is the authenticator
        # @param protocol_versions [Array<String>] the revisions the endpoint
        #   serves, which decide the body of the 401
        # @param refusal_limit [Otto::MCP::Auth::RefusalLimit, nil] the limit
        #   on refused credentials per IP address
        def initialize(app, security_config = nil, protocol_versions: MODERN_PROTOCOL_VERSIONS, refusal_limit: nil)
          @app               = app
          @security_config   = security_config
          @protocol_versions = protocol_versions
          @refusal_limit     = refusal_limit
        end

        def call(env)
          # Only apply to MCP endpoints
          return @app.call(env) unless mcp_endpoint?(env)

          env.delete(AUTH_ENV_KEY)
          env.delete(VOUCHER_ENV_KEY)

          # Fail closed: this middleware is only mounted when MCP auth was
          # requested, so a missing authenticator is a misconfiguration, not a
          # licence to serve the endpoint unauthenticated (issue #258).
          auth = @security_config&.mcp_auth
          outcome, refusal = authenticate(auth, env)
          return refusal if refusal

          if outcome.is_a?(Otto::MCP::Auth::Context)
            env[AUTH_ENV_KEY]    = outcome
            env[VOUCHER_ENV_KEY] = auth
          end

          @app.call(env)
        end

        private

        # The refusal is built before the credential headers are removed,
        # since its challenge says whether a token was presented.
        #
        # @return [Array] the outcome and any refusal response
        def authenticate(auth, env)
          credential = credential_for_limit(auth, env) if @refusal_limit && auth
          client     = RefusalLimit.client_key(env) if credential
          if client && (limited = @refusal_limit.refusal(env, client, credential))
            return [nil, limited]
          end

          outcome = auth&.authenticate(env)
          if outcome
            @refusal_limit.record_verified(credential) if client
            return [outcome, nil]
          end

          @refusal_limit.record_refusal(env, client) if client
          [outcome, unauthorized_response(env, auth)]
        rescue Otto::MCP::AuthenticatorError
          @refusal_limit.record_refusal(env, client) if client
          raise
        ensure
          CREDENTIAL_ENV_KEYS.each { |key| env.delete(key) }
        end

        def credential_for_limit(auth, env)
          return auth.credential_for_limit(env) if auth.respond_to?(:credential_for_limit)

          # Custom authenticators may implement only #authenticate.
          credential = CREDENTIAL_ENV_KEYS.map { |key| env[key].to_s }.reject(&:empty?).join(',')
          credential unless credential.empty?
        end

        # Exact endpoint only, normalized as the router normalizes it. A prefix
        # match would answer 401 for sibling paths (/admin beside /a) that the
        # MCP handler never receives.
        def mcp_endpoint?(env)
          endpoint = env['otto.mcp_http_endpoint'] || '/_mcp'
          Otto::MCP.endpoint_path?(env['PATH_INFO'], endpoint)
        end

        # The body has not been read, so the id is unknown. Both responses
        # have the code Otto::MCP::UNAUTHORIZED, outside the JSON-RPC range,
        # when they have a body. An endpoint with an authenticator adds the
        # challenge that tells an OAuth client where the endpoint's metadata
        # is and which scopes to request.
        def unauthorized_response(env, auth)
          error   = { code: Otto::MCP::UNAUTHORIZED, message: 'Unauthorized', data: 'Valid token required' }
          headers = auth.respond_to?(:challenge) ? { 'www-authenticate' => auth.challenge(env) } : {}
          ErrorResponse.before_id(env, @protocol_versions, 401, error, headers)
        end
      end
    end
  end
end
