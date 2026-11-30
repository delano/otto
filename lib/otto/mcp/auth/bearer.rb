# lib/otto/mcp/auth/bearer.rb
#
# frozen_string_literal: true

require 'uri'

require_relative '../errors'
require_relative '../../core/redacted_inspect'
require_relative 'context'

class Otto
  module MCP
    module Auth
      # Builds the +WWW-Authenticate+ value for an MCP endpoint.
      #
      # Every parameter comes from configuration or from a tool definition.
      # Nothing from the request is echoed.
      module Challenge
        WELL_KNOWN_PATH = '/.well-known/oauth-protected-resource'

        # @param resource_metadata [String, nil] URL of the protected resource
        #   metadata document
        # @param scopes [Array<String>] scopes to name in the challenge
        # @param error [String, nil] an RFC 6750 error code
        # @return [String] e.g. +Bearer resource_metadata="...", scope="a b"+
        def self.bearer(resource_metadata: nil, scopes: [], error: nil)
          params = {
                        error: error,
                        scope: (scopes.join(' ') unless scopes.empty?),
            resource_metadata: resource_metadata,
          }.compact
          return 'Bearer' if params.empty?

          "Bearer #{params.map { |name, value| %(#{name}="#{value.to_s.gsub(/["\\]/) { |char| "\\#{char}" }}") }.join(', ')}"
        end

        # Where the metadata document for +resource_uri+ is published: the
        # well-known path inserted between the host and the resource's path.
        #
        # @param resource_uri [String] canonical URI of the MCP endpoint
        # @return [String]
        def self.metadata_url(resource_uri)
          uri       = URI.parse(resource_uri)
          path      = uri.path.to_s == '/' ? '' : uri.path.to_s
          authority = uri.port == uri.default_port ? uri.host : "#{uri.host}:#{uri.port}"
          url       = "#{uri.scheme}://#{authority}#{WELL_KNOWN_PATH}#{path}"
          uri.query ? "#{url}?#{uri.query}" : url
        end
      end

      # Authenticates an MCP request from its +Authorization: Bearer+ header.
      #
      # Otto reads the header and hands the token to the application's
      # verifier, which returns an {Otto::MCP::Auth::Context} for a token it
      # accepts and nil for one it rejects. Otto reads no other header and no
      # query parameter, and it does not log or store the token.
      #
      # When the endpoint has a resource URI, a Context whose audience does
      # not name that URI is rejected, so a token issued for another service
      # cannot be used here even if the verifier accepts it. When the
      # endpoint names its authorization servers, a Context whose issuer is
      # not one of them, or that names no issuer, is rejected too, so a
      # verifier that trusts more issuers than the endpoint publishes cannot
      # admit a token from one of the others.
      #
      # A verifier that raises is a server error, never a 401 and never a
      # success: an outage in the token store must not look like either. The
      # exception that reaches Otto's error handling is an
      # {Otto::MCP::AuthenticatorError} with the original's class and
      # backtrace, without its message, which could quote the token, and
      # without a cause.
      #
      # #inspect shows the verifier as [REDACTED]: its own #inspect can print
      # the key material it was built with.
      class BearerAuth
        include Otto::Core::RedactedInspect

        # A token longer than this is rejected before the verifier sees it.
        MAX_TOKEN_BYTES = 4096

        # RFC 6750 section 2.1: the scheme, one or more spaces, a b64token.
        # The scheme is compared without regard to case (RFC 9110).
        CREDENTIALS = %r{\ABearer +([A-Za-z0-9\-._~+/]+=*)\s*\z}i

        # @return [String, nil] canonical URI of the endpoint
        attr_reader :resource_uri

        # @return [Array<String>] scopes named in a challenge to a request
        #   that has no valid token
        attr_reader :challenge_scopes

        # @return [Array<String>, nil] issuers whose tokens the endpoint
        #   accepts; nil when it does not name any
        attr_reader :authorization_servers

        # @param verifier [#call] takes +(token, env)+
        # @param resource_uri [String, nil]
        # @param authorization_servers [Array<String>, nil] when given, a
        #   Context's issuer must be one of them, compared as exact strings
        # @param challenge_scopes [Array<String>]
        # @param implied_scopes [Hash{String => Array<String>}] each scope and
        #   every scope it implies, closed under implication
        def initialize(verifier, resource_uri: nil, authorization_servers: nil, challenge_scopes: [], implied_scopes: {})
          @verifier              = verifier
          @resource_uri          = resource_uri
          @authorization_servers = authorization_servers
          @challenge_scopes      = challenge_scopes
          @implied_scopes        = implied_scopes
        end

        # @param env [Hash] Rack env
        # @return [Otto::MCP::Auth::Context, nil]
        # @raise [TypeError] if the verifier returns anything but a Context,
        #   nil or false
        # @raise [Otto::MCP::AuthenticatorError] if the verifier raises
        def authenticate(env)
          token = self.class.token(env)
          return refused(env) unless token

          context = verify(token, env)
          return refused(env, 'MCP token refused by the authenticator') unless context

          unless context.is_a?(Context)
            raise TypeError,
                  "MCP authenticator must return an Otto::MCP::Auth::Context or nil, got #{context.class}"
          end

          with_implied_scopes(context) if audience_accepted?(context, env) && issuer_accepted?(context, env)
        end

        # The credential that would reach the verifier, or nil.
        # @api private
        def credential_for_limit(env)
          self.class.token(env)
        end

        # @param env [Hash] Rack env
        # @param error [String, nil] RFC 6750 error code
        # @param scopes [Array<String>, nil] scopes to name; the configured
        #   challenge scopes when nil
        # @return [String] the +WWW-Authenticate+ value
        def challenge(env = nil, error: nil, scopes: nil)
          error ||= 'invalid_token' if env && self.class.presented?(env)
          Challenge.bearer(
            resource_metadata: @resource_uri && Challenge.metadata_url(@resource_uri),
            scopes: scopes || @challenge_scopes,
            error: error
          )
        end

        # @param env [Hash] Rack env
        # @return [String, nil] the bearer token, or nil when the header is
        #   absent, uses another scheme, is malformed or is too long
        def self.token(env)
          header = env['HTTP_AUTHORIZATION']
          return nil unless header.is_a?(String) && header.bytesize <= MAX_TOKEN_BYTES + 16

          # Matched as bytes: a header with bytes that are not valid in its
          # tagged encoding is malformed, not an error.
          token = header.b[CREDENTIALS, 1]
          token.force_encoding(Encoding::UTF_8) if token && token.bytesize <= MAX_TOKEN_BYTES
        end

        # @param env [Hash] Rack env
        # @return [Boolean] true when the request sent a Bearer credential,
        #   valid or not
        def self.presented?(env)
          env['HTTP_AUTHORIZATION'].to_s.b.match?(/\ABearer(\s|\z)/i)
        end

        private

        def redacted_inspect_value(ivar, value)
          ivar == :@verifier ? redacted_placeholder(value) : super
        end

        def verify(token, env)
          @verifier.call(token, env)
        rescue StandardError => e
          # The original's message can quote the token, and a cause would
          # keep it within reach of an error reporter.
          raise AuthenticatorError.new(e), cause: nil
        end

        # The context's scopes, and every scope they imply. A handler reads
        # the same scopes Otto checks.
        #
        # The widened context is built in the authenticator's own class from
        # Context's members, so state a subclass derives from the scopes is
        # derived again. A subclass whose #initialize does not accept those
        # keywords alone raises ArgumentError there; it gets a copy instead,
        # with its instance variables and only Context's #initialize run, so
        # the request does not fail. State such a subclass derived from the
        # scopes is then the old state.
        def with_implied_scopes(context)
          implied = context.scopes.flat_map { |scope| @implied_scopes.fetch(scope, []) } - context.scopes
          return context if implied.empty?

          scopes = context.scopes + implied.uniq
          begin
            context.class.new(**context.to_h, scopes: scopes)
          rescue ArgumentError
            copy_with_scopes(context, scopes)
          end
        end

        def copy_with_scopes(context, scopes)
          widened = context.class.allocate
          context.instance_variables.each { |name| widened.instance_variable_set(name, context.instance_variable_get(name)) }
          CONTEXT_INITIALIZE.bind_call(widened, **CONTEXT_TO_H.bind_call(context), scopes: scopes)
          widened
        end

        CONTEXT_INITIALIZE = Context.instance_method(:initialize)
        CONTEXT_TO_H       = Context.instance_method(:to_h)
        private_constant :CONTEXT_INITIALIZE, :CONTEXT_TO_H

        def audience_accepted?(context, env)
          return true if @resource_uri.nil? || context.issued_for?(@resource_uri)

          log_refusal('MCP token not issued for this endpoint', env, resource: @resource_uri, client_id: context.client_id)
          false
        end

        def issuer_accepted?(context, env)
          return true if @authorization_servers.nil? || @authorization_servers.include?(context.issuer)

          log_refusal('MCP token not issued by an authorization server of this endpoint', env,
            issuer: context.issuer, client_id: context.client_id)
          false
        end

        def log_refusal(message, env, details)
          Otto.structured_log(:warn, message, Otto::LoggingHelpers.request_context(env).merge(details))
        end

        # A request with no Authorization header is how a client learns where
        # to get a token, so it is logged at info. A header that is not a
        # usable Bearer token, whatever its scheme, and a token the
        # authenticator refuses, are logged as warnings.
        #
        # @return [nil]
        def refused(env, message = nil)
          if message.nil? && env['HTTP_AUTHORIZATION'].to_s.empty?
            Otto.structured_log(:info, 'MCP request has no bearer token', Otto::LoggingHelpers.request_context(env))
          else
            log_refusal(message || 'MCP Authorization header is not a usable bearer token', env, {})
          end
          nil
        end
      end
    end
  end
end
