# lib/otto/mcp/auth/refusal_limit.rb
#
# frozen_string_literal: true

require 'digest'

require_relative '../error_response'
require_relative '../errors'

class Otto
  module MCP
    module Auth
      # A limit on the tokens an IP address may have refused, which keeps a
      # flood of made-up tokens from reaching an authenticator that does
      # costly work for each, such as token introspection.
      #
      # The limit per IP address on all requests has to leave room for the
      # callers of a hosted client that share one address, so it is high
      # once the endpoint counts each caller. This one counts only requests
      # whose credential the authenticator refused. Once an address reaches
      # it, every request from that address that presents a credential is
      # answered with 429 without calling the authenticator until
      # {BAN_SECONDS} have passed. A request without a credential does not
      # reach the authenticator and is not counted or refused here.
      #
      # It counts in Rack::Attack's cache, with Rack::Attack::Fail2Ban, since
      # it has to read whether an address is refused before the
      # authenticator runs. Without a store in that cache it does nothing.
      # A store that cannot be reached leaves the request to the
      # authenticator, like Rack::Attack's own throttles.
      #
      # Addresses are compared as Otto::Request#ip gives them, which is the
      # masked address when IP privacy masks it, so the callers in one masked
      # range share the limit.
      class RefusalLimit
        # Length of one counting period, in seconds.
        PERIOD = 60

        # How long an address stays refused once it reaches the limit.
        BAN_SECONDS = 60

        # Used when +refused_tokens_per_minute:+ is not given.
        DEFAULT_LIMIT = 30

        # @return [Integer]
        attr_reader :limit

        # @param limit [Integer] refusals a minute per IP address
        # @param endpoint [String] the MCP endpoint path, so that two
        #   endpoints in one process count apart
        # @param protocol_versions [Array<String>] the revisions the endpoint
        #   serves, which decide the body of a 429
        def initialize(limit, endpoint, protocol_versions: MODERN_PROTOCOL_VERSIONS)
          @limit             = limit
          @endpoint          = endpoint
          @protocol_versions = protocol_versions
        end

        # The 429 for an address that reached the limit, or nil.
        #
        # @param env [Hash] Rack env
        # @param ip [String, nil]
        # @return [Array, nil] Rack response
        def refusal(env, ip)
          return nil unless active?(ip) && ::Rack::Attack::Fail2Ban.banned?(discriminator(ip))

          Otto.structured_log(:warn, 'MCP request refused: too many refused tokens', Otto::LoggingHelpers.request_context(env))
          error = { code: TOO_MANY_REQUESTS, message: 'Rate limit exceeded',
                    data: { retry_after: BAN_SECONDS, limit: @limit, period: PERIOD } }
          ErrorResponse.before_id(env, @protocol_versions, 429, error, 'retry-after' => BAN_SECONDS.to_s)
        end

        # Count a refused credential.
        #
        # @param ip [String, nil]
        # @return [void]
        def record(ip)
          return unless active?(ip)

          ::Rack::Attack::Fail2Ban.filter(discriminator(ip), maxretry: @limit, findtime: PERIOD, bantime: BAN_SECONDS) { true }
        end

        private

        def active?(ip)
          !ip.nil? && defined?(::Rack::Attack::Fail2Ban) && !::Rack::Attack.cache.store.nil?
        end

        # The address is digested so the store does not hold it.
        def discriminator(ip)
          "otto.mcp:#{@endpoint}:refused_tokens:#{Digest::SHA256.hexdigest(ip)}"
        end
      end
    end
  end
end
