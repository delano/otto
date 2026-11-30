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
      # whose credential the authenticator refused, or raised on. Once an
      # address reaches it, a request from that address that presents a
      # credential is answered with 429 without calling the authenticator
      # until {BAN_SECONDS} have passed, unless that same credential was
      # accepted in the last {VERIFIED_SECONDS}. So a caller whose token
      # keeps working is not held off by a neighbour's bad tokens; a new or
      # refreshed token from that address waits for the ban to end. A request
      # without a credential is not counted or refused here.
      #
      # It counts in Rack::Attack's cache, with Rack::Attack::Fail2Ban, since
      # it has to read whether an address is refused before the
      # authenticator runs. Without a store in that cache it does nothing.
      # A store that cannot be reached leaves the request to the
      # authenticator, like Rack::Attack's own throttles. The store holds
      # digests only: of the address, and of each accepted credential.
      #
      # An address is the client's full address, by the daily-rotating hash
      # IP privacy computes before it masks the address, so the callers in
      # one masked range do not share the count.
      class RefusalLimit
        # Length of one counting period, in seconds.
        PERIOD = 60

        # How long an address stays refused once it reaches the limit.
        BAN_SECONDS = 60

        # How long an accepted credential passes a ban.
        VERIFIED_SECONDS = 300

        # Used when +refused_tokens_per_minute:+ is not given.
        DEFAULT_LIMIT = 30

        # The client's full address as a key: the hash IP privacy computed
        # before masking, or the address when privacy is off.
        #
        # @param env [Hash] Rack env
        # @return [String, nil]
        def self.client_key(env)
          request = Otto::Request.new(env)
          hashed  = request.hashed_ip
          hashed && !hashed.empty? ? "h:#{hashed}" : request.ip&.then { |ip| "a:#{ip}" }
        end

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

        # The 429 for an address that reached the limit, or nil. A credential
        # accepted recently passes.
        #
        # @param env [Hash] Rack env
        # @param client [String, nil] from {.client_key}
        # @param credential [String] the credential recognized by the authenticator
        # @return [Array, nil] Rack response
        def refusal(env, client, credential)
          blocked = with_cache(client) do
            ::Rack::Attack::Fail2Ban.banned?(discriminator(client)) && !::Rack::Attack.cache.read(verified_key(credential))
          end
          return nil unless blocked

          error = { code: TOO_MANY_REQUESTS, message: 'Rate limit exceeded',
                    data: { retry_after: BAN_SECONDS, limit: @limit, period: PERIOD } }
          ErrorResponse.before_id(env, @protocol_versions, 429, error, 'retry-after' => BAN_SECONDS.to_s)
        end

        # Count a refused credential. The refusal that starts a ban is
        # logged, once per ban.
        #
        # @param env [Hash] Rack env
        # @param client [String, nil] from {.client_key}
        # @return [void]
        def record_refusal(env, client)
          banned = with_cache(client) do
            key = discriminator(client)
            ::Rack::Attack::Fail2Ban.filter(key, maxretry: @limit, findtime: PERIOD, bantime: BAN_SECONDS) { true }
            ::Rack::Attack::Fail2Ban.banned?(key)
          end
          return unless banned

          Otto.structured_log(:warn, 'MCP address refused for too many refused tokens',
            Otto::LoggingHelpers.request_context(env).merge(limit: @limit, ban_seconds: BAN_SECONDS))
        end

        # Remember a credential the authenticator accepted.
        #
        # @param credential [String]
        # @return [void]
        def record_verified(credential)
          with_cache(credential) { ::Rack::Attack.cache.write(verified_key(credential), 1, VERIFIED_SECONDS) }
        end

        private

        def with_cache(value)
          return if value.nil? || !defined?(::Rack::Attack::Fail2Ban) || ::Rack::Attack.cache.store.nil?

          yield
        rescue StandardError
          # The limiter is best effort. Cache failures leave authentication in charge.
          nil
        end

        # The address is digested so the store does not hold it.
        def discriminator(client)
          "otto.mcp:#{@endpoint}:refused_tokens:#{Digest::SHA256.hexdigest(client)}"
        end

        def verified_key(credential)
          "otto.mcp:#{@endpoint}:verified_credential:#{Digest::SHA256.hexdigest(credential)}"
        end
      end
    end
  end
end
