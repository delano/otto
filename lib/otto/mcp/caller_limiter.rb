# lib/otto/mcp/caller_limiter.rb
#
# frozen_string_literal: true

require 'digest'
require 'json'
require 'openssl'

require_relative '../core/redacted_inspect'
require_relative 'auth/token'
require_relative 'endpoint'
require_relative 'error_response'
require_relative 'errors'
require_relative 'json_body'
require_relative 'settings'

class Otto
  module MCP
    # Per-minute limits for each verified caller of an MCP endpoint, and for
    # each tenant when tenant limits are set.
    #
    # A limit is keyed on the caller the authenticator verified and never on
    # anything the client sends. The caller is its issuer, subject and
    # tenant. The client ID is left out: a client can choose its own, so
    # counting per client ID would multiply the limit. The IP throttle in
    # {Otto::MCP::RateLimiter} stays in front of it.
    #
    # The request limits are charged by {Otto::MCP::CallerLimitMiddleware}
    # once the request is authenticated, before its body is read. The tool
    # call limits are charged by the protocol handler once the body names
    # +tools/call+.
    #
    # Counting is the counter's work. It takes +(key, period_seconds)+,
    # increments the count for that key in the current period, and returns
    # the new count, in one operation of a store every process shares. Otto
    # never reads a count separately from incrementing it. A counter that
    # raises or returns anything but an Integer fails the request with 503:
    # the limits are never skipped because the store cannot be reached.
    #
    # #inspect shows the counter and the HMAC key as [REDACTED]: the
    # counter's own #inspect can print the store's address or password.
    class CallerLimiter
      include Otto::Core::RedactedInspect

      # Length of one counting period, in seconds.
      PERIOD = 60

      # Retry-After of the 503 sent when the counter fails.
      UNAVAILABLE_RETRY_AFTER = 10

      # Logged when an endpoint with an authenticator has no counter.
      NO_COUNTER_WARNING = <<~MSG.gsub(/\s+/, ' ').strip.freeze
        [MCP] HTTP endpoint %s does not limit callers: no counter is
        available for caller_rate_limits. Pass rate_limit_counter:, or give
        Rack::Attack.cache a store before enabling MCP. Pass
        caller_rate_limits: false to acknowledge this intentionally.
      MSG

      # Raised when a hosted endpoint has no counter.
      NO_COUNTER_HOSTED = <<~MSG.gsub(/\s+/, ' ').strip.freeze
        MCP hosted: true requires a counter for caller_rate_limits. Pass
        rate_limit_counter:, or give Rack::Attack.cache a store before
        enabling MCP.
      MSG

      # Limits used when +caller_rate_limits:+ is not given.
      DEFAULTS = { requests_per_minute: 120, tool_calls_per_minute: 20 }.freeze

      # Every limit +caller_rate_limits:+ accepts. The tenant limits are unset
      # unless given.
      RULES = %i[requests_per_minute tool_calls_per_minute tenant_requests_per_minute tenant_tool_calls_per_minute].freeze

      # The limits charged for every request, and those charged for a
      # tools/call request as well.
      REQUEST_RULES = %i[requests_per_minute tenant_requests_per_minute].freeze
      TOOL_CALL_RULES = %i[tool_calls_per_minute tenant_tool_calls_per_minute].freeze

      # Raised in place of a count that is not an Integer.
      class CounterError < StandardError; end

      # The default counter: an increment in Rack::Attack's cache store, in
      # the key and period Rack::Attack::Cache#count uses. It does not call
      # #count, which counts 1 when the store's increment returns nil, as
      # Rack::Attack's Redis and Dalli proxies do when the store cannot be
      # reached. Here nil reaches the limiter, which treats it as a failure,
      # so the store's increment must create a missing key.
      class StoreCounter
        # @param key [String]
        # @param period [Integer] seconds
        # @return [Integer, nil] the store's answer
        def call(key, period)
          cache = ::Rack::Attack.cache
          now   = Time.now.to_i
          cache.store&.increment("#{cache.prefix}:#{now / period}:#{key}", 1, expires_in: period - (now % period) + 1)
        end
      end

      # The limiter for an endpoint, from its canonical options. The limits
      # are on when the endpoint has an authenticator and they are not
      # +false+.
      #
      # @param options [Hash] canonical MCP options
      # @param pending_store [Object, nil] see {.default_counter}
      # @return [Otto::MCP::CallerLimiter, nil] nil when the limits are off,
      #   or when no counter is available outside the hosted profile, which
      #   is logged as a warning
      # @raise [ArgumentError] when a hosted endpoint has no counter
      def self.for_endpoint(options, pending_store = nil)
        return nil if options[:authenticator].nil? || options[:caller_rate_limits] == false

        counter = options.fetch(:rate_limit_counter) { default_counter(pending_store) }
        if counter
          return new(options.fetch(:caller_rate_limits, DEFAULTS), counter, options[:http_endpoint],
            digest_key: digest_key(options[:request_state_secret]), protocol_versions: options.fetch(:protocol_versions))
        end
        raise ArgumentError, NO_COUNTER_HOSTED if options[:hosted]

        Otto.logger.warn format(NO_COUNTER_WARNING, options[:http_endpoint])
        nil
      end

      # The counter Otto uses when +rate_limit_counter:+ is not given: a
      # {StoreCounter}, when Rack::Attack is loaded and its cache has a store,
      # or will have one when Otto's rate limiting configures it.
      #
      # @param pending_store [Object, nil] the +cache_store+ Otto's rate
      #   limiting configuration will give Rack::Attack
      # @return [#call, nil]
      def self.default_counter(pending_store = nil)
        return nil unless defined?(::Rack::Attack)
        return nil unless ::Rack::Attack.cache.store || pending_store

        StoreCounter.new
      end

      # The key for the HMAC of a caller in the counter's keys, derived from
      # +request_state_secret+ under a label of its own. Without a secret the
      # digest is a plain SHA-256: a pseudonym that anyone who can read the
      # store and guess identifiers can reverse.
      #
      # @param secret [String, nil]
      # @return [String, nil]
      def self.digest_key(secret)
        return nil if secret.nil?

        OpenSSL::KDF.hkdf(secret, salt: 'otto.mcp.caller_limits', info: 'hmac-sha256 v1', length: 32, hash: 'SHA256')
      end

      # @return [Hash{Symbol=>Integer}]
      attr_reader :limits

      # @param limits [Hash{Symbol=>Integer}] canonical +caller_rate_limits+
      # @param counter [#call]
      # @param endpoint [String] the MCP endpoint path, so that two endpoints
      #   in one process count apart
      # @param digest_key [String, nil] see {.digest_key}
      # @param protocol_versions [Array<String>] the revisions the endpoint
      #   serves, which decide the body of a refusal
      def initialize(limits, counter, endpoint, digest_key: nil, protocol_versions: MODERN_PROTOCOL_VERSIONS)
        @limits            = limits
        @counter           = counter
        @endpoint          = endpoint
        @digest_key        = digest_key
        @protocol_versions = protocol_versions
      end

      # Charge the request limits of a verified caller, before the body is
      # parsed. A 429 then has no id (see Otto::MCP::ErrorResponse.before_id).
      # The block, when given, finds the body for a 503, which is rare
      # enough to be worth a parse, so that the 503 can return its id.
      #
      # @param env [Hash] Rack env
      # @param auth [Otto::MCP::Auth::Context] the verified caller
      # @yieldreturn [Object] the parsed request body, or nil
      # @return [Array, nil] the Rack response refusing the request, or nil
      #   to serve it
      def charge_request(env, auth, &failure_body)
        charge(env, auth, REQUEST_RULES, failure_body: failure_body)
      end

      # Charge the tool call limits of a verified caller once the body names
      # tools/call.
      #
      # @param env [Hash] Rack env
      # @param auth [Otto::MCP::Auth::Context, nil] the verified caller; a
      #   request without one is not counted
      # @param data [Object] the parsed request body
      # @return [Array, nil] the Rack response refusing the request, or nil
      def charge_tool_call(env, auth, data)
        return nil unless auth && data.is_a?(Hash) && data['method'] == 'tools/call'

        charge(env, auth, TOOL_CALL_RULES, body: data, read: true)
      end

      private

      # The instance variables #inspect leaves out.
      REDACTED_IVARS = %i[@counter @digest_key].freeze
      private_constant :REDACTED_IVARS

      def redacted_inspect_value(ivar, value)
        REDACTED_IVARS.include?(ivar) ? redacted_placeholder(value) : super
      end

      # Limits are counted in the order given, and counting stops at the
      # first one exceeded. A caller with no tenant is not counted under a
      # tenant. +read+ says whether the body has been read, so that +body+
      # is the request's.
      def charge(env, auth, rules, body: nil, read: false, failure_body: nil)
        rules.each do |rule|
          next unless @limits.key?(rule) && (key = key_for(rule, auth))

          begin
            count = count(key)
          rescue StandardError => e
            return unavailable(env, e, failure_body ? failure_body.call : body, read)
          end
          return over_limit(env, auth, rule, body, read) if count > @limits[rule]
        end
        nil
      end

      def count(key)
        count = @counter.call(key, PERIOD)
        raise CounterError, "MCP rate_limit_counter returned #{count.class}" unless count.is_a?(Integer)

        count
      end

      # The store never contains a subject or tenant name, only its HMAC (or
      # its digest, without a request_state_secret).
      def key_for(rule, auth)
        if rule.to_s.start_with?('tenant_')
          return nil if auth.tenant.nil?

          identity = JSON.generate([auth.issuer, auth.tenant])
        else
          identity = JSON.generate([auth.issuer, auth.subject, auth.tenant])
        end

        digest = @digest_key ? OpenSSL::HMAC.hexdigest('SHA256', @digest_key, identity) : Digest::SHA256.hexdigest(identity)
        "otto.mcp:#{@endpoint}:#{rule}:#{digest}"
      end

      # Periods start at multiples of PERIOD seconds since the epoch, as
      # Rack::Attack counts them.
      def over_limit(env, auth, rule, body, read)
        Otto.structured_log(:warn, 'MCP call refused: caller rate limit',
          Otto::LoggingHelpers.request_context(env).merge(rule: rule, client_id: auth.client_id))

        retry_after = PERIOD - (Time.now.to_i % PERIOD)
        respond(env, 429, retry_after, body, read, code: TOO_MANY_REQUESTS, message: 'Rate limit exceeded',
          data: { retry_after: retry_after, limit: @limits[rule], period: PERIOD })
      end

      # The exception's message is not logged: a store's error can name its
      # address or credentials.
      def unavailable(env, error, body, read)
        Otto.structured_log(:warn, 'MCP rate limit counter failed',
          Otto::LoggingHelpers.request_context(env).merge(error_class: error.class.name))

        respond(env, 503, UNAVAILABLE_RETRY_AFTER, body, read, code: SERVICE_UNAVAILABLE, message: 'Service Unavailable')
      end

      # A refusal returns the request's id when it is a String or an Integer.
      # Without one, a refusal before the body is read follows
      # Otto::MCP::ErrorResponse.before_id, and one after it
      # Otto::MCP::ErrorResponse.after_read.
      def respond(env, status, retry_after, body, read, **error)
        headers = { 'retry-after' => retry_after.to_s }
        if read || ErrorResponse.id?((body['id'] if body.is_a?(Hash)))
          ErrorResponse.after_read(env, body, @protocol_versions, status, error, headers)
        else
          ErrorResponse.before_id(env, @protocol_versions, status, error, headers)
        end
      end
    end

    # Charges a verified caller's request limits once the authentication
    # middleware has accepted the request, before the body is read, parsed
    # or validated. A request that fails any of those later is still
    # counted.
    class CallerLimitMiddleware
      # @param app [#call]
      # @param endpoint [String] the MCP endpoint path
      # @param protocol [Otto::MCP::Protocol] whose settings name the limiter
      #   and the authenticator
      def initialize(app, endpoint, protocol)
        @app      = app
        @endpoint = endpoint
        @protocol = protocol
      end

      def call(env)
        return @app.call(env) unless Otto::MCP.endpoint_path?(env['PATH_INFO'], @endpoint)

        settings = @protocol.settings
        limiter  = settings.caller_limiter
        vouched  = settings.auth && env[Auth::TokenMiddleware::VOUCHER_ENV_KEY].equal?(settings.auth)
        auth     = env[Auth::TokenMiddleware::AUTH_ENV_KEY] if vouched
        refusal  = limiter.charge_request(env, auth) { buffered_body(env) } if limiter && auth.is_a?(Auth::Context)
        refusal || @app.call(env)
      end

      private

      # The parsed body that Otto::MCP::BodyLimit has already read. Without
      # the body limit the body is not read here.
      def buffered_body(env)
        body = env[JSONBody::BUFFER_KEY]
        JSONBody.parse(body) if body
      rescue JSON::ParserError
        nil
      end
    end
  end
end
