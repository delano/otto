# lib/otto/mcp/caller_limiter.rb
#
# frozen_string_literal: true

require 'digest'
require 'json'

require_relative 'errors'

class Otto
  module MCP
    # Per-minute limits for each verified caller of an MCP endpoint, and for
    # each tenant when tenant limits are set.
    #
    # The protocol handler asks once it has read the body, after
    # authentication, so a limit is keyed on the caller the authenticator
    # verified and never on anything the client sends. The IP throttle in
    # {Otto::MCP::RateLimiter} stays in front of it.
    #
    # Counting is the counter's work. It takes +(key, period_seconds)+,
    # increments the count for that key in the current period, and returns
    # the new count, in one operation of a store every process shares. Otto
    # never reads a count separately from incrementing it.
    class CallerLimiter
      # Length of one counting period, in seconds.
      PERIOD = 60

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
        return new(options.fetch(:caller_rate_limits, DEFAULTS), counter, options[:http_endpoint]) if counter
        raise ArgumentError, NO_COUNTER_HOSTED if options[:hosted]

        Otto.logger.warn format(NO_COUNTER_WARNING, options[:http_endpoint])
        nil
      end

      # The counter Otto uses when +rate_limit_counter:+ is not given:
      # Rack::Attack's cache, when Rack::Attack is loaded and its cache has a
      # store, or will have one when Otto's rate limiting configures it.
      #
      # @param pending_store [Object, nil] the +cache_store+ Otto's rate
      #   limiting configuration will give Rack::Attack
      # @return [#call, nil]
      def self.default_counter(pending_store = nil)
        return nil unless defined?(::Rack::Attack)
        return nil unless ::Rack::Attack.cache.store || pending_store

        ->(key, period) { ::Rack::Attack.cache.count(key, period) }
      end

      # @return [Hash{Symbol=>Integer}]
      attr_reader :limits

      # @param limits [Hash{Symbol=>Integer}] canonical +caller_rate_limits+
      # @param counter [#call]
      # @param endpoint [String] the MCP endpoint path, so that two endpoints
      #   in one process count apart
      def initialize(limits, counter, endpoint)
        @limits   = limits
        @counter  = counter
        @endpoint = endpoint
      end

      # Count a request of a verified caller and answer 429 when it is over
      # a limit. The refusal is logged with the limit's name and the client.
      #
      # @param env [Hash] Rack env
      # @param auth [Otto::MCP::Auth::Context, nil] the verified caller; a
      #   request without one is not counted
      # @param data [Object] the parsed request body
      # @param omit_null_id [Boolean] true when the endpoint serves no
      #   revision with a null id
      # @return [Array, nil] the Rack response, or nil to serve the request
      def refusal(env, auth, data, omit_null_id:)
        return nil if auth.nil?

        request  = data.is_a?(Hash) ? data : {}
        exceeded = exceeded(auth, request['method'])
        return nil unless exceeded

        Otto.structured_log(:warn, 'MCP call refused: caller rate limit',
          Otto::LoggingHelpers.request_context(env).merge(rule: exceeded[:rule], client_id: auth.client_id))
        rate_limited(request['id'], exceeded, omit_null_id)
      end

      # Count this request against every limit that applies to it.
      #
      # Limits are counted in the order of {RULES}, and counting stops at the
      # first one exceeded. A caller with no tenant is not counted under a
      # tenant.
      #
      # @param auth [Otto::MCP::Auth::Context] the verified caller
      # @param method [String] the JSON-RPC method
      # @return [Hash, nil] +:rule+, +:limit+, +:period+ and +:retry_after+
      #   of the limit this request exceeds, or nil
      # @raise [TypeError] if the counter returns anything but an Integer
      def exceeded(auth, method)
        applicable(method).each do |rule|
          key = key_for(rule, auth)
          next unless key

          count = @counter.call(key, PERIOD)
          raise TypeError, "MCP rate_limit_counter must return an Integer, got #{count.class}" unless count.is_a?(Integer)
          return over(rule) if count > @limits[rule]
        end
        nil
      end

      private

      def applicable(method)
        tool_call = method == 'tools/call'
        RULES.select { |rule| @limits.key?(rule) && (tool_call || !rule.to_s.include?('tool_calls')) }
      end

      # The caller's identity is hashed, so the shared store never contains a
      # subject or tenant name.
      def key_for(rule, auth)
        if rule.to_s.start_with?('tenant_')
          return nil if auth.tenant.nil?

          identity = JSON.generate([auth.issuer, auth.tenant])
        else
          identity = auth.principal_key
        end

        "otto.mcp:#{@endpoint}:#{rule}:#{Digest::SHA256.hexdigest(identity)}"
      end

      # Periods start at multiples of PERIOD seconds since the epoch, as
      # Rack::Attack counts them.
      def over(rule)
        { rule: rule, limit: @limits[rule], period: PERIOD, retry_after: PERIOD - (Time.now.to_i % PERIOD) }
      end

      # An id that is not a String or an Integer is not returned, and with
      # omit_null_id nor is a missing one.
      def rate_limited(id, exceeded, omit_null_id)
        id    = nil unless id.is_a?(String) || id.is_a?(Integer)
        error = { code: TOO_MANY_REQUESTS, message: 'Rate limit exceeded', data: exceeded.slice(:retry_after, :limit, :period) }
        body  = { jsonrpc: '2.0', id: id, error: error }
        body.delete(:id) if id.nil? && omit_null_id

        [429, { 'content-type' => 'application/json', 'retry-after' => exceeded[:retry_after].to_s }, [JSON.generate(body)]]
      end
    end
  end
end
