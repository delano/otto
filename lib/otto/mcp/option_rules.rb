# lib/otto/mcp/option_rules.rb
#
# frozen_string_literal: true

require 'ipaddr'
require 'uri'

require_relative 'call'
require_relative 'caller_limiter'
require_relative 'origin_guard'
require_relative 'settings'
require_relative 'tool'

class Otto
  module MCP
    # Validation for the options that select protocol revisions, the
    # authenticator and the hosted profile (see
    # {Otto::MCP::Options::EXTENDED_ALIASES}).
    #
    # A supplied +nil+ is always refused. +authenticator: lookup(...)+ that
    # found nothing would otherwise enable an endpoint with no authentication.
    #
    # @api private
    module OptionRules
      SECRET_MIN_BYTES = 32

      # @param key [Symbol] canonical option name
      # @param value [Object] supplied value
      # @return [Object] the value in its canonical form
      # @raise [ArgumentError] if the value is not acceptable for the option
      def self.coerce(key, value)
        raise ArgumentError, "MCP #{key} was supplied as nil. Omit the option to leave it unset." if value.nil?

        case key
        when :protocol_versions then protocol_versions(value)
        when :hosted then boolean(key, value)
        when :authenticator then callable(key, value)
        when :resource_uri then published_url(key.to_s, value)
        when :authorization_servers then authorization_servers(value)
        when :scopes_supported then Tool.normalize_scopes(list(key, value), 'MCP scopes_supported')
        when :implied_scopes then implied_scopes(value)
        when :allowed_origins then origins(value)
        when :request_state_secret then secret(key, value)
        when :server_info then server_info(value)
        when :instructions then text(key, value)
        when :cache_ttl_ms then non_negative(key, value)
        when :caller_rate_limits then caller_rate_limits(value)
        when :rate_limit_counter then callable(key, value, 'key, period_seconds')
        when :max_body_bytes, :refused_tokens_per_minute then value == false ? false : positive(key, value)
        when :audit then callable(key, value, 'entry')
        when :input_request_origins then input_request_origins(value)
        else value
        end
      end

      # Refuse combinations that would leave an endpoint less protected than
      # its options say, and fill in what the hosted profile implies.
      #
      # @param canonical [Hash] canonical options; +:protocol_versions+ is
      #   added when +:hosted+ is true and none was supplied
      # @raise [ArgumentError]
      def self.check!(canonical)
        check_authenticator!(canonical)
        check_resource!(canonical)
        check_hosted!(canonical) if canonical[:hosted]
        check_guards!(canonical)
      end

      def self.check_authenticator!(canonical)
        return unless canonical[:authenticator]

        static = !canonical[:auth_tokens].empty?
        raise ArgumentError, 'MCP authenticator and auth_tokens cannot both be set: use one way to authenticate' if static

        open = canonical[:allow_unauthenticated]
        raise ArgumentError, 'MCP authenticator and allow_unauthenticated: true contradict each other' if open
      end
      private_class_method :check_authenticator!

      def self.check_resource!(canonical)
        orphans = canonical[:authenticator] ? [] : %i[resource_uri scopes_supported implied_scopes].select { |key| canonical.key?(key) }
        message = "MCP #{orphans.join(' and ')} apply to an authenticator. Set authenticator: as well."
        raise ArgumentError, message unless orphans.empty?

        return if canonical.key?(:resource_uri) == canonical.key?(:authorization_servers)

        raise ArgumentError,
              'MCP resource_uri and authorization_servers are published together as the ' \
              'protected resource metadata. Set both or neither.'
      end
      private_class_method :check_resource!

      # A hosted endpoint usually runs as more than one process, and a
      # generated request_state_secret differs in each, so a client's retry
      # would be refused by any process that did not issue its state.
      def self.check_hosted!(canonical)
        missing = %i[authenticator resource_uri authorization_servers request_state_secret].reject { |key| canonical.key?(key) }
        raise ArgumentError, "MCP hosted: true requires #{missing.join(', ')}" unless missing.empty?

        check_hosted_urls!(canonical)
        canonical[:protocol_versions] ||= MODERN_PROTOCOL_VERSIONS
        legacy = canonical[:protocol_versions] & LEGACY_PROTOCOL_VERSIONS
        return if legacy.empty?

        raise ArgumentError,
              "MCP hosted: true serves #{MODERN_PROTOCOL_VERSIONS.join(', ')} only, got protocol_versions #{legacy.join(', ')}"
      end
      private_class_method :check_hosted!

      # The caller rate limits count verified callers, so they need an
      # authenticator, and a hosted endpoint keeps every request guard on.
      def self.check_guards!(canonical)
        set     = %i[caller_rate_limits rate_limit_counter].select { |key| canonical[key] }
        orphans = canonical[:authenticator] ? [] : set
        raise ArgumentError, "MCP #{orphans.join(' and ')} apply to an authenticator. Set authenticator: as well." unless orphans.empty?

        off = canonical[:caller_rate_limits] == false && canonical.key?(:rate_limit_counter)
        raise ArgumentError, 'MCP rate_limit_counter and caller_rate_limits: false contradict each other' if off

        check_hosted_guards!(canonical) if canonical[:hosted]
      end
      private_class_method :check_guards!

      def self.check_hosted_guards!(canonical)
        off = %i[caller_rate_limits max_body_bytes].select { |key| canonical[key] == false }
        raise ArgumentError, "MCP hosted: true refuses #{off.map { |key| "#{key}: false" }.join(' and ')}" unless off.empty?

        plain = Array(canonical[:input_request_origins]).reject { |origin| origin.start_with?('https://') }
        return if plain.empty?

        raise ArgumentError, "MCP hosted: true sends input requests to https URLs only, got input_request_origins #{plain.join(', ')}"
      end
      private_class_method :check_hosted_guards!

      # The resource URI and the authorization servers are published in the
      # protected resource metadata, and a client sends its credentials to
      # them. The message names the options, not the URLs, which could
      # contain a password.
      def self.check_hosted_urls!(canonical)
        urls = { 'resource_uri' => canonical[:resource_uri] }
        canonical[:authorization_servers].each_with_index { |url, index| urls["authorization_servers[#{index}]"] = url }
        refused = urls.reject { |_name, url| https_without_userinfo?(url) }.keys
        return if refused.empty?

        raise ArgumentError,
              'MCP hosted: true requires https URLs with no user name or password for resource_uri and ' \
              "authorization_servers, got #{refused.join(', ')}"
      end
      private_class_method :check_hosted_urls!

      # Called with a URL that published_url has accepted. The authority is
      # read from the String, since URI drops an empty userinfo such as
      # https://@host.
      def self.https_without_userinfo?(url)
        URI.parse(url).is_a?(URI::HTTPS) && !url[%r{\A[^:]+://([^/?#]*)}, 1].include?('@')
      end
      private_class_method :https_without_userinfo?

      def self.protocol_versions(value)
        versions = list(:protocol_versions, value)
        unknown  = versions - SUPPORTED_PROTOCOL_VERSIONS
        unless unknown.empty?
          raise ArgumentError,
                "MCP protocol_versions #{unknown.map(&:inspect).join(', ')} not supported. " \
                "Supported: #{SUPPORTED_PROTOCOL_VERSIONS.join(', ')}"
        end

        (SUPPORTED_PROTOCOL_VERSIONS & versions).freeze
      end
      private_class_method :protocol_versions

      # A String or a non-empty Array of Strings, as an Array.
      # A Hash of a scope to the scopes it implies, which the specification
      # asks servers to account for: "Servers **MUST** account for scope
      # hierarchies, where a broader scope implies narrower ones, when
      # deciding whether a token is sufficient for an operation."
      # (2026-07-28/basic/authorization/index.mdx:424-425). The canonical
      # form is closed under implication: files => files:read and
      # files:read => files:read:meta give files both narrower scopes.
      #
      # @return [Hash{String => Array<String>}] frozen
      def self.implied_scopes(value)
        unless value.is_a?(Hash) && !value.empty?
          raise ArgumentError,
                "MCP implied_scopes must be a non-empty Hash of a scope to the scopes it implies, got #{value.class}"
        end

        label  = 'MCP implied_scopes'
        direct = value.to_h do |scope, implied|
          [Tool.normalize_scopes([scope], label).first, Tool.normalize_scopes(implied, label)]
        end
        direct.to_h { |scope, _| [scope, implication_closure(scope, direct)] }.freeze
      end
      private_class_method :implied_scopes

      def self.implication_closure(scope, direct)
        found   = []
        pending = direct.fetch(scope).dup
        until pending.empty?
          implied = pending.shift
          next if implied == scope || found.include?(implied)

          found << implied
          pending.concat(direct.fetch(implied, []))
        end
        found.freeze
      end
      private_class_method :implication_closure

      def self.list(key, value)
        entries = value.is_a?(String) ? [value] : value
        return entries if entries.is_a?(Array) && !entries.empty? && entries.all?(String)

        raise ArgumentError, "MCP #{key} must be a String or a non-empty Array of Strings, got #{value.inspect}"
      end
      private_class_method :list

      def self.boolean(key, value)
        return value if [true, false].include?(value)

        raise ArgumentError, "MCP #{key} must be true or false, got #{value.inspect}"
      end
      private_class_method :boolean

      def self.callable(key, value, signature = 'token, env')
        return value if value.respond_to?(:call)

        raise ArgumentError, "MCP #{key} must respond to #call(#{signature}), got #{value.class}"
      end
      private_class_method :callable

      # A URL could contain a password, so the message names the option, or
      # the entry by its index, and prints no URL.
      def self.authorization_servers(value)
        entries = value.is_a?(String) ? [value] : value
        listed  = entries.is_a?(Array) && !entries.empty?
        raise ArgumentError, "MCP authorization_servers must be a String or a non-empty Array of Strings, got #{value.class}" unless listed

        entries.each_with_index.map { |url, index| published_url("authorization_servers[#{index}]", url, issuer: true) }.freeze
      end
      private_class_method :authorization_servers

      # Hosts at which an endpoint that is not hosted accepts an http
      # resource URI or authorization server, for development.
      LOOPBACK_HOSTS = %w[localhost 127.0.0.1 [::1]].freeze

      # Otto's rules for the URLs published in the protected resource
      # metadata: an absolute https URI with a host and no fragment, and for
      # an authorization server (an issuer) no query either. http is
      # accepted for a host in {LOOPBACK_HOSTS}; a hosted endpoint refuses it
      # in {.check_hosted_urls!}.
      #
      # @param label [String] the option, or the entry and its index
      # @param issuer [Boolean] true for an authorization_servers entry
      def self.published_url(label, value, issuer: false)
        return value.dup.freeze if value.is_a?(String) && published_url?(URI.parse(value), issuer)

        raise_not_published_url!(label, value, issuer)
      rescue URI::InvalidURIError
        raise_not_published_url!(label, value, issuer)
      end
      private_class_method :published_url

      def self.published_url?(uri, issuer)
        return false unless uri.is_a?(URI::HTTP) && !uri.host.to_s.empty? && uri.fragment.nil?
        return false if issuer && !uri.query.nil?

        uri.is_a?(URI::HTTPS) || LOOPBACK_HOSTS.include?(uri.host.downcase)
      end
      private_class_method :published_url?

      # Raised with no cause: a URI::InvalidURIError quotes the URL.
      def self.raise_not_published_url!(label, value, issuer)
        given = value.is_a?(String) ? '' : ", got #{value.class}"
        raise ArgumentError,
              "MCP #{label} must be an absolute https URI without a #{issuer ? 'query or fragment' : 'fragment'}#{given}. " \
              'http is accepted only for localhost, 127.0.0.1 and [::1]', cause: nil
      end
      private_class_method :raise_not_published_url!

      # An empty Array is meaningful here: it refuses every request that has
      # an Origin header.
      def self.origins(value, key = :allowed_origins)
        entries = value.is_a?(String) ? [value] : value
        origin  = ->(entry) { entry.is_a?(String) && entry.match?(OriginGuard::ORIGIN) }
        invalid = entries.is_a?(Array) ? entries.reject(&origin) : [value]
        unless invalid.empty?
          raise ArgumentError,
                "MCP #{key} entries are scheme://host[:port] with nothing after, got #{invalid.map(&:inspect).join(', ')}"
        end

        entries.map { |entry| OriginGuard.normalize(entry).freeze }.uniq.freeze
      end
      private_class_method :origins

      # An input request origin: http or https, a host, an optional port,
      # and nothing else. No user name or password, path, query, fragment or
      # wildcard.
      INPUT_REQUEST_ORIGIN = %r{\Ahttps?://(?<host>\[[0-9A-Fa-f:.]+\]|[^/?#@:\[\]\s]+)(?::(?<port>\d{1,5}))?\z}i

      # A DNS name of letters, digits and hyphens, with no trailing dot. An
      # internationalized name is written in its xn-- form.
      DNS_NAME = /\A(?=.{1,253}\z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\z/i

      # Compared as the origin of a URL: in lower case, with a default port
      # left out. An empty Array refuses every input request. The message
      # names a refused entry by its index, since it could contain a password.
      def self.input_request_origins(value)
        entries = value.is_a?(String) ? [value] : value
        raise ArgumentError, "MCP input_request_origins must be a String or an Array of Strings, got #{value.class}" unless entries.is_a?(Array)

        entries.each_with_index.map do |entry, index|
          unless input_request_origin?(entry)
            raise ArgumentError,
                  "MCP input_request_origins[#{index}] must be http:// or https:// with a DNS name or an IP address, " \
                  'an optional port, and nothing after'
          end

          InputRequired.origin(entry).freeze
        end.uniq.freeze
      end
      private_class_method :input_request_origins

      def self.input_request_origin?(entry)
        parts = entry.is_a?(String) ? entry.match(INPUT_REQUEST_ORIGIN) : nil
        return false if parts.nil? || (parts[:port] && !parts[:port].to_i.between?(1, 65_535))

        host = parts[:host]
        host.start_with?('[') ? ip_address?(host[1..-2], :ipv6?) : host.match?(DNS_NAME) || ip_address?(host, :ipv4?)
      end
      private_class_method :input_request_origin?

      def self.ip_address?(text, family)
        IPAddr.new(text).public_send(family)
      rescue IPAddr::InvalidAddressError
        false
      end
      private_class_method :ip_address?

      # A Hash of the limits in Otto::MCP::CallerLimiter::RULES, each a
      # positive Integer, merged over the defaults; or false.
      def self.caller_rate_limits(value)
        return false if value == false

        limits  = value.is_a?(Hash) ? value.transform_keys { |rule| rule.to_s.to_sym } : nil
        unknown = limits ? limits.keys - CallerLimiter::RULES : []
        valid   = limits && unknown.empty? && limits.values.all? { |limit| limit.is_a?(Integer) && limit.positive? }
        unless valid
          raise ArgumentError,
                "MCP caller_rate_limits must be false or a Hash of #{CallerLimiter::RULES.join(', ')} " \
                "to positive Integers, got #{value.inspect}"
        end

        CallerLimiter::DEFAULTS.merge(limits).freeze
      end
      private_class_method :caller_rate_limits

      def self.positive(key, value)
        return value if value.is_a?(Integer) && value.positive?

        raise ArgumentError, "MCP #{key} must be a positive Integer or false, got #{value.inspect}"
      end
      private_class_method :positive

      def self.secret(key, value)
        return value if value.is_a?(String) && value.bytesize >= SECRET_MIN_BYTES

        raise ArgumentError, "MCP #{key} must be a String of at least #{SECRET_MIN_BYTES} bytes"
      end
      private_class_method :secret

      def self.server_info(value)
        info    = value.is_a?(Hash) ? value.transform_keys(&:to_s) : {}
        named   = %w[name version].all? { |member| info[member].is_a?(String) && !info[member].strip.empty? }
        message = "MCP server_info must be a Hash with String name and version, and optionally title, got #{value.inspect}"
        raise ArgumentError, message unless named && (info.keys - %w[name version title]).empty? && info.values.all?(String)

        info.transform_values { |member| member.dup.freeze }.freeze
      end
      private_class_method :server_info

      def self.text(key, value)
        return value.dup.freeze if value.is_a?(String) && !value.strip.empty?

        raise ArgumentError, "MCP #{key} must be a non-blank String, got #{value.inspect}"
      end
      private_class_method :text

      def self.non_negative(key, value)
        return value if value.is_a?(Integer) && !value.negative?

        raise ArgumentError, "MCP #{key} must be an Integer of 0 or more, got #{value.inspect}"
      end
      private_class_method :non_negative
    end
  end
end
