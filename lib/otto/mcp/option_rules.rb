# lib/otto/mcp/option_rules.rb
#
# frozen_string_literal: true

require 'uri'

require_relative 'tool'

class Otto
  module MCP
    # Validation for the options that select the authenticator (see
    # {Otto::MCP::Options::EXTENDED_ALIASES}).
    #
    # A supplied +nil+ is always refused. +authenticator: lookup(...)+ that
    # found nothing would otherwise enable an endpoint with no authentication.
    #
    # @api private
    module OptionRules
      # @param key [Symbol] canonical option name
      # @param value [Object] supplied value
      # @return [Object] the value in its canonical form
      # @raise [ArgumentError] if the value is not acceptable for the option
      def self.coerce(key, value)
        raise ArgumentError, "MCP #{key} was supplied as nil. Omit the option to leave it unset." if value.nil?

        case key
        when :authenticator then callable(key, value)
        when :resource_uri then http_uri(key, value, fragment: false)
        when :authorization_servers then list(key, value).map { |url| http_uri(key, url, fragment: false) }.freeze
        when :scopes_supported then Tool.normalize_scopes(list(key, value), 'MCP scopes_supported')
        else value
        end
      end

      # Refuse combinations that would leave an endpoint less protected than
      # its options say.
      #
      # @param canonical [Hash] canonical options
      # @raise [ArgumentError]
      def self.check!(canonical)
        check_authenticator!(canonical)
        check_resource!(canonical)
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
        orphans = canonical[:authenticator] ? [] : %i[resource_uri scopes_supported].select { |key| canonical.key?(key) }
        message = "MCP #{orphans.join(' and ')} apply to an authenticator. Set authenticator: as well."
        raise ArgumentError, message unless orphans.empty?

        return if canonical.key?(:resource_uri) == canonical.key?(:authorization_servers)

        raise ArgumentError,
              'MCP resource_uri and authorization_servers are published together as the ' \
              'protected resource metadata. Set both or neither.'
      end
      private_class_method :check_resource!

      # A String or a non-empty Array of Strings, as an Array.
      def self.list(key, value)
        entries = value.is_a?(String) ? [value] : value
        return entries if entries.is_a?(Array) && !entries.empty? && entries.all?(String)

        raise ArgumentError, "MCP #{key} must be a String or a non-empty Array of Strings, got #{value.inspect}"
      end
      private_class_method :list

      def self.callable(key, value)
        return value if value.respond_to?(:call)

        raise ArgumentError, "MCP #{key} must respond to #call(token, env), got #{value.class}"
      end
      private_class_method :callable

      def self.http_uri(key, value, fragment:)
        uri = value.is_a?(String) ? URI.parse(value) : nil
        return value.dup.freeze if uri.is_a?(URI::HTTP) && !uri.host.to_s.empty? && (fragment || uri.fragment.nil?)

        raise ArgumentError, "MCP #{key} must be an absolute http or https URI without a fragment, got #{value.inspect}"
      rescue URI::InvalidURIError
        raise ArgumentError, "MCP #{key} must be an absolute http or https URI without a fragment, got #{value.inspect}"
      end
      private_class_method :http_uri
    end
  end
end
