# lib/otto/mcp/settings.rb
#
# frozen_string_literal: true

require_relative '../core/redacted_inspect'

class Otto
  # Model Context Protocol support.
  module MCP
    # What the protocol handler needs to know about how its endpoint was
    # enabled. Built once by {Otto::MCP::Server#enable!} and never changed.
    #
    # +caller_limiter+ is an {Otto::MCP::CallerLimiter} or nil, +audit+ the
    # endpoint's +audit:+ callable or nil, and +input_request_origins+ the
    # origins an input request URL may point to, or nil when none were given.
    #
    # #inspect and pp show the audit callable as [REDACTED], since its own
    # #inspect can print what it was built with. The authenticator, the
    # caller limiter and the request state redact their own secrets.
    Settings = Data.define(:protocol_versions, :hosted, :auth, :server_info, :instructions, :cache_ttl_ms,
      :request_state, :http_endpoint, :caller_limiter, :audit, :input_request_origins) do
      # @return [Otto::MCP::Settings] an endpoint enabled with no options:
      #   it serves 2026-07-28 only and has no authenticator
      def self.default
        new(
          protocol_versions: Otto::MCP::MODERN_PROTOCOL_VERSIONS,
          hosted: false,
          auth: nil,
          server_info: { 'name' => 'Otto MCP Server', 'version' => Otto::VERSION }.freeze,
          instructions: nil,
          cache_ttl_ms: 0,
          request_state: nil,
          http_endpoint: '/_mcp',
          caller_limiter: nil,
          audit: nil,
          input_request_origins: nil
        )
      end

      # @return [Array<String>] served revisions that state their version and
      #   capabilities on every request
      def modern_versions
        protocol_versions & Otto::MCP::MODERN_PROTOCOL_VERSIONS
      end

      # @return [Array<String>] served revisions that open with +initialize+
      def legacy_versions
        protocol_versions & Otto::MCP::LEGACY_PROTOCOL_VERSIONS
      end

      def modern?
        !modern_versions.empty?
      end

      def legacy?
        !legacy_versions.empty?
      end

      # @return [String] Data#inspect with the audit callable redacted. A
      #   FrozenError raised for these settings embeds it.
      def inspect
        fields = to_h.map { |member, value| "#{member}=#{member == :audit ? redacted_audit : value.inspect}" }
        "#<data #{self.class.name} #{fields.join(', ')}>"
      end
      alias_method :to_s, :inspect

      # Data#pretty_print with the audit callable redacted.
      #
      # @param printer [PP]
      def pretty_print(printer)
        printer.group(1, "#<data #{self.class.name}", '>') do
          printer.seplist(self.class.members, -> { printer.text ',' }) do |member|
            printer.breakable
            printer.text "#{member}="
            member == :audit ? printer.text(redacted_audit) : printer.pp(public_send(member))
          end
        end
      end

      private

      def redacted_audit
        audit.nil? ? 'nil' : Otto::Core::RedactedInspect::PLACEHOLDER
      end
    end

    # Revisions that establish a connection with an +initialize+ request.
    LEGACY_PROTOCOL_VERSIONS = %w[2024-11-05].freeze

    # Revisions in which every request states its version and capabilities.
    MODERN_PROTOCOL_VERSIONS = %w[2026-07-28].freeze

    # Every revision an endpoint can be configured to serve, newest first.
    SUPPORTED_PROTOCOL_VERSIONS = (MODERN_PROTOCOL_VERSIONS + LEGACY_PROTOCOL_VERSIONS).freeze

    # The Rack env key of the MCP-Protocol-Version header.
    VERSION_HEADER = 'HTTP_MCP_PROTOCOL_VERSION'

    # The +_meta+ member in which a 2026-07-28 request states its version.
    META_VERSION = 'io.modelcontextprotocol/protocolVersion'

    # Whether a request is served under 2026-07-28. The protocol handler
    # dispatches by this rule, and every error Otto sends outside it decides
    # the request's id by the same rule.
    #
    # On an endpoint that serves only 2026-07-28 every request is, and on
    # one that serves only 2024-11-05 none is. On one that serves both, a
    # request is when its body's +params._meta+ names a protocol version,
    # which only a 2026-07-28 request has, or else when it sends an
    # MCP-Protocol-Version header that names no 2024-11-05 revision the
    # endpoint serves. A request that declares nothing is a 2024-11-05
    # request. Before the body is read only the header is known.
    #
    # @param env [Hash] Rack env
    # @param protocol_versions [Array<String>] the revisions the endpoint
    #   serves
    # @param body [Object] the parsed request body; nil when it has not been
    #   read or is not JSON
    # @return [Boolean]
    def self.modern_request?(env, protocol_versions, body = nil)
      return false unless protocol_versions.intersect?(MODERN_PROTOCOL_VERSIONS)

      legacy = protocol_versions & LEGACY_PROTOCOL_VERSIONS
      return true if legacy.empty?

      params = body['params'] if body.is_a?(Hash)
      meta   = params['_meta'] if params.is_a?(Hash)
      return true if meta.is_a?(Hash) && meta.key?(META_VERSION)

      header = env[VERSION_HEADER]
      !header.nil? && !legacy.include?(header)
    end
  end
end
