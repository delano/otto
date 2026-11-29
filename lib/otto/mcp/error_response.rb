# lib/otto/mcp/error_response.rb
#
# frozen_string_literal: true

require 'json'

require_relative 'settings'

class Otto
  module MCP
    # The JSON-RPC errors that Otto::MCP sends from its middleware and its
    # caller limits, outside the protocol handler.
    #
    # Most of them are sent before the body is read, so the request's id is
    # not known. Revision 2026-07-28 lets an error leave the id out:
    # schema/2026-07-28/schema.ts:298-300 declares JSONRPCErrorResponse with
    # "id?: RequestId". Revision 2024-11-05 does not: its JSONRPCError at
    # schema/2024-11-05/schema.ts:89-91 has "id: RequestId", and line 53
    # reads "export type RequestId = string | number;". Neither a null nor a
    # missing id is a 2024-11-05 error, so a request answered under that
    # revision gets the HTTP status and headers with an empty body.
    module ErrorResponse
      VERSION_HEADER = 'HTTP_MCP_PROTOCOL_VERSION'

      # Whether a request that is refused before its body is read is
      # answered under 2026-07-28. On an endpoint that serves only that
      # revision every request is. On one that also serves 2024-11-05, a
      # request is when its MCP-Protocol-Version header names a 2026-07-28
      # revision the endpoint serves.
      #
      # @param env [Hash] Rack env
      # @param protocol_versions [Array<String>] the revisions the endpoint
      #   serves
      # @return [Boolean]
      def self.modern?(env, protocol_versions)
        modern = protocol_versions & MODERN_PROTOCOL_VERSIONS
        return false if modern.empty?

        !protocol_versions.intersect?(LEGACY_PROTOCOL_VERSIONS) || modern.include?(env[VERSION_HEADER])
      end

      # A refusal sent before the request's id is known: an error with no id
      # member under 2026-07-28, and an empty body under 2024-11-05.
      #
      # @param env [Hash] Rack env
      # @param protocol_versions [Array<String>] the revisions the endpoint
      #   serves
      # @param status [Integer] HTTP status
      # @param error [Hash] the JSON-RPC error object
      # @param headers [Hash] response headers; content-type is set for a
      #   body and left out without one
      # @return [Array] Rack response
      def self.before_id(env, protocol_versions, status, error, headers = {})
        return [status, headers.except('content-type'), []] unless modern?(env, protocol_versions)

        json(status, headers, { jsonrpc: '2.0', error: error })
      end

      # An error sent once the body is read. Only a String or an Integer id
      # is returned, as the 2026-07-28 dispatcher does. Any other id is
      # unknown, and an unknown id is null on an endpoint that serves
      # 2024-11-05 and left out on one that does not, as in the errors of
      # the protocol handler.
      #
      # @param id [Object] the id the request body names
      # @param protocol_versions [Array<String>] the revisions the endpoint
      #   serves
      # @param status [Integer] HTTP status
      # @param error [Hash] the JSON-RPC error object
      # @param headers [Hash] response headers other than content-type
      # @return [Array] Rack response
      def self.after_read(id, protocol_versions, status, error, headers = {})
        id   = nil unless id?(id)
        body = { jsonrpc: '2.0', id: id, error: error }
        body.delete(:id) if id.nil? && !protocol_versions.intersect?(LEGACY_PROTOCOL_VERSIONS)

        json(status, headers, body)
      end

      # @param id [Object]
      # @return [Boolean] whether +id+ is one an error returns
      def self.id?(id)
        id.is_a?(String) || id.is_a?(Integer)
      end

      def self.json(status, headers, body)
        [status, { 'content-type' => 'application/json' }.merge(headers), [JSON.generate(body)]]
      end
      private_class_method :json
    end
  end
end
