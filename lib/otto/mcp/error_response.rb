# lib/otto/mcp/error_response.rb
#
# frozen_string_literal: true

require 'json'

require_relative 'settings'

class Otto
  module MCP
    # The JSON-RPC errors that Otto::MCP sends without knowing the request's
    # id: from its middleware, its caller limits, the 405 to GET and DELETE,
    # and the protocol handler's errors for a request it cannot read.
    #
    # Each goes by the request's revision, as {Otto::MCP.modern_request?}
    # decides it. Revision 2026-07-28 lets an error leave the id out:
    # schema/2026-07-28/schema.ts:298-300 declares JSONRPCErrorResponse with
    # "id?: RequestId". Revision 2024-11-05 does not: its JSONRPCError at
    # schema/2024-11-05/schema.ts:89-91 has "id: RequestId", and line 53
    # reads "export type RequestId = string | number;". Neither a null nor a
    # missing id is a 2024-11-05 error, so a request answered under that
    # revision before its body is read gets the HTTP status and headers
    # with an empty body.
    module ErrorResponse
      # Whether a request that is refused before its body is read is
      # answered under 2026-07-28. Only its headers are known, so this is
      # {Otto::MCP.modern_request?} without a body.
      #
      # @param env [Hash] Rack env
      # @param protocol_versions [Array<String>] the revisions the endpoint
      #   serves
      # @return [Boolean]
      def self.modern?(env, protocol_versions)
        Otto::MCP.modern_request?(env, protocol_versions)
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
      # unknown, as is the id of a body that is not JSON. An unknown id is
      # left out for a request served under 2026-07-28 and null for any
      # other, by {Otto::MCP.modern_request?} with the body.
      #
      # @param env [Hash] Rack env
      # @param body [Object] the parsed request body, nil when it is not JSON
      # @param protocol_versions [Array<String>] the revisions the endpoint
      #   serves
      # @param status [Integer] HTTP status
      # @param error [Hash] the JSON-RPC error object
      # @param headers [Hash] response headers other than content-type
      # @return [Array] Rack response
      def self.after_read(env, body, protocol_versions, status, error, headers = {})
        id       = body['id'] if body.is_a?(Hash)
        id       = nil unless id?(id)
        response = { jsonrpc: '2.0', id: id, error: error }
        response.delete(:id) if id.nil? && Otto::MCP.modern_request?(env, protocol_versions, body)

        json(status, headers, response)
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
