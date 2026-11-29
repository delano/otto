# lib/otto/mcp/errors.rb
#
# frozen_string_literal: true

require_relative '../errors'

class Otto
  module MCP
    # Raised by {Otto::MCP::Registry#call_tool} when the requested tool name is
    # not registered. Distinct from a tool that exists but fails during
    # execution: the former is a named-entity lookup failure (JSON-RPC -32002,
    # HTTP 404), the latter an execution fault (-32603, HTTP 500).
    class ToolNotFoundError < Otto::NotFoundError; end

    # Raised by a tool handler to report a failure the caller can act on.
    #
    # The message is part of the tool's result: Otto returns it to the client
    # as text with +isError: true+, so it reaches the model. Write it for that
    # reader and never put a secret, a credential or an internal detail in it.
    # Any other exception a handler raises is answered with a fixed message
    # and its own message is not returned or logged.
    class ToolError < StandardError; end

    # Raised when a tool's return value does not conform to its output schema.
    # The value is withheld from the client.
    class OutputValidationError < StandardError
      # @return [Array<Hash>] the failed keyword and schema location of each
      #   violation; never the offending value
      attr_reader :violations

      # @param violations [Array<Hash>]
      def initialize(violations)
        @violations = violations
        super('Tool result does not conform to its output schema')
      end
    end
  end
end
