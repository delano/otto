# lib/otto/mcp/errors.rb
#
# frozen_string_literal: true

require_relative '../errors'

class Otto
  module MCP
    # JSON-RPC error codes for refusals that MCP does not define a code for.
    # They sit outside the range JSON-RPC reserves (-32768 to -32000), which
    # is where MCP 2026-07-28 asks for new codes to be allocated, and mirror
    # the HTTP status of the response they travel in. Clients act on the HTTP
    # status and the WWW-Authenticate header; the code is for diagnostics.
    # Every 401, 413, 429 and 503 that Otto::MCP builds uses them, under both
    # revisions.
    UNAUTHORIZED        = 401
    FORBIDDEN           = 403
    CONTENT_TOO_LARGE   = 413
    TOO_MANY_REQUESTS   = 429
    SERVICE_UNAVAILABLE = 503

    # Raised by {Otto::MCP::Registry#call_tool} when the requested tool name is
    # not registered. Distinct from a tool that exists but fails during
    # execution: the former is a named-entity lookup failure (JSON-RPC -32602,
    # HTTP 400, under both revisions), the latter an execution fault (-32603,
    # HTTP 500).
    class ToolNotFoundError < Otto::NotFoundError; end

    # Raised by a tool handler to report a failure the caller can act on.
    #
    # The message is part of the tool's result: Otto returns it to the client
    # as text with +isError: true+, so it reaches the model. Write it for that
    # reader and never put a secret, a credential or an internal detail in it.
    # Any other exception a handler raises is answered with a fixed message
    # and its own message is not returned or logged.
    class ToolError < StandardError; end

    # Raised by {Otto::MCP::Registry} when the caller's verified scopes do not
    # cover the scopes a tool or resource requires. The protocol answers it
    # with HTTP 403 and an +insufficient_scope+ challenge.
    class InsufficientScopeError < StandardError
      # @return [Array<String>] every scope the tool or resource requires
      attr_reader :required_scopes

      # @param required_scopes [Array<String>]
      def initialize(required_scopes)
        @required_scopes = required_scopes.dup.freeze
        super('Insufficient scope')
      end
    end

    # Raised when a +requestState+ value fails verification: it was altered,
    # it expired, or it was issued to another principal or for another request.
    class InvalidRequestStateError < Otto::BadRequestError; end

    # Raised by {Otto::MCP::Registry#invoke_tool}, when the caller asks for
    # it, for arguments that fail a declared tool's input schema. The
    # 2024-11-05 handler answers it with -32602; under 2026-07-28 such
    # arguments are a tool result with +isError: true+.
    # @api private
    class InvalidArgumentsError < StandardError
      # @return [Array<String>] one message per violation, naming the
      #   location and the rule but never the value
      attr_reader :violations

      # @param violations [Array<String>]
      def initialize(violations)
        @violations = violations.dup.freeze
        super('Invalid arguments')
      end
    end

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

    # Raised in place of whatever an authenticator raised. An authenticator
    # works with the token, and its exceptions can quote it, so Otto's error
    # handling is given this instead: the class of the original, its
    # backtrace, and no message of its. It has no +cause+, which would keep
    # the original's message within reach of an error reporter.
    class AuthenticatorError < StandardError
      # @param original [StandardError]
      def initialize(original)
        super("MCP authenticator raised #{original.class}")
        set_backtrace(original.backtrace)
      end
    end

    # Raised when a tool answers with an input request the endpoint cannot
    # deliver safely, such as a URL elicitation with no verified caller to
    # bind it to.
    class InputRequestError < StandardError; end

    # Raised when the URL of an input request is one the endpoint does not
    # send: not https on a hosted endpoint, or outside +input_request_origins+.
    class InputRequestURLError < InputRequestError
      # @return [String] why the URL was refused, without the URL
      attr_reader :reason

      # @param reason [String]
      def initialize(reason)
        @reason = reason
        super("MCP input request URL refused: #{reason}")
      end
    end
  end
end
