# lib/otto/mcp/handler_refusal.rb
#
# frozen_string_literal: true

require 'json'

class Otto
  module MCP
    # What a tool or resource handler that raised Otto::ForbiddenError, such
    # as Otto::Security::AuthorizationError, is answered with. The refusal is
    # logged at the level the application registered for the error, and its
    # body is the one Otto's error handling gives the same error from a
    # route: the registered block's Hash, or the error's class and message.
    #
    # The registered HTTP status is not copied to the MCP response. Under
    # MCP the status and the JSON-RPC code have meanings of their own: the
    # 2026-07-28 basic/transports/streamable-http.mdx line 272 pairs
    # +404 Not Found+ with the code -32601 for an unknown method.
    #
    # - A tool's refusal is a tool result with +isError: true+ and the body
    #   as JSON text, answered with 200. The 2026-07-28 server/tools.mdx
    #   lists "Business logic errors" under "Tool Execution Errors" (lines
    #   765 to 768), which "are reported in tool results with `isError:
    #   true`" (line 770).
    # - A resource's refusal is a JSON-RPC error, 403 with the code 403 and
    #   the body in +data+. An application that registered the error as 404
    #   hides the object, so the read is answered as a resource that is not
    #   registered.
    # @api private
    module HandlerRefusal
      # Log the refusal and build the body a route would have.
      #
      # @param otto [Otto, nil] the instance whose error registrations apply
      # @param error [Otto::ForbiddenError]
      # @param env [Hash] Rack env
      # @param details [Hash] the tool or resource and the client ID, logged
      # @return [Array(Hash, Boolean)] the body with valid UTF-8 text, and
      #   whether the application registered the error as 404
      def self.resolve(otto, error, env, details)
        registration = otto&.error_handler_for(error) || {}
        refusal      = error.respond_to?(:to_log_data) ? error.to_log_data : { error: error.message }
        Otto.structured_log(registration[:log_level] || :warn, 'MCP call refused by the handler',
          Otto::LoggingHelpers.request_context(env).merge(details).merge(refusal: refusal))

        [json_text(body(otto, registration, error, env)), registration[:status] == 404]
      end

      # @param body [Hash] from {.resolve}
      # @return [Hash] a tool result with +isError: true+
      def self.tool_result(body)
        { content: [{ type: 'text', text: JSON.generate(body) }], isError: true }
      end

      # @param id [String, Integer, nil] JSON-RPC id of the request
      # @param body [Hash] from {.resolve}
      # @return [Array] Rack response, 403
      def self.resource_response(id, body)
        payload = { jsonrpc: '2.0', id: id, error: { code: Otto::MCP::FORBIDDEN, message: 'Forbidden', data: body } }.compact
        [403, { 'content-type' => 'application/json' }, [JSON.generate(payload)]]
      end

      # The body Otto's error handling gives the same error from a route: the
      # registered block's Hash, or the error's class and message.
      def self.body(otto, registration, error, env)
        default = { error: error.class.name.split('::').last, message: error.message }
        return default unless registration[:handler]

        result = registration[:handler].call(error, otto.request_class.new(env))
        result.is_a?(Hash) ? result : default
      rescue StandardError => e
        Otto.structured_log(:warn, 'Error in custom error handler',
          Otto::LoggingHelpers.request_context(env).merge(error_class: e.class.name, original_error_class: error.class.name))
        default
      end
      private_class_method :body

      # +value+ with every String in it valid UTF-8, which JSON needs. A
      # handler's message can be built from stored bytes in any encoding.
      #
      # @param value [Object]
      # @return [Object]
      def self.json_text(value)
        case value
        when String
          text = utf8(value)
          text.valid_encoding? ? text : text.scrub
        when Hash then value.to_h { |key, member| [json_text(key), json_text(member)] }
        when Array then value.map { |member| json_text(member) }
        else value
        end
      end

      # Ruby has no converter to UTF-8 for some encodings, such as
      # Windows-1258, so their bytes are read as UTF-8 and scrubbed.
      def self.utf8(value)
        return value.dup.force_encoding(Encoding::UTF_8) if value.encoding == Encoding::BINARY

        value.encode(Encoding::UTF_8, invalid: :replace, undef: :replace)
      rescue EncodingError
        value.dup.force_encoding(Encoding::UTF_8)
      end
      private_class_method :utf8
    end
  end
end
