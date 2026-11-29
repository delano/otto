# lib/otto/mcp/handler_refusal.rb
#
# frozen_string_literal: true

require 'json'
require 'rack/utils'

class Otto
  module MCP
    # The answer to a tool or resource handler that raised
    # Otto::ForbiddenError, such as Otto::Security::AuthorizationError: what
    # Otto answers the same error raised in a route, by the application's
    # register_error_handler or by Otto's own registration (403). The status
    # is also the JSON-RPC code, and the body the route would have is the
    # error's data. There is no challenge, since no scope would help.
    # @api private
    module HandlerRefusal
      # @param otto [Otto, nil] the instance whose error registrations apply
      # @param id [String, Integer, nil] JSON-RPC id of the request
      # @param error [Otto::ForbiddenError]
      # @param env [Hash] Rack env
      # @param details [Hash] the tool or resource and the client ID, logged
      # @return [Array] Rack response
      def self.response(otto, id, error, env, details)
        registration = otto&.error_handler_for(error) || {}
        status       = registration[:status] || 403
        refusal      = error.respond_to?(:to_log_data) ? error.to_log_data : { error: error.message }
        Otto.structured_log(registration[:log_level] || :warn, 'MCP call refused by the handler',
          Otto::LoggingHelpers.request_context(env).merge(details).merge(refusal: refusal))

        message = Rack::Utils::HTTP_STATUS_CODES.fetch(status, 'Forbidden')
        data    = body(otto, registration, error, env)
        payload = { jsonrpc: '2.0', id: id, error: { code: status, message: message, data: data } }.compact
        [status, { 'content-type' => 'application/json' }, [JSON.generate(json_text(payload))]]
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
