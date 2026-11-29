# lib/otto/mcp/json_body.rb
#
# frozen_string_literal: true

require 'json'

class Otto
  module MCP
    # Parses the body of a request to the MCP endpoint.
    #
    # Ruby's JSON parser accepts two things a response cannot be built from:
    # bytes that are not UTF-8 inside a string, and a number such as 1e400
    # that overflows to Infinity. Either one later raises when Otto echoes an
    # id, digests arguments or validates them. Both are refused here, where
    # the request can still be answered as malformed.
    module JSONBody
      # @param text [String] the request body
      # @return [Object] the parsed value
      # @raise [JSON::ParserError] if the body is not UTF-8, is not JSON, or
      #   has a number that is not finite
      def self.parse(text)
        text = text.to_s
        text = text.dup.force_encoding(Encoding::UTF_8) unless text.encoding == Encoding::UTF_8
        raise JSON::ParserError, 'body is not valid UTF-8' unless text.valid_encoding?

        data = JSON.parse(text)
        raise JSON::ParserError, 'body has a number that is not finite' unless finite?(data)

        data
      end

      # Read a request body, stopping one byte past +max_bytes+. A body with
      # no Content-Length (a chunked request) is read this way too, so it
      # never costs more than the limit. Reads until the input ends, since
      # an input may return fewer bytes than asked for.
      #
      # @param input [#read] the Rack input
      # @param max_bytes [Integer]
      # @return [String, nil] the body as binary, or nil when it is longer
      #   than +max_bytes+
      def self.read(input, max_bytes)
        body = String.new(encoding: Encoding::BINARY)
        while body.bytesize <= max_bytes
          chunk = input.read(max_bytes + 1 - body.bytesize)
          break if chunk.nil? || chunk.empty?

          body << chunk.b
        end
        body unless body.bytesize > max_bytes
      end

      # @param env [Hash] Rack env
      # @return [Integer, nil] the Content-Length the request declares, or
      #   nil when it declares none that can be read
      def self.declared_length(env)
        length = env['CONTENT_LENGTH']
        Integer(length, 10) if length.is_a?(String) && length.match?(/\A\d+\z/)
      end

      # @api private
      def self.finite?(value)
        case value
        when Hash then value.each_value.all? { |item| finite?(item) }
        when Array then value.all? { |item| finite?(item) }
        when Float then value.finite?
        else true
        end
      end
      private_class_method :finite?
    end
  end
end
