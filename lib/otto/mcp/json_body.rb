# lib/otto/mcp/json_body.rb
#
# frozen_string_literal: true

require 'json'
require 'stringio'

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

      # Where {.buffer!} keeps the body it read: the String, or nil when the
      # body was longer than the limit.
      BUFFER_KEY = 'otto.mcp.body'

      # Read the request body once, stopping one byte past +max_bytes+, and
      # put what was read back as a rewindable buffer.
      #
      # Rack 3 does not require +rack.input+ to rewind, so a reader that
      # consumes the stream must leave something the next one can read. The
      # first caller reads and records the result in env; every later caller,
      # such as Otto::MCP::BodyLimit after the tools/call throttle in front
      # of Otto, gets that result without reading again. A body with no
      # Content-Length (a chunked request) is read the same way, so it never
      # costs more than the limit.
      #
      # @param env [Hash] Rack env
      # @param max_bytes [Integer, nil] nil reads the whole body
      # @return [String, nil] the body as binary, or nil when it is longer
      #   than +max_bytes+ or was found longer by an earlier caller
      def self.buffer!(env, max_bytes)
        unless env.key?(BUFFER_KEY)
          input             = env['rack.input']
          body              = input ? read(input, max_bytes) : String.new(encoding: Encoding::BINARY)
          env[BUFFER_KEY]   = body
          env['rack.input'] = StringIO.new(body || String.new(encoding: Encoding::BINARY))
        end

        body = env[BUFFER_KEY]
        body if body && (max_bytes.nil? || body.bytesize <= max_bytes)
      end

      # Read an input until it ends, or one byte past +max_bytes+. An input
      # may return fewer bytes than asked for.
      #
      # @param input [#read] the Rack input
      # @param max_bytes [Integer, nil] nil reads to the end
      # @return [String, nil] the body as binary, or nil when it is longer
      #   than +max_bytes+
      def self.read(input, max_bytes)
        body = String.new(encoding: Encoding::BINARY)
        while max_bytes.nil? || body.bytesize <= max_bytes
          chunk = input.read(max_bytes ? max_bytes + 1 - body.bytesize : 65_536)
          break if chunk.nil? || chunk.empty?

          body << chunk.b
        end
        body unless max_bytes && body.bytesize > max_bytes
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
