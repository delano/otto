# spec/otto/mcp/body_limit_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# max_body_bytes: the largest request body the MCP endpoint reads, checked
# before authentication, with or without a Content-Length.
RSpec.describe Otto::MCP::BodyLimit do
  include_context 'with rack attack isolation'
  include_context 'with mcp 2026-07-28 requests'

  let(:log)   { StringIO.new }
  let(:token) { 'static-token' }

  # An input that hands out at most +chunk+ bytes per read, as a server
  # streaming a chunked body can. It records how many bytes were read in
  # all, and the furthest any reader got. It has only what Rack 3 requires
  # of an input (gets, each and read), so it cannot rewind.
  let(:streamed_input) do
    Class.new do
      attr_reader :bytes_read, :furthest

      def initialize(text, chunk)
        @io         = StringIO.new(text)
        @chunk      = chunk
        @bytes_read = 0
        @furthest   = 0
      end

      def read(length = nil, buffer = nil)
        data = @io.read(length.nil? ? nil : [length, @chunk].min, buffer)
        @bytes_read += data.bytesize if data
        @furthest    = [@furthest, @io.pos].max
        data
      end

      def gets(...) = @io.gets(...)
      def each(...) = @io.each(...)
    end
  end

  around do |example|
    previous    = Otto.logger
    Otto.logger = Logger.new(log)
    example.run
  ensure
    Otto.logger = previous
  end

  def build_endpoint(**options)
    create_minimal_otto.tap do |app|
      app.enable_mcp!(protocol_versions: '2026-07-28', http_endpoint: '/mcp', auth_tokens: [token],
        enable_rate_limiting: false, **options)
    end
  end

  # A tools/list whose params have padding, so the body has a
  # known size and stays valid.
  def padded_env(size, token: self.token)
    env  = modern_env('tools/list', {}, token: token)
    body = env['rack.input'].read
    pad  = size - body.bytesize - '"pad":"",'.bytesize
    text = body.sub('"params":{', %("params":{"pad":"#{'a' * pad}",))
    env['rack.input']     = StringIO.new(text)
    env['CONTENT_LENGTH'] = text.bytesize.to_s
    env
  end

  def chunked(env, chunk: 1000)
    text = env['rack.input'].read
    env.delete('CONTENT_LENGTH')
    env['HTTP_TRANSFER_ENCODING'] = 'chunked'
    env['rack.input']             = streamed_input.new(text, chunk)
    env
  end

  it 'defaults to 1 MiB' do
    app = build_endpoint

    expect(described_class::DEFAULT_MAX_BYTES).to eq(1_048_576)
    expect(app.call(padded_env(1_048_576)).first).to eq(200)
    expect(app.call(padded_env(1_048_577)).first).to eq(413)
  end

  describe 'a request that declares a longer Content-Length' do
    let(:app) { build_endpoint(max_body_bytes: 2000) }

    it 'is answered 413 before authentication, without reading the body' do
      env   = padded_env(2001, token: nil)
      input = env['rack.input'] = streamed_input.new(env['rack.input'].read, 2001)

      status, headers, body = app.call(env)

      expect(status).to eq(413)
      expect(headers['content-type']).to eq('application/json')
      expect(JSON.parse(body.to_a.join)).to eq('jsonrpc' => '2.0', 'error' => {
                                                 'code' => 413, 'message' => 'Content Too Large', 'data' => 'Request body exceeds 2000 bytes'
                                               })
      expect(input.bytes_read).to eq(0)
      expect(log.string).to include('MCP request body too large')
    end

    it 'is served when the body fits' do
      expect(app.call(padded_env(2000)).first).to eq(200)
    end
  end

  describe 'a request with no Content-Length' do
    let(:app) { build_endpoint(max_body_bytes: 2000) }

    it 'is read one byte past the limit and no further, then answered 413' do
      env   = chunked(padded_env(50_000, token: nil), chunk: 700)
      input = env['rack.input']

      expect(app.call(env).first).to eq(413)
      expect(input.bytes_read).to eq(2001)
    end

    it 'reaches the protocol handler whole when it fits, however it arrives' do
      env = chunked(padded_env(2000), chunk: 7)

      expect(app.call(env).first).to eq(200)
    end

    it 'leaves the body readable again for the middleware after it' do
      env = chunked(padded_env(1500))
      app.call(env)

      env['rack.input'].rewind
      expect(env['rack.input'].read.bytesize).to eq(1500)
    end
  end

  # The body has not been read, so the request's header says which revision
  # the 413 is written for. A 2024-11-05 error has an id, so a request under
  # that revision gets an empty body.
  describe 'the body of the 413' do
    def refusal(app, header)
      env = padded_env(200)
      header.nil? ? env.delete('HTTP_MCP_PROTOCOL_VERSION') : env['HTTP_MCP_PROTOCOL_VERSION'] = header
      status, headers, body = app.call(env)
      [status, headers['content-type'], body.to_a.join]
    end

    it 'has no id on an endpoint that serves only 2026-07-28, whatever the header' do
      modern = build_endpoint(max_body_bytes: 100)

      [nil, '2024-11-05', '2026-07-28'].each do |header|
        status, content_type, text = refusal(modern, header)

        expect([status, content_type]).to eq([413, 'application/json'])
        expect(JSON.parse(text)).not_to have_key('id')
      end
    end

    it 'is empty on an endpoint that serves only 2024-11-05, whatever the header' do
      legacy = build_endpoint(max_body_bytes: 100, protocol_versions: '2024-11-05')

      [nil, '2024-11-05', '2026-07-28'].each do |header|
        expect(refusal(legacy, header)).to eq([413, nil, ''])
      end
    end

    it 'goes by the request header on an endpoint that serves both' do
      both = build_endpoint(max_body_bytes: 100, protocol_versions: %w[2026-07-28 2024-11-05])

      modern = JSON.parse(refusal(both, '2026-07-28')[2])

      expect(modern).to include('error' => include('code' => 413))
      expect(modern).not_to have_key('id')
      expect(refusal(both, nil)).to eq([413, nil, ''])
      expect(refusal(both, '2024-11-05')).to eq([413, nil, ''])
    end
  end

  it 'does not apply to other paths' do
    app = build_endpoint(max_body_bytes: 100)
    env = Rack::MockRequest.env_for('/elsewhere', method: 'POST', input: 'a' * 500)

    expect(app.call(env).first).not_to eq(413)
  end

  it 'is not mounted with max_body_bytes: false' do
    app = build_endpoint(max_body_bytes: false)

    expect(app.middleware.middleware_list).not_to include(described_class)
    expect(app.call(padded_env(1_048_577)).first).to eq(200)
  end

  it 'runs after the Origin check and before authentication' do
    app   = build_endpoint(allowed_origins: [])
    order = app.middleware.execution_order

    expect(order.index(Otto::MCP::OriginGuard)).to be < order.index(described_class)
    expect(order.index(described_class)).to be < order.index(Otto::MCP::Auth::TokenMiddleware)
    expect(app.middleware.validate_mcp_middleware_order).to be_empty
  end

  # Request validation added after MCP wraps the MCP middleware, and reads
  # a multipart body to the end. The body limit still runs first.
  describe 'with middleware the application adds after enabling MCP' do
    let(:app) do
      build_endpoint(max_body_bytes: 2000, allowed_origins: []).tap(&:enable_request_validation!)
    end

    it 'still runs before it' do
      order = app.middleware.execution_order

      expect(order.index(Otto::MCP::OriginGuard)).to be < order.index(described_class)
      expect(order.index(described_class)).to be < order.index(Otto::Security::Middleware::ValidationMiddleware)
    end

    it 'reads no more than one byte past the limit of a multipart body sent without a token' do
      boundary = 'XyZ'
      body     = "--#{boundary}\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\n" \
                 "Content-Type: application/octet-stream\r\n\r\n#{'a' * 3_000_000}\r\n--#{boundary}--\r\n"
      env      = Rack::MockRequest.env_for('/mcp', method: 'POST', 'CONTENT_TYPE' => "multipart/form-data; boundary=#{boundary}")
      env.delete('CONTENT_LENGTH')
      input = env['rack.input'] = streamed_input.new(body, 65_536)

      expect(app.call(env).first).to eq(413)
      expect(input.bytes_read).to eq(2001)
    end
  end

  describe 'max_body_bytes' do
    it 'must be a positive Integer or false' do
      [0, -1, 1.5, '1000', true].each do |invalid|
        expect { build_endpoint(max_body_bytes: invalid) }.to raise_error(ArgumentError, /max_body_bytes must be a positive Integer or false/)
      end
    end

    it 'cannot be turned off on a hosted endpoint' do
      expect do
        create_minimal_otto.enable_mcp!(hosted: true, authenticator: ->(_t, _e) {}, resource_uri: 'https://mcp.example.com/mcp',
          authorization_servers: ['https://auth.example.com'], rate_limit_counter: MCPTestCounter.new, request_state_secret: 'request-state-secret-0123456789abcdef',
          max_body_bytes: false)
      end.to raise_error(ArgumentError, /hosted: true refuses max_body_bytes: false/)
    end
  end

  # Rack::Attack runs before Otto, and before this middleware. Its tool-call
  # throttle reads the body to find the method.
  describe 'the tools/call throttle in front of it' do
    before do
      Otto::Security::RateLimiting.ensure_available!
      Rack::Attack.cache.store = RackAttackTestStore.new
    end

    let(:app) { Rack::Attack.new(build_endpoint(max_body_bytes: 2000, enable_rate_limiting: true, tools_per_minute: 1)) }

    def oversized_tool_call
      modern_env('tools/call', { 'name' => 'x', 'arguments' => { 'pad' => 'a' * 5000 } }, token: token,
                                                                                          headers: { 'REMOTE_ADDR' => '203.0.113.9' })
    end

    it 'does not parse a body longer than the limit, or count it as a tool call' do
      allow(Otto::MCP::JSONBody).to receive(:parse).and_call_original

      2.times { expect(app.call(oversized_tool_call).first).to eq(413) }

      expect(Otto::MCP::JSONBody).not_to have_received(:parse)
      expect(Rack::Attack.cache.store.instance_variable_get(:@data).keys.grep(/mcp_tool_calls/)).to be_empty
    end

    it 'reads a chunked body once, no further than one byte past the limit' do
      env   = chunked(oversized_tool_call, chunk: 300)
      input = env['rack.input']

      expect(app.call(env).first).to eq(413)
      expect(input.bytes_read).to eq(2001)
    end

    # Rack 3 does not require an input to rewind. The throttle reads the
    # body and leaves a buffer for everything after it.
    it 'serves a request whose input cannot rewind, and counts it as a tool call' do
      call = lambda do
        env = chunked(modern_env('tools/call', { 'name' => 'x', 'arguments' => {} }, token: token,
                                                                                    headers: { 'REMOTE_ADDR' => '203.0.113.9' }), chunk: 50)
        expect(env['rack.input']).not_to respond_to(:rewind)
        app.call(env)
      end

      status, _headers, body = call.call
      expect(status).to eq(400) # an unknown tool, refused after the whole body was read and parsed
      expect(JSON.parse(body.to_a.join).dig('error', 'message')).to eq('Unknown tool: x')
      expect(call.call.first).to eq(429)
    end

    it 'leaves a body over the limit refused further in, though the throttle found it first' do
      env = chunked(oversized_tool_call, chunk: 300)
      env['CONTENT_TYPE'] = 'application/json'

      status, = app.call(env)

      expect(status).to eq(413)
      expect(env[Otto::MCP::JSONBody::BUFFER_KEY]).to be_nil
    end

    it 'still counts a tool call that fits' do
      call = -> { app.call(modern_env('tools/call', { 'name' => 'x', 'arguments' => {} }, token: token, headers: { 'REMOTE_ADDR' => '203.0.113.9' })).first }

      expect(call.call).not_to eq(429)
      expect(call.call).to eq(429)
    end
  end

  describe 'argument violations reported to the caller' do
    it 'are cut to 256 characters each' do
      app = build_endpoint
      app.register_mcp_tool('t', description: 'A tool.', input_schema: { type: 'object', properties: { a: { type: 'string' } } }) { {} }
      long = 'p' * 2000

      body = modern_call(app, 'tools/call', { 'name' => 't', 'arguments' => { long => 1, 'a' => 2 } }, token: token)[2]
      text = body.dig('result', 'content', 0, 'text')

      violations = text.delete_prefix('Invalid arguments for tool t: ').split('; ')
      expect(violations.size).to eq(2)
      expect(violations.map(&:length).max).to eq(Otto::MCP::Registry::MAX_VIOLATION_CHARS)
      expect(text).not_to include(long)
    end
  end
end
