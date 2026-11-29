# spec/otto/mcp/protocol_revisions_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# Which revision a request is served under, and what a tool that needs
# 2026-07-28 does under 2024-11-05.
RSpec.describe Otto::MCP::Protocol do
  include_context 'with rack attack isolation'
  include_context 'with mcp 2026-07-28 requests'

  let(:options) { {} }
  let(:log)     { StringIO.new }
  let(:otto) do
    create_minimal_otto.tap do |app|
      app.enable_mcp!(http_endpoint: '/mcp', allow_unauthenticated: true, enable_rate_limiting: false, **options)
      app.mcp_server.protocol.registry.register_tool('echo', 'Echo', { type: 'object' }, 'TestMCPTool.echo')
    end
  end

  around do |example|
    previous    = Otto.logger
    Otto.logger = Logger.new(log)
    example.run
  ensure
    Otto.logger = previous
  end

  # @return [Array] status, response headers, parsed body (nil when empty)
  def legacy_call(method_name, params = {}, headers: {}, id: 1)
    env = Rack::MockRequest.env_for('/mcp', method: 'POST', 'CONTENT_TYPE' => 'application/json',
      input: JSON.generate({ jsonrpc: '2.0', id: id, method: method_name, params: params }))
    headers.each { |key, value| env[key] = value }
    status, response_headers, body = otto.call(env)
    text                           = body.to_a.join
    [status, response_headers, text.empty? ? nil : JSON.parse(text)]
  end

  describe 'an endpoint enabled without protocol_versions' do
    it 'serves 2026-07-28 only' do
      expect(otto.mcp_server.protocol.settings.protocol_versions).to eq(%w[2026-07-28])
      expect(modern_call(otto, 'tools/list')[2]['result']).to include('resultType' => 'complete')
    end

    it 'refuses a request in the 2024-11-05 shape, which states no version' do
      status, _headers, body = legacy_call('initialize')

      expect(status).to eq(400)
      expect(body.dig('error', 'code')).to eq(-32_020)
    end

    it 'checks Origin with the empty default list, leaving the id out of the 403' do
      status, _headers, body = modern_call(otto, 'tools/list', {}, headers: { 'HTTP_ORIGIN' => 'https://anywhere.example' })

      expect(status).to eq(403)
      expect(body).not_to have_key('id')
      expect(modern_call(otto, 'tools/list')[0]).to eq(200)
    end
  end

  describe 'an endpoint that serves only 2024-11-05' do
    let(:options) { { protocol_versions: '2024-11-05' } }

    it 'serves 2024-11-05' do
      status, _headers, body = legacy_call('initialize')

      expect(status).to eq(200)
      expect(body['result']).to include('protocolVersion' => '2024-11-05')
      expect(body['result']).not_to have_key('resultType')
    end

    it 'serves a request in the 2026-07-28 shape as 2024-11-05 too' do
      status, _headers, body = modern_call(otto, 'tools/list')

      expect(status).to eq(200)
      expect(body['result']).to eq('tools' => [{ 'name' => 'echo', 'description' => 'Echo', 'inputSchema' => { 'type' => 'object' } }])
    end

    it 'does not know server/discover' do
      status, _headers, body = modern_call(otto, 'server/discover')

      expect(status).to eq(400)
      expect(body.dig('error', 'code')).to eq(-32_601)
    end

    it 'has no route for GET and publishes no metadata document' do
      expect(otto.call(Rack::MockRequest.env_for('/mcp', method: 'GET')).first).to eq(404)
      expect(otto.mcp_server.protected_resource_metadata).to be_nil
    end

    # 2024-11-05/basic/transports.mdx:55 has "Servers **MUST** validate the
    # `Origin` header on all incoming connections to prevent DNS rebinding
    # attacks" for HTTP with SSE only. Otto checks Origin here as its own rule.
    # The 403 is sent before the body is read, and a 2024-11-05 error has an
    # id, so its body is empty.
    it 'checks Origin with the empty default list, with an empty body in the 403' do
      expect(otto.middleware_stack).to include(Otto::MCP::OriginGuard)

      status, headers, body = legacy_call('tools/list', {}, headers: { 'HTTP_ORIGIN' => 'https://anywhere.example' })

      expect(status).to eq(403)
      expect(headers).not_to have_key('content-type')
      expect(body).to be_nil
      expect(legacy_call('tools/list')[0]).to eq(200)
    end

    context 'with allowed_origins' do
      let(:options) { { protocol_versions: '2024-11-05', allowed_origins: ['https://app.example.com'] } }

      it 'admits a listed origin and refuses another' do
        expect(legacy_call('tools/list', {}, headers: { 'HTTP_ORIGIN' => 'https://app.example.com' })[0]).to eq(200)
        expect(legacy_call('tools/list', {}, headers: { 'HTTP_ORIGIN' => 'https://evil.example' })[0]).to eq(403)
      end
    end

    # The method handlers read params as an object. An array used to raise.
    [true, false].each do |validation|
      context "with enable_validation: #{validation}" do
        let(:options) { { protocol_versions: '2024-11-05', enable_validation: validation } }

        it 'answers 400 to params that are not an object' do
          methods = %w[tools/call resources/read tools/list]
          methods.each do |method_name|
            env = Rack::MockRequest.env_for('/mcp', method: 'POST', 'CONTENT_TYPE' => 'application/json',
              input: JSON.generate({ jsonrpc: '2.0', id: 1, method: method_name, params: ['echo'] }))
            status, _headers, body = otto.call(env)

            expect(status).to eq(400)
            expect(JSON.parse(body.to_a.join).dig('error', 'code')).to eq(validation ? -32_600 : -32_602)
          end
        end

        it 'answers 400 to a number that overflows and to bytes that are not UTF-8' do
          payloads = ['{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"n":1e400}}}',
                      "{\"jsonrpc\":\"2.0\",\"id\":\"a\xFF\",\"method\":\"tools/list\"}"]
          payloads.each do |payload|
            env = Rack::MockRequest.env_for('/mcp', method: 'POST', input: payload.b, 'CONTENT_TYPE' => 'application/json')

            expect(otto.call(env).first).to eq(400)
          end
        end
      end
    end

    context 'with server_info' do
      let(:options) { { protocol_versions: '2024-11-05', server_info: { name: 'Onetime Secret', version: '0.24.0' } } }

      it 'reports it from initialize' do
        expect(legacy_call('initialize')[2].dig('result', 'serverInfo')).to eq('name' => 'Onetime Secret', 'version' => '0.24.0')
      end
    end
  end

  describe 'an endpoint that serves both revisions' do
    let(:options) { { protocol_versions: %w[2026-07-28 2024-11-05] } }

    it 'serves a request that declares nothing as 2024-11-05' do
      expect(legacy_call('initialize')[2].dig('result', 'protocolVersion')).to eq('2024-11-05')
      expect(legacy_call('tools/list')[2]['result']).not_to have_key('resultType')
      expect(legacy_call('tools/call', { 'name' => 'echo', 'arguments' => { 'message' => 'hi' } })[2]['result'])
        .to eq('content' => [{ 'type' => 'text', 'text' => 'echo:hi' }])
    end

    it 'serves a request that declares 2026-07-28 under that revision' do
      result = modern_call(otto, 'tools/list')[2]['result']

      expect(result).to include('resultType' => 'complete', 'ttlMs' => 0)
    end

    it 'serves a request whose header names 2024-11-05 as 2024-11-05' do
      body = legacy_call('tools/list', {}, headers: { 'HTTP_MCP_PROTOCOL_VERSION' => '2024-11-05' })[2]

      expect(body['result']).not_to have_key('resultType')
    end

    it 'goes by the version in _meta when there is no header' do
      status, _headers, body = modern_call(otto, 'tools/list', {}, headers: { 'HTTP_MCP_PROTOCOL_VERSION' => nil })

      expect(status).to eq(400)
      expect(body.dig('error', 'code')).to eq(-32_020)
    end

    # "The header value MUST match the io.modelcontextprotocol/protocolVersion
    # field carried in the request body's _meta." A header that names
    # 2024-11-05 must not take a request with 2026-07-28 metadata past that
    # check and the other header checks.
    it 'holds a request with 2026-07-28 metadata to its headers, whatever version the header names' do
      ran = false
      otto.mcp_server.protocol.registry.register_tool('probe', 'Probe', { type: 'object' }, ->(_a, _e) { ran = true })

      status, _headers, body = modern_call(otto, 'tools/call', { 'name' => 'probe' },
        headers: { 'HTTP_MCP_PROTOCOL_VERSION' => '2024-11-05', 'HTTP_MCP_METHOD' => 'tools/list', 'HTTP_MCP_NAME' => 'other' })

      expect(status).to eq(400)
      expect(body.dig('error', 'code')).to eq(-32_020)
      expect(ran).to be(false)
    end

    it 'refuses 2024-11-05 named in both the header and _meta, which that revision does not have' do
      status, _headers, body = modern_call(otto, 'tools/list', {}, headers: { 'HTTP_MCP_PROTOCOL_VERSION' => '2024-11-05' },
        meta: { 'io.modelcontextprotocol/protocolVersion' => '2024-11-05' })

      expect(status).to eq(400)
      expect(body.dig('error', 'code')).to eq(-32_022)
    end

    it 'keeps the null id of 2024-11-05 in an error for a request it could not read' do
      env = Rack::MockRequest.env_for('/mcp', method: 'POST', input: '{not json', 'CONTENT_TYPE' => 'application/json')

      expect(JSON.parse(otto.call(env)[2].to_a.join)).to include('id' => nil)
    end

    context 'with a version it does not serve' do
      let(:mcp_version) { '2025-11-25' }

      it 'answers under 2026-07-28 with every version it serves' do
        status, _headers, body = modern_call(otto, 'tools/list')

        expect(status).to eq(400)
        expect(body['error']).to include('code' => -32_022,
          'data' => { 'supported' => %w[2026-07-28 2024-11-05], 'requested' => '2025-11-25' })
      end
    end

    # The 403 goes by the request's MCP-Protocol-Version header, since the
    # body has not been read.
    it 'checks Origin on requests of either revision, with the body of each' do
      legacy = legacy_call('tools/list', {}, headers: { 'HTTP_ORIGIN' => 'https://evil.example' })
      modern = modern_call(otto, 'tools/list', {}, headers: { 'HTTP_ORIGIN' => 'https://evil.example' })

      expect([legacy[0], legacy[2]]).to eq([403, nil])
      expect(modern[0]).to eq(403)
      expect(modern[2]).to eq('jsonrpc' => '2.0', 'error' => { 'code' => 403, 'message' => 'Forbidden', 'data' => 'Origin not allowed' })
    end

    it 'answers 405 to GET' do
      expect(otto.call(Rack::MockRequest.env_for('/mcp', method: 'GET')).first).to eq(405)
    end
  end

  # spec/otto/mcp/authenticator_endpoint_spec.rb covers an authenticator and
  # declared tools under 2024-11-05.
  describe 'a tool that asks for input under 2024-11-05' do
    let(:options) { { protocol_versions: '2024-11-05' } }

    before do
      otto.register_mcp_tool('asks', description: 'Asks.', input_schema: { type: 'object' }) do |_arguments, _env|
        Otto::MCP::InputRequired.url('k', url: 'https://example.com/enter', message: 'Enter it.')
      end
    end

    it 'tells the model that it cannot run under this revision' do
      result = legacy_call('tools/call', { 'name' => 'asks' })[2]['result']

      expect(result).to eq('content' => [{ 'type' => 'text', 'text' => 'This tool needs a client that supports MCP 2026-07-28.' }],
        'isError' => true)
    end

    it 'gives a handler under 2024-11-05 the revision in env' do
      seen = nil
      otto.register_mcp_tool('which', description: 'Which.', input_schema: { type: 'object' }) do |_arguments, env|
        seen = env['otto.mcp.call'].protocol_version
        'ok'
      end

      legacy_call('tools/call', { 'name' => 'which' })

      expect(seen).to eq('2024-11-05')
    end
  end

  describe 'middleware order' do
    let(:options) do
      { protocol_versions: '2026-07-28', allow_unauthenticated: false, auth_tokens: ['static-token'], enable_rate_limiting: true }
    end

    # Rack::Attack limits the rate before Otto runs. RateLimitMiddleware
    # configures it, and its place among these does not change that.
    it 'checks Origin, then limits the body, then authenticates, then validates' do
      mcp = [Otto::MCP::OriginGuard, Otto::MCP::BodyLimit, Otto::MCP::RateLimitMiddleware, Otto::MCP::Auth::TokenMiddleware,
             Otto::MCP::SchemaValidationMiddleware]

      expect(otto.middleware.execution_order.select { |middleware| mcp.include?(middleware) }).to eq(mcp)
    end

    it 'refuses a bad Origin before it asks for a token' do
      expect(modern_call(otto, 'tools/list', {}, headers: { 'HTTP_ORIGIN' => 'https://evil.example' })[0]).to eq(403)
      expect(modern_call(otto, 'tools/list')[0]).to eq(401)
    end

    # 2026-07-28 has no null id, and this endpoint serves no other revision.
    it 'answers a missing static token with 401, the code 401 and no id member' do
      status, _headers, body = modern_call(otto, 'tools/list')

      expect(status).to eq(401)
      expect(body).to eq('jsonrpc' => '2.0',
        'error' => { 'code' => 401, 'message' => 'Unauthorized', 'data' => 'Valid token required' })
    end
  end
end
