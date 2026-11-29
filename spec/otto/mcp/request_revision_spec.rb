# spec/otto/mcp/request_revision_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# One rule decides the revision of a request: the dispatcher routes by it,
# and every error that does not know the request's id decides the id by it.
RSpec.describe 'MCP request revision' do # rubocop:disable RSpec/DescribeClass -- one rule used by several classes
  include_context 'with rack attack isolation'

  let(:both)   { %w[2026-07-28 2024-11-05] }
  let(:modern) { %w[2026-07-28] }
  let(:legacy) { %w[2024-11-05] }
  let(:meta)   { { 'io.modelcontextprotocol/protocolVersion' => '2026-07-28' } }

  around do |example|
    previous    = Otto.logger
    Otto.logger = Logger.new(StringIO.new)
    example.run
  ensure
    Otto.logger = previous
  end

  def build(versions, **options)
    create_minimal_otto.tap do |app|
      app.enable_mcp!(http_endpoint: '/mcp', protocol_versions: versions, allow_unauthenticated: true,
        enable_rate_limiting: false, enable_validation: false, **options)
    end
  end

  def env_for(body, header: nil, method: 'POST', content_type: 'application/json', **extra)
    env = Rack::MockRequest.env_for('/mcp', method: method, input: body, 'CONTENT_TYPE' => content_type, **extra)
    env['HTTP_MCP_PROTOCOL_VERSION'] = header unless header.nil?
    env
  end

  # @return [Array] status, headers, the body text
  def send_request(app, body, **)
    status, headers, response = app.call(env_for(body, **))
    [status, headers, response.to_a.join]
  end

  def tools_list(id: 1, params: nil, **extra)
    JSON.generate({ jsonrpc: '2.0', id: id, method: 'tools/list', params: params, **extra }.compact)
  end

  describe 'Otto::MCP.modern_request?' do
    def modern_request?(versions, header, body = nil)
      env = {}
      env['HTTP_MCP_PROTOCOL_VERSION'] = header unless header.nil?
      Otto::MCP.modern_request?(env, versions, body)
    end

    it 'is true for every request on an endpoint that serves only 2026-07-28' do
      [nil, '2024-11-05', '2026-07-28', '2025-11-25'].each do |header|
        expect(modern_request?(modern, header)).to be(true)
      end
    end

    it 'is false for every request on an endpoint that serves only 2024-11-05' do
      [nil, '2024-11-05', '2026-07-28'].each do |header|
        expect(modern_request?(legacy, header)).to be(false)
        expect(modern_request?(legacy, header, { 'params' => { '_meta' => meta } })).to be(false)
      end
    end

    it 'is true on an endpoint that serves both for any header that names no 2024-11-05 revision' do
      expect(modern_request?(both, '2026-07-28')).to be(true)
      expect(modern_request?(both, '2025-11-25')).to be(true)
      expect(modern_request?(both, '')).to be(true)
      expect(modern_request?(both, nil)).to be(false)
      expect(modern_request?(both, '2024-11-05')).to be(false)
    end

    it 'is true on an endpoint that serves both for a body whose _meta names a version, whatever the header' do
      body = { 'params' => { '_meta' => meta } }

      expect(modern_request?(both, nil, body)).to be(true)
      expect(modern_request?(both, '2024-11-05', body)).to be(true)
      expect(modern_request?(both, nil, { 'params' => { '_meta' => {} } })).to be(false)
      expect(modern_request?(both, nil, [body])).to be(false)
    end
  end

  # The Origin 403 is sent before the body is read. Its body has no id for
  # exactly the requests that the dispatcher sends to the 2026-07-28 handler,
  # whose own codes are -32020 to -32022.
  describe 'on an endpoint that serves both' do
    let(:app) { build(both) }

    [nil, '2024-11-05', '2026-07-28', '2025-11-25', ''].each do |header|
      it "answers a request with the header #{header.inspect} under one revision before and after the body is read" do
        _status, _headers, refusal = send_request(app, tools_list, header: header, 'HTTP_ORIGIN' => 'https://evil.example')
        _status, _headers, answer  = send_request(app, tools_list, header: header)

        dispatched_modern = (-32_022..-32_020).cover?(JSON.parse(answer).dig('error', 'code'))
        expect(refusal.empty?).to eq(!dispatched_modern)
        expect(JSON.parse(refusal)).not_to have_key('id') if dispatched_modern
      end
    end
  end

  describe 'the protocol handler error for a content type other than JSON' do
    let(:error) { { 'code' => -32_600, 'message' => 'Invalid Request', 'data' => 'Only JSON-RPC POST requests supported' } }

    def refuse(versions, header)
      send_request(build(versions), tools_list, header: header, content_type: 'text/plain')
    end

    it 'has no id under 2026-07-28' do
      [[modern, nil], [modern, '2024-11-05'], [both, '2026-07-28'], [both, '2025-11-25']].each do |versions, header|
        status, headers, text = refuse(versions, header)

        expect([status, headers['content-type']]).to eq([400, 'application/json'])
        expect(JSON.parse(text)).to eq('jsonrpc' => '2.0', 'error' => error)
      end
    end

    it 'has an empty body for any other request' do
      [[both, nil], [both, '2024-11-05'], [legacy, nil], [legacy, '2026-07-28']].each do |versions, header|
        status, headers, text = refuse(versions, header)

        expect(status).to eq(400)
        expect(headers).not_to have_key('content-type')
        expect(text).to eq('')
      end
    end
  end

  describe 'the protocol handler parse error' do
    def parse_error(versions, header)
      status, _headers, text = send_request(build(versions), '{not json', header: header)

      expect(status).to eq(400)
      JSON.parse(text).tap { |body| expect(body.dig('error', 'code')).to eq(-32_700) }
    end

    it 'has no id member under 2026-07-28' do
      expect(parse_error(modern, nil)).not_to have_key('id')
      expect(parse_error(both, '2026-07-28')).not_to have_key('id')
      expect(parse_error(both, '2025-11-25')).not_to have_key('id')
    end

    it 'has a null id for any other request' do
      expect(parse_error(both, nil)).to include('id' => nil)
      expect(parse_error(both, '2024-11-05')).to include('id' => nil)
      expect(parse_error(legacy, '2026-07-28')).to include('id' => nil)
    end
  end

  describe 'the enable_validation error for an unknown id, on an endpoint that serves both' do
    let(:app) { build(both, enable_validation: true) }

    # An extra member fails the envelope schema.
    def validation_error(body, header)
      status, _headers, text = send_request(app, body, header: header)

      expect(status).to eq(400)
      JSON.parse(text).tap { |response| expect(response.dig('error', 'code')).to eq(-32_600) }
    end

    it 'has no id member for a request served under 2026-07-28' do
      expect(validation_error(tools_list(id: true, extra: 1), '2026-07-28')).not_to have_key('id')
      expect(validation_error(tools_list(id: true, extra: 1), '2025-11-25')).not_to have_key('id')
      expect(validation_error(tools_list(id: true, params: { '_meta' => meta }, extra: 1), nil)).not_to have_key('id')
      expect(validation_error('{not json', '2026-07-28')).not_to have_key('id')
    end

    it 'has a null id for a request served under 2024-11-05' do
      expect(validation_error(tools_list(id: true, extra: 1), nil)).to include('id' => nil)
      expect(validation_error(tools_list(id: true, extra: 1), '2024-11-05')).to include('id' => nil)
      expect(validation_error('{not json', nil)).to include('id' => nil)
    end

    it 'returns a String or an Integer id under either revision' do
      expect(validation_error(tools_list(id: 'a', extra: 1), '2026-07-28')).to include('id' => 'a')
      expect(validation_error(tools_list(id: 7, extra: 1), nil)).to include('id' => 7)
    end
  end

  describe 'the caller tool call 429 for an unknown id, on an endpoint that serves both' do
    let(:app) do
      authenticator = ->(token, _env) { Otto::MCP::Auth::Context.new(subject: 'alice') if token == 'good' }
      # Each tool call key is over its limit, each request key under it.
      counter = ->(key, _period) { key.include?('tool_calls') ? 2 : 1 }
      create_minimal_otto.tap do |otto|
        otto.enable_mcp!(http_endpoint: '/mcp', protocol_versions: both, authenticator: authenticator,
          enable_rate_limiting: false, enable_validation: false, rate_limit_counter: counter,
          caller_rate_limits: { requests_per_minute: 10, tool_calls_per_minute: 1 })
      end
    end

    def limited(header, params = { 'name' => 'x' })
      body = JSON.generate({ jsonrpc: '2.0', id: true, method: 'tools/call', params: params })
      status, headers, text = send_request(app, body, header: header, 'HTTP_AUTHORIZATION' => 'Bearer good')

      expect(status).to eq(429)
      expect(headers['retry-after']).not_to be_nil
      JSON.parse(text)
    end

    it 'has no id member for a request served under 2026-07-28' do
      expect(limited('2026-07-28')).not_to have_key('id')
      expect(limited(nil, { 'name' => 'x', '_meta' => meta })).not_to have_key('id')
    end

    it 'has a null id for a request served under 2024-11-05' do
      expect(limited(nil)).to include('id' => nil)
      expect(limited('2024-11-05')).to include('id' => nil)
    end
  end

  describe 'the 405 to GET and DELETE' do
    let(:error) { { 'code' => -32_600, 'message' => 'Invalid Request', 'data' => 'Send JSON-RPC requests with POST' } }
    let(:legacy_headers) { [nil, '2024-11-05'] }

    def refuse(versions, verb, header)
      env = Rack::MockRequest.env_for('/mcp', method: verb)
      env['HTTP_MCP_PROTOCOL_VERSION'] = header unless header.nil?
      status, headers, body = build(versions).call(env)
      [status, headers, body.to_a.join]
    end

    %w[GET DELETE].each do |verb|
      it "has no id under 2026-07-28 for #{verb}" do
        [[modern, nil], [modern, '2024-11-05'], [both, '2026-07-28'], [both, '2025-11-25']].each do |versions, header|
          status, headers, text = refuse(versions, verb, header)

          expect([status, headers['allow'], headers['content-type']]).to eq([405, 'POST', 'application/json'])
          expect(JSON.parse(text)).to eq('jsonrpc' => '2.0', 'error' => error)
        end
      end

      it "has an empty body for #{verb} under 2024-11-05, and keeps Allow" do
        legacy_headers.each do |header|
          status, headers, text = refuse(both, verb, header)

          expect([status, headers['allow']]).to eq([405, 'POST'])
          expect(headers).not_to have_key('content-type')
          expect(text).to eq('')
        end
      end
    end
  end
end
