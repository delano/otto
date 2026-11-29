# spec/otto/mcp/per_ip_limits_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# The limits per IP address count every request before the caller is known,
# so the callers of a hosted client that reaches the endpoint from one shared
# address share them. An endpoint that counts each verified caller therefore
# has a higher request limit per address by default, and counts tool calls
# per caller and tenant only.
RSpec.describe 'MCP limits per IP address beside the limits per caller' do # rubocop:disable RSpec/DescribeClass -- defaults of several options
  include_context 'with rack attack isolation'
  include_context 'with mcp 2026-07-28 requests'

  let(:resource_uri) { 'https://mcp.example.com/mcp' }
  let(:log)          { StringIO.new }
  let(:authenticator) do
    uri = resource_uri
    lambda do |token, _env|
      tenant = { 'token-org1' => 'org_1', 'token-org2' => 'org_2' }[token]
      tenant && Otto::MCP::Auth::Context.new(subject: "cust_#{tenant}", client_id: 'client_a', tenant: tenant, audience: uri,
        issuer: 'https://auth.example.com')
    end
  end

  around do |example|
    previous    = Otto.logger
    Otto.logger = Logger.new(log)
    example.run
  ensure
    Otto.logger = previous
  end

  def normalize(**options)
    Otto::MCP::Options.normalize(**options).slice(:requests_per_minute, :tools_per_minute)
  end

  describe 'the defaults' do
    it 'are 60 requests and 20 tool calls a minute without an authenticator' do
      expect(normalize(allow_unauthenticated: true)).to eq(requests_per_minute: 60, tools_per_minute: 20)
    end

    it 'are 600 requests a minute and no tool call limit with an authenticator' do
      expect(normalize(authenticator: authenticator)).to eq(requests_per_minute: 600, tools_per_minute: false)
    end

    it 'are 60 and 20 with an authenticator and caller_rate_limits: false' do
      expect(normalize(authenticator: authenticator, caller_rate_limits: false))
        .to eq(requests_per_minute: 60, tools_per_minute: 20)
    end

    it 'give way to a value the application sets, in any spelling' do
      expect(normalize(authenticator: authenticator, requests_per_minute: 90, tool_calls_per_minute: 30))
        .to eq(requests_per_minute: 90, tools_per_minute: 30)
      expect(Otto::MCP::Options.normalize({ mcp_authenticator: authenticator, mcp_tool_calls_per_minute: 5 }, :constructor))
        .to include(requests_per_minute: 600, tools_per_minute: 5)
    end

    it 'are the same after the canonical hash is normalized again' do
      canonical = Otto::MCP::Options.normalize(authenticator: authenticator)

      expect(Otto::MCP::Options.normalize(canonical)).to eq(canonical)
    end
  end

  it 'accepts tools_per_minute: false on any endpoint' do
    expect(normalize(allow_unauthenticated: true, tools_per_minute: false)).to eq(requests_per_minute: 60, tools_per_minute: false)
    expect { normalize(tools_per_minute: true) }.to raise_error(ArgumentError, /tools_per_minute must be a positive Integer or false/)
  end

  it 'registers no tool call throttle per IP address for tool_calls_per_minute: false' do
    Otto::MCP::RateLimiter.configure_rack_attack!(mcp_http_endpoint: '/mcp', mcp_requests_per_minute: 5, tool_calls_per_minute: false)

    expect(Rack::Attack.throttles.keys).to include('mcp_requests:/mcp')
    expect(Rack::Attack.throttles.keys).not_to include('mcp_tool_calls:/mcp')
  end

  describe 'two tenants whose client reaches a hosted endpoint from one address' do
    let(:app) do
      Rack::Attack.cache.store = RackAttackTestStore.new
      otto = create_minimal_otto.tap do |built|
        built.enable_mcp!(hosted: true, http_endpoint: '/mcp', authenticator: authenticator, resource_uri: resource_uri,
          authorization_servers: ['https://auth.example.com'], request_state_secret: 'request-state-secret-0123456789abcdef',
          rate_limit_counter: MCPTestCounter.new)
        built.register_mcp_tool('ping', description: 'Answer pong.', input_schema: { type: 'object' },
          output_schema: { type: 'object', properties: { pong: { type: 'boolean' } }, additionalProperties: false },
          scopes: []) { { pong: true } }
      end
      Rack::Builder.new do
        use Rack::Attack
        run otto
      end.to_app
    end

    def tool_call(token)
      env = modern_env('tools/call', { 'name' => 'ping', 'arguments' => {} }, token: token)
      env['REMOTE_ADDR'] = '203.0.113.7'
      app.call(env).first
    end

    it 'do not use up each other\'s tool calls' do
      statuses = Array.new(21) { tool_call('token-org1') }

      expect(statuses.tally).to eq(200 => 20, 429 => 1)
      expect(tool_call('token-org2')).to eq(200)
    end
  end
end
