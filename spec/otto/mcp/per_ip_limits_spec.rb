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

  # The limits per IP address the endpoint publishes to its Rack::Attack
  # throttles.
  def per_ip_limits(**options)
    app = create_minimal_otto
    app.enable_mcp!(**options)
    app.security_config.rate_limiting_config.slice(:mcp_requests_per_minute, :tool_calls_per_minute)
  end

  describe 'the defaults' do
    it 'are 60 requests and 20 tool calls a minute without an authenticator' do
      expect(per_ip_limits(allow_unauthenticated: true)).to eq(mcp_requests_per_minute: 60, tool_calls_per_minute: 20)
    end

    it 'are 600 requests a minute and no tool call limit with caller limits' do
      expect(per_ip_limits(authenticator: authenticator, rate_limit_counter: MCPTestCounter.new))
        .to eq(mcp_requests_per_minute: 600, tool_calls_per_minute: false)
    end

    it 'are 60 and 20 with an authenticator and caller_rate_limits: false' do
      expect(per_ip_limits(authenticator: authenticator, caller_rate_limits: false))
        .to eq(mcp_requests_per_minute: 60, tool_calls_per_minute: 20)
    end

    # Without a counter the endpoint cannot count callers, and the tool
    # calls are counted per address. The specification lists "Rate limit
    # tool invocations" among what servers MUST do
    # (2026-07-28/server/tools.mdx:794-797).
    it 'are 60 and 20 with an authenticator but no counter for the caller limits' do
      Rack::Attack.cache.store = nil # restored by the isolation context

      expect(per_ip_limits(authenticator: authenticator)).to eq(mcp_requests_per_minute: 60, tool_calls_per_minute: 20)
      expect(log.string).to include('does not limit callers')
    end

    it 'give way to a value the application sets, in any spelling' do
      expect(per_ip_limits(authenticator: authenticator, rate_limit_counter: MCPTestCounter.new, requests_per_minute: 90,
        tool_calls_per_minute: 30)).to eq(mcp_requests_per_minute: 90, tool_calls_per_minute: 30)

      app = Otto.new(nil, mcp_http: true, mcp_authenticator: authenticator, mcp_rate_limit_counter: MCPTestCounter.new,
        mcp_tool_calls_per_minute: 5)
      expect(app.security_config.rate_limiting_config).to include(mcp_requests_per_minute: 600, tool_calls_per_minute: 5)
    end

    it 'are left out of the canonical options unless given' do
      expect(Otto::MCP::Options.normalize(authenticator: authenticator)).not_to include(:requests_per_minute, :tools_per_minute)
    end
  end

  it 'accepts tools_per_minute: false on any endpoint' do
    expect(per_ip_limits(allow_unauthenticated: true, tools_per_minute: false))
      .to eq(mcp_requests_per_minute: 60, tool_calls_per_minute: false)
    expect { Otto::MCP::Options.normalize(tools_per_minute: true) }
      .to raise_error(ArgumentError, /tools_per_minute must be a positive Integer or false/)
  end

  it 'registers no tool call throttle per IP address for tool_calls_per_minute: false' do
    Otto::MCP::RateLimiter.configure_rack_attack!(mcp_http_endpoint: '/mcp', mcp_requests_per_minute: 5, tool_calls_per_minute: 3)
    Otto::MCP::RateLimiter.configure_rack_attack!(mcp_http_endpoint: '/mcp', mcp_requests_per_minute: 5, tool_calls_per_minute: false)

    expect(Rack::Attack.throttles.keys).to include('mcp_requests:/mcp')
    expect(Rack::Attack.throttles.keys).not_to include('mcp_tool_calls:/mcp')
  end

  describe 'two tenants whose client reaches a hosted endpoint from one address' do
    # Throttles are process-global, and another spec's can still be
    # registered. The isolation context restores them afterwards.
    before { Rack::Attack.throttles.clear }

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

    def request(path, token: nil)
      env = path == '/mcp' ? modern_env('tools/list', {}, token: token) : Rack::MockRequest.env_for(path)
      env['REMOTE_ADDR'] = '203.0.113.7'
      app.call(env).first
    end

    it 'do not use up each other\'s tool calls' do
      statuses = Array.new(21) { tool_call('token-org1') }

      expect(statuses.tally).to eq(200 => 20, 429 => 1)
      expect(tool_call('token-org2')).to eq(200)
    end

    # Otto's general throttle allows 100 requests a minute per address on
    # every path outside /_, which the endpoint at /mcp is.
    it 'are not limited by Otto\'s general limit per address' do
      statuses = Array.new(150) { |index| request('/mcp', token: index.even? ? 'token-org1' : 'token-org2') }

      expect(statuses.tally).to eq(200 => 150)
    end

    # Rack::Attack counts in the 60-second period of Time.now, so the clock
    # stands still here: a new period would start the count again.
    # Every MCP message is a POST. Another application in the process can
    # serve the same path to other methods.
    it 'leave the general limit per address on a request to the endpoint\'s path that is not a POST' do
      allow(Time).to receive(:now).and_return(Time.at(1_800_000_030))
      statuses = Array.new(101) do
        env = Rack::MockRequest.env_for('/mcp', method: 'GET')
        env['REMOTE_ADDR'] = '203.0.113.7'
        app.call(env).first
      end

      expect(statuses.count(429)).to eq(1)
      expect(statuses.last).to eq(429)
    end

    # Every MCP message is JSON. A form POST to the same path is served by
    # another application, or refused, and stays under the general limit.
    it 'leave the general limit per address on a POST to the endpoint\'s path that is not JSON' do
      allow(Time).to receive(:now).and_return(Time.at(1_800_000_030))
      statuses = Array.new(101) do
        env = Rack::MockRequest.env_for('/mcp', method: 'POST', input: 'a=1', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded')
        env['REMOTE_ADDR'] = '203.0.113.7'
        app.call(env).first
      end

      expect(statuses.last).to eq(429)
    end

    it 'leave the general limit per address on the application\'s other paths' do
      allow(Time).to receive(:now).and_return(Time.at(1_800_000_030))
      statuses = Array.new(101) { request('/elsewhere') }

      expect(statuses.last).to eq(429)
      expect(statuses.count(429)).to eq(1)
    end
  end
end
