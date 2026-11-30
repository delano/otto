# spec/otto/mcp/refused_tokens_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# The limit per IP address on all MCP requests is high once the endpoint
# counts each caller, so a flood of made-up tokens could make the
# authenticator do costly work, such as token introspection, for each. An
# address whose tokens the authenticator refused too often is answered with
# 429 before the authenticator runs.
RSpec.describe 'MCP limit on refused tokens per IP address' do # rubocop:disable RSpec/DescribeClass -- behaviour of the authentication middleware
  include_context 'with rack attack isolation'
  include_context 'with mcp 2026-07-28 requests'

  let(:resource_uri) { 'https://mcp.example.com/mcp' }
  let(:verified)     { [] }
  let(:authenticator) do
    uri  = resource_uri
    seen = verified
    lambda do |token, _env|
      seen << token
      next nil unless token == 'token-a'

      Otto::MCP::Auth::Context.new(subject: 'cust_1', client_id: 'client_a', audience: uri, issuer: 'https://auth.example.com')
    end
  end

  before do
    Otto::Security::RateLimiting.ensure_available!
    Rack::Attack.cache.store = RackAttackTestStore.new # restored by the isolation context
  end

  def build_app(**options)
    create_minimal_otto.tap do |app|
      app.enable_mcp!(http_endpoint: '/mcp', authenticator: authenticator, resource_uri: resource_uri,
        authorization_servers: ['https://auth.example.com'], rate_limit_counter: MCPTestCounter.new, **options)
      app.register_mcp_tool('ping', description: 'Ping.', input_schema: { type: 'object' }) { 'pong' }
    end
  end

  def call_from(app, ip, token: nil)
    modern_call(app, 'tools/list', {}, token: token, headers: { 'REMOTE_ADDR' => ip })
  end

  it 'refuses an address that reached the limit without calling the authenticator' do
    app = build_app(refused_tokens_per_minute: 3)
    3.times { |n| expect(call_from(app, '203.0.113.9', token: "bad-#{n}")[0]).to eq(401) }

    status, headers, body = call_from(app, '203.0.113.9', token: 'token-a')

    expect(status).to eq(429)
    expect(headers['retry-after']).to eq('60')
    expect(body.dig('error', 'code')).to eq(429)
    expect(verified).to eq(%w[bad-0 bad-1 bad-2])
  end

  it 'leaves other addresses and requests without a credential alone' do
    app = build_app(refused_tokens_per_minute: 2)
    2.times { call_from(app, '203.0.113.9', token: 'bad') }

    expect(call_from(app, '198.51.100.7', token: 'token-a')[0]).to eq(200)
    expect(call_from(app, '203.0.113.9')[0]).to eq(401)
  end

  # IP privacy masks an address to its range before the application sees
  # it. The count is kept per full address, so a neighbour in that range is
  # not held off.
  it 'counts each full address apart within one masked range' do
    app = build_app(refused_tokens_per_minute: 2)
    2.times { call_from(app, '203.0.113.9', token: 'bad') }

    expect(call_from(app, '203.0.113.9', token: 'token-a')[0]).to eq(429)
    expect(call_from(app, '203.0.113.200', token: 'token-a')[0]).to eq(200)
  end

  it 'passes a credential accepted before the ban' do
    app = build_app(refused_tokens_per_minute: 2)
    expect(call_from(app, '203.0.113.9', token: 'token-a')[0]).to eq(200)
    2.times { call_from(app, '203.0.113.9', token: 'bad') }

    expect(call_from(app, '203.0.113.9', token: 'token-a')[0]).to eq(200)
    expect(call_from(app, '203.0.113.9', token: 'bad')[0]).to eq(429)
  end

  it 'recognizes an accepted credential independently of other headers and scheme formatting' do
    app = build_app(refused_tokens_per_minute: 1)
    expect(call_from(app, '203.0.113.9', token: 'token-a').first).to eq(200)
    expect(call_from(app, '203.0.113.9', token: 'bad').first).to eq(401)
    headers = { 'REMOTE_ADDR' => '203.0.113.9', 'HTTP_AUTHORIZATION' => 'bearer   token-a', 'HTTP_X_MCP_TOKEN' => 'unused' }

    expect(app.call(modern_env('tools/list', headers: headers)).first).to eq(200)
  end

  # A JWT decoder raises on a malformed token. Those count as refusals.
  it 'counts an authenticator that raises' do
    raising = ->(_token, _env) { raise ArgumentError, 'malformed' }
    app = create_minimal_otto.tap do |built|
      built.enable_mcp!(http_endpoint: '/mcp', authenticator: raising, rate_limit_counter: MCPTestCounter.new,
        refused_tokens_per_minute: 2)
    end
    env      = -> { modern_env('tools/list', {}, token: 'junk', headers: { 'REMOTE_ADDR' => '203.0.113.9' }) }
    statuses = Array.new(3) { app.call(env.call)[0] }

    expect(statuses).to eq([500, 500, 429])
  end

  it 'logs the start of a ban once, not each refused request' do
    log      = StringIO.new
    previous = Otto.logger
    Otto.logger = Logger.new(log)
    app = build_app(refused_tokens_per_minute: 2)
    6.times { call_from(app, '203.0.113.9', token: 'bad') }

    expect(log.string.scan('MCP address refused for too many refused tokens').size).to eq(1)
  ensure
    Otto.logger = previous
  end

  it 'does not count tokens the authenticator accepted' do
    app = build_app(refused_tokens_per_minute: 2)
    5.times { expect(call_from(app, '203.0.113.9', token: 'token-a')[0]).to eq(200) }
  end

  it 'leaves headers without a usable bearer token outside the refusal limit' do
    app = build_app(refused_tokens_per_minute: 1)
    ignored_headers = [{ 'HTTP_X_MCP_TOKEN' => 'unused' }, { 'HTTP_AUTHORIZATION' => 'Bearer' }]
    ignored_headers.each do |headers|
      env = modern_env('tools/list', headers: headers.merge('REMOTE_ADDR' => '203.0.113.9'))
      expect(app.call(env).first).to eq(401)
    end
    expect(verified).to be_empty
    expect(call_from(app, '203.0.113.9', token: 'token-a').first).to eq(200)
  end

  it 'authenticates and scrubs both credential headers when the ban lookup raises' do
    allow(Rack::Attack.cache.store).to receive(:read).and_raise(IOError, 'cache unavailable')
    app = build_app
    credentials = { 'HTTP_AUTHORIZATION' => 'Bearer token-a', 'HTTP_X_MCP_TOKEN' => 'unused' }
    completion_headers = []
    app.on_request_complete { |request, _response, _duration| completion_headers << request.env.slice(*credentials.keys) }
    env = modern_env('tools/list', headers: credentials.merge('REMOTE_ADDR' => '203.0.113.9'))

    expect(app.call(env).first).to eq(200)
    expect(completion_headers).to eq([{}])
    expect(verified).to eq(['token-a'])
  end

  it 'authenticates when looking up an accepted credential during a ban raises' do
    store = Rack::Attack.cache.store
    allow(store).to receive(:read).and_call_original
    allow(store).to receive(:read).with(/verified_credential/).and_raise(IOError, 'cache unavailable')
    app = build_app(refused_tokens_per_minute: 1)

    expect(call_from(app, '203.0.113.9', token: 'bad').first).to eq(401)
    expect(call_from(app, '203.0.113.9', token: 'token-a').first).to eq(200)
  end

  it 'preserves the authentication refusal when incrementing its counter raises' do
    allow(Rack::Attack.cache.store).to receive(:increment).and_raise(IOError, 'cache unavailable')
    app = build_app
    env = modern_env('tools/list', token: 'bad', headers: { 'REMOTE_ADDR' => '203.0.113.9' })
    status, headers, = app.call(env)

    expect(status).to eq(401)
    expect(headers['www-authenticate']).to include('error="invalid_token"')
    expect(verified).to eq(['bad'])
  end

  it 'preserves successful authentication when remembering a credential raises' do
    allow(Rack::Attack.cache.store).to receive(:write).and_raise(IOError, 'cache unavailable')
    app = build_app

    expect(call_from(app, '203.0.113.9', token: 'token-a').first).to eq(200)
    expect(verified).to eq(['token-a'])
  end

  it 'defaults to 30 refusals a minute' do
    app = build_app
    30.times { call_from(app, '203.0.113.9', token: 'bad') }

    expect(call_from(app, '203.0.113.9', token: 'token-a')[0]).to eq(429)
    expect(verified.size).to eq(30)
  end

  it 'is off with refused_tokens_per_minute: false or without rate limiting' do
    [build_app(refused_tokens_per_minute: false), build_app(enable_rate_limiting: false)].each do |app|
      40.times { call_from(app, '203.0.113.9', token: 'bad') }

      expect(call_from(app, '203.0.113.9', token: 'token-a')[0]).to eq(200)
    end
  end

  it 'applies to static tokens too' do
    app = create_minimal_otto.tap do |built|
      built.enable_mcp!(http_endpoint: '/mcp', auth_tokens: ['static-token'], refused_tokens_per_minute: 1)
    end
    body = JSON.generate({ jsonrpc: '2.0', id: 1, method: 'tools/list' })
    send = lambda do |token|
      env = Rack::MockRequest.env_for('/mcp', method: 'POST', input: body, 'CONTENT_TYPE' => 'application/json',
        'REMOTE_ADDR' => '203.0.113.9', 'HTTP_AUTHORIZATION' => "Bearer #{token}")
      app.call(env)[0]
    end

    expect(send.call('wrong')).to eq(401)
    expect(send.call('static-token')).to eq(429)
  end

  it 'refuses a value that is not a positive Integer or false' do
    expect { build_app(refused_tokens_per_minute: 0) }.to raise_error(ArgumentError, /refused_tokens_per_minute/)
    expect { build_app(refused_tokens_per_minute: true) }.to raise_error(ArgumentError, /refused_tokens_per_minute/)
  end
end
