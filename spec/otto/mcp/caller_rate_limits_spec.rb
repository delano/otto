# spec/otto/mcp/caller_rate_limits_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# Rate limits per verified caller and per tenant, counted after
# authentication. spec/otto/mcp/rate_limiting_spec.rb covers the limits per
# IP address that Rack::Attack applies in front of them.
RSpec.describe 'MCP caller rate limits' do # rubocop:disable RSpec/DescribeClass -- end-to-end behaviour of several classes
  include_context 'with rack attack isolation'
  include_context 'with mcp 2026-07-28 requests'

  let(:resource_uri) { 'https://mcp.example.com/mcp' }
  let(:log)          { StringIO.new }
  let(:counter)      { MCPTestCounter.new }

  let(:tokens) do
    {
      'token-alice' => { subject: 'alice', client_id: 'client_a', tenant: 'org_1' },
      'token-bob' => { subject: 'bob', client_id: 'client_a', tenant: 'org_1' },
      'token-carol' => { subject: 'carol', client_id: 'client_a', tenant: 'org_2' },
      'token-solo' => { subject: 'solo', client_id: 'client_a' },
    }
  end
  let(:authenticator) do
    known = tokens
    uri   = resource_uri
    ->(token, _env) { (attributes = known[token]) && Otto::MCP::Auth::Context.new(audience: uri, **attributes) }
  end
  let(:endpoint_options) do
    { protocol_versions: '2026-07-28', http_endpoint: '/mcp', authenticator: authenticator,
      enable_rate_limiting: false, rate_limit_counter: counter }
  end

  around do |example|
    previous    = Otto.logger
    Otto.logger = Logger.new(log)
    example.run
  ensure
    Otto.logger = previous
  end

  def build_endpoint(**overrides)
    create_minimal_otto.tap do |app|
      app.enable_mcp!(**endpoint_options, **overrides)
      app.register_mcp_tool('ping', description: 'Answer pong.', input_schema: { type: 'object' },
        output_schema: { type: 'object', properties: { pong: { type: 'boolean' } }, additionalProperties: false }) do
        { pong: true }
      end
    end
  end

  def tool_call(app, token: 'token-alice', **)
    modern_call(app, 'tools/call', { 'name' => 'ping', 'arguments' => {} }, token: token, **)
  end

  def tools_list(app, token: 'token-alice', **)
    modern_call(app, 'tools/list', {}, token: token, **)
  end

  describe 'a caller over a limit' do
    let(:app) { build_endpoint(caller_rate_limits: { requests_per_minute: 2 }) }

    it 'is answered 429 with Retry-After and the JSON-RPC code 429' do
      2.times { expect(tools_list(app)[0]).to eq(200) }

      status, headers, body = tools_list(app, id: 7)

      expect(status).to eq(429)
      expect(headers['retry-after'].to_i).to be_between(1, 60)
      expect(body).to eq('jsonrpc' => '2.0', 'id' => 7, 'error' => {
                           'code' => 429, 'message' => 'Rate limit exceeded',
                           'data' => { 'retry_after' => headers['retry-after'].to_i, 'limit' => 2, 'period' => 60 }
                         })
      expect(Otto::MCP::TOO_MANY_REQUESTS).to eq(429)
    end

    it 'never uses a code from the range the specification reserves' do
      3.times { tools_list(app) }

      expect(tools_list(app)[2].dig('error', 'code')).not_to be_between(-32_768, -32_000)
    end

    it 'logs the refusal with the limit and the client, not the subject' do
      3.times { tools_list(app) }

      expect(log.string).to include('MCP call refused: caller rate limit', 'requests_per_minute', 'client_a')
      expect(log.string).not_to include('alice')
    end

    it 'runs no tool handler' do
      calls   = []
      limited = build_endpoint(caller_rate_limits: { tool_calls_per_minute: 1 })
      limited.register_mcp_tool('count', description: 'Count calls.', input_schema: { type: 'object' },
        output_schema: { type: 'object' }) { calls << 1 and {} }

      2.times { modern_call(limited, 'tools/call', { 'name' => 'count', 'arguments' => {} }, token: 'token-alice') }

      expect(calls.size).to eq(1)
    end
  end

  describe 'what is counted' do
    it 'counts tool calls apart from other requests' do
      app = build_endpoint(caller_rate_limits: { tool_calls_per_minute: 1 })

      expect(tool_call(app)[0]).to eq(200)
      expect(tool_call(app)[0]).to eq(429)
      expect(tools_list(app)[0]).to eq(200)
    end

    it 'applies the defaults when caller_rate_limits is not given' do
      app = build_endpoint

      expect(app.mcp_server.protocol.settings.caller_limiter.limits).to eq(requests_per_minute: 120, tool_calls_per_minute: 20)
      20.times { expect(tool_call(app)[0]).to eq(200) }
      expect(tool_call(app)[0]).to eq(429)
    end

    it 'keeps the defaults for the limits a Hash leaves out' do
      app = build_endpoint(caller_rate_limits: { tool_calls_per_minute: 5 })

      expect(app.mcp_server.protocol.settings.caller_limiter.limits).to eq(requests_per_minute: 120, tool_calls_per_minute: 5)
    end

    it 'gives each caller its own budget, behind one IP address' do
      app = build_endpoint(caller_rate_limits: { tool_calls_per_minute: 1 })
      ip  = { 'REMOTE_ADDR' => '203.0.113.9' }

      expect(tool_call(app, token: 'token-alice', headers: ip)[0]).to eq(200)
      expect(tool_call(app, token: 'token-bob', headers: ip)[0]).to eq(200)
      expect(tool_call(app, token: 'token-alice', headers: ip)[0]).to eq(429)
    end

    it 'counts a caller once, whatever address or headers it sends' do
      app = build_endpoint(caller_rate_limits: { tool_calls_per_minute: 2 })

      expect(tool_call(app, headers: { 'REMOTE_ADDR' => '198.51.100.1', 'HTTP_USER_AGENT' => 'a' })[0]).to eq(200)
      expect(tool_call(app, headers: { 'REMOTE_ADDR' => '198.51.100.2', 'HTTP_X_FORWARDED_FOR' => '192.0.2.5' },
                            meta: { 'io.modelcontextprotocol/clientInfo' => { 'name' => 'other', 'version' => '1' } })[0]).to eq(200)
      expect(tool_call(app, headers: { 'REMOTE_ADDR' => '198.51.100.3' })[0]).to eq(429)
      expect(counter.calls.map(&:first).uniq.size).to eq(2) # one key per limit
    end

    it 'keys each count on a hash of the verified caller, so the store never contains a subject or tenant' do
      app = build_endpoint(caller_rate_limits: { tenant_requests_per_minute: 10 })
      tool_call(app)

      keys = counter.calls.map(&:first)
      expect(keys).to all(match(%r{\Aotto\.mcp:/mcp:[a-z_]+:[0-9a-f]{64}\z}))
      expect(keys.join).not_to include('alice', 'org_1', 'client_a')
      expect(counter.calls.map(&:last).uniq).to eq([60])
    end

    it 'does not count a request that the authenticator refused' do
      app = build_endpoint(caller_rate_limits: { requests_per_minute: 1 })

      3.times { expect(tools_list(app, token: 'not-a-token')[0]).to eq(401) }

      expect(counter.calls).to be_empty
      expect(tools_list(app)[0]).to eq(200)
    end

    it 'counts a request whose body names no method under the request limit' do
      app = build_endpoint(caller_rate_limits: { requests_per_minute: 1 }, enable_validation: false)
      env = modern_env('tools/list', {}, token: 'token-alice')
      env['rack.input'] = StringIO.new('[1, 2]')

      expect(app.call(env).first).to eq(400)
      expect(tools_list(app)[0]).to eq(429)
    end
  end

  describe 'tenant limits' do
    it 'are unset unless given' do
      app = build_endpoint

      tool_call(app)

      expect(counter.calls.map(&:first)).to all(match(/:(requests|tool_calls)_per_minute:/))
    end

    it 'share one budget between the callers of a tenant' do
      app = build_endpoint(caller_rate_limits: { tenant_tool_calls_per_minute: 2 })

      expect(tool_call(app, token: 'token-alice')[0]).to eq(200)
      expect(tool_call(app, token: 'token-bob')[0]).to eq(200)
      expect(tool_call(app, token: 'token-bob')[0]).to eq(429)
      expect(tool_call(app, token: 'token-carol')[0]).to eq(200)
    end

    it 'count all requests of a tenant' do
      app = build_endpoint(caller_rate_limits: { tenant_requests_per_minute: 1 })

      expect(tools_list(app, token: 'token-alice')[0]).to eq(200)
      expect(tools_list(app, token: 'token-bob')[0]).to eq(429)
    end

    it 'do not count a caller whose context names no tenant' do
      app = build_endpoint(caller_rate_limits: { tenant_requests_per_minute: 1 })

      3.times { expect(tools_list(app, token: 'token-solo')[0]).to eq(200) }
    end
  end

  describe 'the counter' do
    it 'is called once per limit for each request, and only its answer is used' do
      app = build_endpoint(caller_rate_limits: { requests_per_minute: 5, tool_calls_per_minute: 5 })

      tool_call(app)
      tools_list(app)

      expect(counter.calls.size).to eq(3)
    end

    it 'decides under concurrent requests, so exactly the limit is served' do
      app     = build_endpoint(caller_rate_limits: { tool_calls_per_minute: 5 })
      threads = Array.new(20) { Thread.new { tool_call(app)[0] } } # rubocop:disable ThreadSafety/NewThread

      expect(threads.map(&:value).tally).to eq(200 => 5, 429 => 15)
    end

    it 'must return an Integer, or the request fails as a server error' do
      app = build_endpoint(rate_limit_counter: ->(_key, _period) { '1' })

      expect(app.call(modern_env('tools/list', {}, token: 'token-alice')).first).to eq(500)
      expect(log.string).to include('TypeError')
    end

    context 'when none is given' do
      let(:endpoint_options) { super().except(:rate_limit_counter) }

      before { Otto::Security::RateLimiting.ensure_available! }

      it 'is the Rack::Attack cache when it has a store' do
        Rack::Attack.cache.store = RackAttackTestStore.new
        app = build_endpoint(caller_rate_limits: { requests_per_minute: 1 })

        expect(tools_list(app)[0]).to eq(200)
        expect(tools_list(app)[0]).to eq(429)
        expect(Rack::Attack.cache.store.instance_variable_get(:@data).keys)
          .to include(%r{\Arack::attack:\d+:otto\.mcp:/mcp:requests_per_minute:[0-9a-f]{64}\z})
      end

      it 'is the Rack::Attack cache when Otto rate limiting will give it a store' do
        Rack::Attack.cache.store = nil
        app = create_minimal_otto
        app.configure_rate_limiting(cache_store: RackAttackTestStore.new)
        app.enable_mcp!(**endpoint_options, enable_rate_limiting: true)

        expect(app.mcp_server.protocol.settings.caller_limiter).not_to be_nil
        expect(log.string).not_to include('does not limit callers')
      end

      it 'leaves callers unlimited with a warning at boot when there is none' do
        Rack::Attack.cache.store = nil
        app = build_endpoint(caller_rate_limits: { requests_per_minute: 1 })

        expect(log.string.scan('[MCP] HTTP endpoint /mcp does not limit callers').size).to eq(1)
        3.times { expect(tools_list(app)[0]).to eq(200) }
      end
    end
  end

  describe 'turning the limits off' do
    it 'is done with caller_rate_limits: false, without a warning' do
      app = create_minimal_otto
      app.enable_mcp!(**endpoint_options.except(:rate_limit_counter), caller_rate_limits: false)

      expect(app.mcp_server.protocol.settings.caller_limiter).to be_nil
      expect(log.string).not_to include('does not limit callers')
    end

    it 'is what an endpoint without an authenticator has, since no caller is verified' do
      app = create_minimal_otto
      app.enable_mcp!(protocol_versions: '2026-07-28', auth_tokens: ['static'], enable_rate_limiting: false)

      expect(app.mcp_server.protocol.settings.caller_limiter).to be_nil
      expect(log.string).not_to include('does not limit callers')
    end
  end

  describe 'on a hosted endpoint' do
    let(:hosted_options) do
      endpoint_options.except(:protocol_versions).merge(hosted: true, resource_uri: resource_uri,
        authorization_servers: ['https://auth.example.com'], request_state_secret: 'request-state-secret-0123456789abcdef')
    end

    it 'boots with a counter' do
      app = create_minimal_otto
      app.enable_mcp!(**hosted_options)

      expect(app.mcp_server.protocol.settings.caller_limiter).not_to be_nil
    end

    it 'refuses to boot without one, and changes nothing' do
      Otto::Security::RateLimiting.ensure_available!
      Rack::Attack.cache.store = nil
      app = create_minimal_otto

      expect { app.enable_mcp!(**hosted_options.except(:rate_limit_counter)) }
        .to raise_error(ArgumentError, /hosted: true requires a counter for caller_rate_limits/)
      expect(app.mcp_server).not_to be_enabled
    end

    it 'refuses caller_rate_limits: false' do
      expect { create_minimal_otto.enable_mcp!(**hosted_options.except(:rate_limit_counter), caller_rate_limits: false) }
        .to raise_error(ArgumentError, /hosted: true refuses caller_rate_limits: false/)
    end
  end

  describe 'under 2024-11-05' do
    it 'refuses a caller over a limit with the same code, and the id' do
      app = build_endpoint(protocol_versions: '2024-11-05', caller_rate_limits: { requests_per_minute: 1 })
      env = lambda do
        Rack::MockRequest.env_for('/mcp', method: 'POST', 'CONTENT_TYPE' => 'application/json', 'HTTP_AUTHORIZATION' => 'Bearer token-alice',
                                          input: JSON.generate({ jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} }))
      end

      expect(app.call(env.call).first).to eq(200)
      status, headers, body = app.call(env.call)

      expect(status).to eq(429)
      expect(headers['retry-after']).to match(/\A\d+\z/)
      expect(JSON.parse(body.to_a.join)).to include('id' => 3, 'error' => include('code' => 429))
    end
  end

  # The limits per IP address apply only when Rack::Attack runs in front of
  # Otto. A request it did not see is a sign that it is not mounted.
  describe 'the warning that Rack::Attack is not mounted' do
    let(:app) { build_endpoint(enable_rate_limiting: true) }

    before { Otto::Security::RateLimiting.ensure_available! }

    it 'is logged once, for the first request to the endpoint that Rack::Attack did not see' do
      2.times { tools_list(app) }

      expect(log.string.scan('[MCP] Rack::Attack did not see a request to /mcp').size).to eq(1)
    end

    it 'is not logged when Rack::Attack runs in front of Otto' do
      Rack::Attack.cache.store = RackAttackTestStore.new
      tools_list(Rack::Attack.new(app))

      expect(log.string).not_to include('Rack::Attack did not see')
    end

    it 'is not logged for another path' do
      app.call(Rack::MockRequest.env_for('/elsewhere'))

      expect(log.string).not_to include('Rack::Attack did not see')
    end
  end
end
