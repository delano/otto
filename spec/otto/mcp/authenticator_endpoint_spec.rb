# spec/otto/mcp/authenticator_endpoint_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# An MCP endpoint that serves 2024-11-05 with an authenticator, end to end
# through otto.call: the authenticator names the caller, tools and resources
# require scopes, and the endpoint publishes its protected resource metadata.
RSpec.describe 'an MCP endpoint with an authenticator' do # rubocop:disable RSpec/DescribeClass -- end-to-end behaviour of several classes
  include_context 'with rack attack isolation'

  let(:resource_uri) { 'https://mcp.example.com/mcp' }
  let(:metadata_url) { 'https://mcp.example.com/.well-known/oauth-protected-resource/mcp' }
  let(:log)          { StringIO.new }

  # token => who the authorization server says it belongs to
  let(:tokens) do
    {
      'token-writer' => { subject: 'cust_writer', client_id: 'client_a', tenant: 'org_1', scopes: 'handoff:write handoff:read' },
      'token-reader' => { subject: 'cust_reader', client_id: 'client_a', tenant: 'org_1', scopes: 'handoff:read' },
      'token-for-another-service' => { subject: 'cust_writer', client_id: 'client_a', scopes: 'handoff:write',
                                       audience: 'https://api.example.com' },
    }
  end
  let(:authenticator) do
    known = tokens
    uri   = resource_uri
    ->(token, _env) { (attributes = known[token]) && Otto::MCP::Auth::Context.new(audience: uri, issuer: 'https://auth.example.com', **attributes) }
  end
  let(:endpoint_options) do
    { protocol_versions: '2024-11-05', http_endpoint: '/mcp', authenticator: authenticator, resource_uri: resource_uri,
      authorization_servers: ['https://auth.example.com'], scopes_supported: %w[handoff:read], enable_rate_limiting: false }
  end
  let(:handler_calls) { [] }
  let(:otto) { build_endpoint }

  around do |example|
    previous    = Otto.logger
    Otto.logger = Logger.new(log)
    example.run
  ensure
    Otto.logger = previous
  end

  def status_schema
    { type: 'object', additionalProperties: false, required: %w[operation_id state],
      properties: { operation_id: { type: 'string' }, state: { enum: %w[awaiting_input queued revealed] } } }
  end

  def build_endpoint(**overrides)
    calls = handler_calls
    create_minimal_otto.tap do |app|
      app.enable_mcp!(**endpoint_options, **overrides)
      app.register_mcp_tool('request_secret', description: 'Ask a person for a secret.',
        input_schema: { type: 'object', properties: { provider_ref: { type: 'string' } }, required: ['provider_ref'] },
        output_schema: status_schema, scopes: %w[handoff:write]) do |arguments, env|
        calls << [arguments, env['otto.mcp.auth'].subject]
        { operation_id: 'op_1', state: 'awaiting_input' }
      end
      app.register_mcp_tool('get_delivery_status', description: 'Report where a handoff stands.',
        input_schema: { type: 'object', properties: { operation_id: { type: 'string' } }, required: ['operation_id'] },
        output_schema: status_schema, scopes: %w[handoff:read]) do |arguments, _env|
        { operation_id: arguments['operation_id'], state: 'queued' }
      end
      app.register_mcp_resource('handoffs/policy', -> { 'policy' }, description: 'Policy', scopes: %w[handoff:write])
    end
  end

  # A 2024-11-05 request: a JSON-RPC POST with the token in Authorization,
  # and no _meta or MCP headers.
  def legacy_env(method_name, params = {}, token: 'token-writer', path: '/mcp', headers: {})
    env = Rack::MockRequest.env_for(path, method: 'POST', 'CONTENT_TYPE' => 'application/json',
      input: JSON.generate({ jsonrpc: '2.0', id: 1, method: method_name, params: params }))
    env['HTTP_AUTHORIZATION'] = "Bearer #{token}" if token
    headers.each { |key, value| env[key] = value }
    env
  end

  # @return [Array] status, response headers, parsed body (nil when empty)
  def call(method_name, params = {}, app: otto, **)
    status, headers, body = app.call(legacy_env(method_name, params, **))
    text                  = body.to_a.join
    [status, headers, text.empty? ? nil : JSON.parse(text)]
  end

  def request_params(provider: 'cust_provider')
    { 'name' => 'request_secret', 'arguments' => { 'provider_ref' => provider } }
  end

  describe 'authentication' do
    # The body has not been read, so the id is unknown, and a 2024-11-05
    # error has one. The refusal is the status and the challenge.
    it 'answers 401 with where to find the authorization servers when there is no token, with an empty body' do
      status, headers, body = call('tools/list', {}, token: nil)

      expect(status).to eq(401)
      expect(headers['www-authenticate']).to eq(%(Bearer scope="handoff:read", resource_metadata="#{metadata_url}"))
      expect(headers).not_to have_key('content-type')
      expect(body).to be_nil
    end

    it 'answers 401 invalid_token to a token the authenticator does not know' do
      status, headers, = call('tools/list', {}, token: 'not-a-token')

      expect(status).to eq(401)
      expect(headers['www-authenticate']).to start_with('Bearer error="invalid_token"')
    end

    # "MCP servers MUST validate that access tokens were issued specifically
    # for them as the intended audience".
    it 'answers 401 to a token the authenticator accepts but that was issued for another service' do
      status, headers, = call('tools/list', {}, token: 'token-for-another-service')

      expect(status).to eq(401)
      expect(headers['www-authenticate']).to include('error="invalid_token"')
      expect(log.string).to include('MCP token not issued for this endpoint')
    end

    it 'reads the token from the Authorization header only' do
      status, = call('tools/list', {}, token: nil, headers: { 'HTTP_X_MCP_TOKEN' => 'token-writer' })
      expect(status).to eq(401)

      env = legacy_env('tools/list', {}, token: nil, path: '/mcp?access_token=token-writer')
      expect(otto.call(env).first).to eq(401)
    end

    it 'authenticates every method, including initialize' do
      %w[initialize tools/list resources/list].each do |method_name|
        expect(call(method_name, {}, token: nil)[0]).to eq(401)
        expect(call(method_name, {}, token: 'token-reader')[0]).to eq(200)
      end
    end

    it 'runs no tool handler for an unauthenticated call' do
      call('tools/call', request_params, token: nil)

      expect(handler_calls).to be_empty
    end

    it 'answers 401 before reading a malformed request' do
      env = legacy_env('tools/list', {}, token: nil)
      env['rack.input'] = StringIO.new('{not json')

      expect(otto.call(env).first).to eq(401)
    end

    it 'reports a failing authenticator as a server error, never as a refusal or a success' do
      app = build_endpoint(authenticator: ->(_token, _env) { raise IOError, 'token store unreachable' })

      status, _headers, body = app.call(legacy_env('tools/list'))

      expect(status).to eq(500)
      expect(body.to_a.join).not_to include('token store unreachable')
    end

    it 'does not log what a failing authenticator said, which can quote the token' do
      app = build_endpoint(authenticator: ->(token, _env) { raise ArgumentError, "invalid segment in token #{token}" })

      app.call(legacy_env('tools/list', {}, token: 'eyJhbGciOi.payload.signature'))

      expect(log.string).to include('MCP authenticator raised ArgumentError')
      expect(log.string).not_to include('eyJhbGciOi', 'invalid segment')
    end

    it 'answers 401 to an Authorization header with bytes that are invalid in its encoding' do
      header = (+"Bearer token-\xFFwriter").force_encoding(Encoding::UTF_8)

      expect(otto.call(legacy_env('tools/list', {}, token: nil, headers: { 'HTTP_AUTHORIZATION' => header })).first).to eq(401)
    end

    # The handler takes the caller only from its own authenticator. A context
    # that reaches it another way is not one: put in env by an outer layer,
    # or vouched for by the authenticator of another endpoint.
    it 'does not accept a context that its own authenticator did not produce on this request' do
      forged   = Otto::MCP::Auth::Context.new(subject: 'cust_forged', scopes: 'handoff:write handoff:read', audience: resource_uri)
      protocol = otto.mcp_server.protocol

      # Without it the call has no caller, and the tool requires a scope.
      unvouched = legacy_env('tools/call', request_params, token: nil)
      unvouched['otto.mcp.auth'] = forged
      expect(protocol.handle_request(unvouched).first).to eq(403)

      other_endpoint = legacy_env('tools/call', request_params, token: nil)
      other_endpoint['otto.mcp.auth']         = forged
      other_endpoint['otto.mcp.auth.voucher'] = build_endpoint.mcp_server.protocol.settings.auth
      expect(protocol.handle_request(other_endpoint).first).to eq(403)

      expect(handler_calls).to be_empty
    end
  end

  describe 'the protected resource metadata document' do
    it 'is served without a token at the well-known path beside the endpoint' do
      status, headers, body = otto.call(Rack::MockRequest.env_for('/.well-known/oauth-protected-resource/mcp'))

      expect(status).to eq(200)
      expect(headers['content-type']).to eq('application/json')
      expect(JSON.parse(body.to_a.join)).to eq(
        'resource' => resource_uri,
        'authorization_servers' => ['https://auth.example.com'],
        'scopes_supported' => %w[handoff:read],
        'bearer_methods_supported' => ['header']
      )
    end

    it 'is available to an application that serves it from somewhere else' do
      expect(otto.mcp_server.protected_resource_metadata).to include('resource' => resource_uri).and be_frozen
    end

    it 'is absent from an endpoint that has no resource URI' do
      app = create_minimal_otto.tap { |plain| plain.enable_mcp!(allow_unauthenticated: true, enable_rate_limiting: false) }

      expect(app.mcp_server.protected_resource_metadata).to be_nil
      expect(app.call(Rack::MockRequest.env_for('/.well-known/oauth-protected-resource/_mcp')).first).to eq(404)
    end
  end

  describe 'what a caller can list' do
    it 'is limited to the tools and resources its scopes cover' do
      expect(call('tools/list', {}, token: 'token-writer')[2].dig('result', 'tools').map { |tool| tool['name'] })
        .to eq(%w[request_secret get_delivery_status])
      expect(call('tools/list', {}, token: 'token-reader')[2].dig('result', 'tools').map { |tool| tool['name'] })
        .to eq(%w[get_delivery_status])
      expect(call('resources/list', {}, token: 'token-writer')[2].dig('result', 'resources').map { |resource| resource['uri'] })
        .to eq(%w[handoffs/policy])
      expect(call('resources/list', {}, token: 'token-reader')[2].dig('result', 'resources')).to be_empty
    end

    it 'never includes the scopes or the handler' do
      expect(call('tools/list')[2].dig('result', 'tools').flat_map(&:keys).uniq)
        .to contain_exactly('name', 'description', 'inputSchema', 'outputSchema')
    end
  end

  describe 'calling a tool the caller lacks a scope for' do
    it 'answers 403 naming the scopes, though the tool was left out of its list' do
      status, headers, body = call('tools/call', request_params, token: 'token-reader')

      expect(status).to eq(403)
      expect(headers['www-authenticate']).to eq(
        %(Bearer error="insufficient_scope", scope="handoff:write", resource_metadata="#{metadata_url}")
      )
      expect(body).to eq('jsonrpc' => '2.0', 'id' => 1,
        'error' => { 'code' => 403, 'message' => 'Forbidden', 'data' => { 'requiredScopes' => %w[handoff:write] } })
      expect(handler_calls).to be_empty
      expect(log.string).to include('MCP call refused: insufficient scope', 'request_secret', 'client_a')
    end

    it 'does the same for a resource' do
      expect(call('resources/read', { 'uri' => 'handoffs/policy' }, token: 'token-reader')[0]).to eq(403)
      expect(call('resources/read', { 'uri' => 'handoffs/policy' }, token: 'token-writer')[0]).to eq(200)
    end
  end

  describe 'a declared tool' do
    it 'validates its arguments and returns structured content' do
      invalid = call('tools/call', request_params(provider: 7))[2]
      valid   = call('tools/call', request_params)[2]

      expect(invalid['error']).to include('code' => -32_602, 'message' => 'Invalid params')
      expect(valid['result']).to eq(
        'content' => [{ 'type' => 'text', 'text' => '{"operation_id":"op_1","state":"awaiting_input"}' }],
        'structuredContent' => { 'operation_id' => 'op_1', 'state' => 'awaiting_input' }
      )
      expect(handler_calls).to eq([[{ 'provider_ref' => 'cust_provider' }, 'cust_writer']])
    end
  end

  describe 'two endpoints in one process' do
    let(:english_tokens) { { 'token-en' => { subject: 'cust_en', scopes: 'greet' } } }
    let(:french_tokens)  { { 'token-fr' => { subject: 'cust_fr', scopes: 'greet' } } }
    let(:app) do
      Rack::URLMap.new(
        '/en' => greeter(english_tokens, 'https://mcp.example.com/en/mcp', 'Hello'),
        '/fr' => greeter(french_tokens, 'https://mcp.example.com/fr/mcp', 'Bonjour')
      )
    end

    def greeting_schema
      { type: 'object', properties: { greeting: { type: 'string' }, subject: { type: 'string' } } }
    end

    def greeter(tokens, resource, greeting)
      create_minimal_otto.tap do |app|
        app.enable_mcp!(protocol_versions: '2024-11-05', http_endpoint: '/mcp', enable_rate_limiting: false, resource_uri: resource,
          authorization_servers: ['https://auth.example.com'],
          authenticator: ->(token, _env) { (found = tokens[token]) && Otto::MCP::Auth::Context.new(audience: resource, issuer: 'https://auth.example.com', **found) })
        app.register_mcp_tool('greet', description: 'Greet.', input_schema: { type: 'object' },
          output_schema: greeting_schema, scopes: %w[greet]) do |_arguments, env|
          { greeting: greeting, subject: env['otto.mcp.auth'].subject }
        end
      end
    end

    it 'reach their own tools with their own callers' do
      [['/en/mcp', 'token-en', 'Hello', 'cust_en'], ['/fr/mcp', 'token-fr', 'Bonjour', 'cust_fr']].each do |path, token, greeting, subject|
        status, _headers, body = call('tools/call', { 'name' => 'greet' }, app: app, token: token, path: path)

        expect(status).to eq(200)
        expect(body.dig('result', 'structuredContent')).to eq('greeting' => greeting, 'subject' => subject)
      end
    end

    it 'do not accept each other\'s tokens' do
      expect(call('tools/call', { 'name' => 'greet' }, app: app, token: 'token-fr', path: '/en/mcp')[0]).to eq(401)
      expect(call('tools/call', { 'name' => 'greet' }, app: app, token: 'token-en', path: '/fr/mcp')[0]).to eq(401)
    end

    it 'name their own metadata document in a challenge' do
      english = call('tools/list', {}, app: app, token: nil, path: '/en/mcp')[1]['www-authenticate']
      french  = call('tools/list', {}, app: app, token: nil, path: '/fr/mcp')[1]['www-authenticate']

      expect(english).to include('https://mcp.example.com/.well-known/oauth-protected-resource/en/mcp')
      expect(french).to include('https://mcp.example.com/.well-known/oauth-protected-resource/fr/mcp')
    end
  end

  describe 'a caller placed in env by something other than the authenticator' do
    let(:forged) { Otto::MCP::Auth::Context.new(subject: 'cust_forged', scopes: 'handoff:write handoff:read', audience: resource_uri) }

    it 'is replaced by the authenticator\'s answer on an authenticated endpoint' do
      env = legacy_env('tools/call', request_params, token: 'token-reader')
      env['otto.mcp.auth'] = forged

      expect(otto.call(env).first).to eq(403)

      anonymous = legacy_env('tools/list', {}, token: nil)
      anonymous['otto.mcp.auth'] = forged
      expect(otto.call(anonymous).first).to eq(401)
    end

    it 'is discarded by an endpoint that has no authenticator' do
      seen = :unset
      open = create_minimal_otto.tap do |app|
        app.enable_mcp!(protocol_versions: '2024-11-05', http_endpoint: '/mcp', allow_unauthenticated: true,
          enable_rate_limiting: false)
        app.register_mcp_tool('who', description: 'Who.', input_schema: { type: 'object' }) do |_arguments, env|
          seen = env['otto.mcp.auth']
          'ok'
        end
      end
      env = legacy_env('tools/call', { 'name' => 'who' }, token: nil)
      env['otto.mcp.auth'] = forged

      open.call(env)

      expect(seen).to be_nil
    end
  end

  describe 'static tokens' do
    let(:static) do
      create_minimal_otto.tap do |app|
        app.enable_mcp!(protocol_versions: '2024-11-05', http_endpoint: '/mcp', auth_tokens: ['static-token'],
          enable_rate_limiting: false)
      end
    end

    it 'answer 401 with an empty body and no challenge header' do
      status, headers, body = call('tools/list', {}, app: static, token: nil)

      expect(status).to eq(401)
      expect(headers).not_to have_key('www-authenticate')
      expect(headers).not_to have_key('content-type')
      expect(body).to be_nil
    end

    it 'name no caller, so a tool cannot require scopes on such an endpoint' do
      expect do
        static.register_mcp_tool('write', ->(_a, _e) {}, description: 'W', input_schema: { type: 'object' }, scopes: %w[handoff:write])
      end.to raise_error(ArgumentError, /requires scopes handoff:write, but this endpoint has no authenticator/)
    end
  end
end
