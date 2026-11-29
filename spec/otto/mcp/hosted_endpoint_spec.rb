# spec/otto/mcp/hosted_endpoint_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# What hosted: true adds to an MCP endpoint with an authenticator: the
# options it refuses to boot without, the tools and resources it refuses,
# and the request it refuses when no verified caller reached the protocol
# handler. spec/otto/mcp/authorized_endpoint_spec.rb covers the behaviour it
# shares with any 2026-07-28 endpoint that has an authenticator.
RSpec.describe 'a hosted MCP endpoint' do # rubocop:disable RSpec/DescribeClass -- end-to-end behaviour of several classes
  include_context 'with rack attack isolation'
  include_context 'with mcp 2026-07-28 requests'

  let(:resource_uri) { 'https://mcp.example.com/mcp' }
  let(:log)          { StringIO.new }

  let(:authenticator) do
    uri = resource_uri
    lambda do |token, _env|
      next unless token == 'token-reader'

      Otto::MCP::Auth::Context.new(subject: 'cust_reader', client_id: 'client_a', scopes: 'handoff:read', audience: uri,
        issuer: 'https://auth.example.com')
    end
  end
  let(:hosted_options) do
    { hosted: true, http_endpoint: '/mcp', authenticator: authenticator, resource_uri: resource_uri,
      authorization_servers: ['https://auth.example.com'], scopes_supported: %w[handoff:read],
      request_state_secret: 'request-state-secret-0123456789abcdef', enable_rate_limiting: false,
      rate_limit_counter: MCPTestCounter.new, input_request_origins: ['https://example.com'] }
  end
  let(:otto) { build_hosted }

  around do |example|
    previous    = Otto.logger
    Otto.logger = Logger.new(log)
    example.run
  ensure
    Otto.logger = previous
  end

  def build_hosted(**overrides)
    create_minimal_otto.tap { |app| app.enable_mcp!(**hosted_options, **overrides) }
  end

  def call(method_name, params = {}, token: 'token-reader', **)
    modern_call(otto, method_name, params, token: token, **)
  end

  describe 'enabling' do
    it 'requires an authenticator, a resource URI, authorization servers and a request state secret' do
      expect { create_minimal_otto.enable_mcp!(hosted: true) }
        .to raise_error(ArgumentError, 'MCP hosted: true requires authenticator, resource_uri, authorization_servers, request_state_secret')
    end

    # Every endpoint refuses http for a host that is not a loopback host.
    it 'refuses http for the resource URI or an authorization server, also for a loopback host' do
      revision = { protocol_versions: '2026-07-28' }
      expect { build_hosted(**revision, resource_uri: 'http://localhost:9292/mcp') }.to raise_error(ArgumentError, /got resource_uri\z/)
      expect { build_hosted(**revision, authorization_servers: ['http://127.0.0.1:9393']) }
        .to raise_error(ArgumentError, /got authorization_servers\[0\]\z/)
      expect { build_hosted(**revision, resource_uri: 'http://mcp.example.com/mcp') }
        .to raise_error(ArgumentError, /resource_uri must be an absolute https URI/)
    end

    # Two Otto instances with the same options stand for two processes.
    it 'opens on one process a request state that another issued' do
      processes = Array.new(2) do
        build_hosted.tap do |app|
          app.register_mcp_tool('ask', description: 'Ask.', input_schema: { type: 'object' }, scopes: [],
            output_schema: { type: 'object', properties: { retried: { type: 'boolean' } } }) do |_arguments, env|
            next { retried: true } if env['otto.mcp.call'].retry?

            Otto::MCP::InputRequired.url('k', url: 'https://example.com/page', message: 'Open the page.', state: { 'n' => 1 })
          end
        end
      end
      capable = { 'elicitation' => { 'url' => {} } }
      state   = modern_call(processes[0], 'tools/call', { 'name' => 'ask' }, token: 'token-reader', capabilities: capable)[2]
                .dig('result', 'requestState')
      retried = modern_call(processes[1], 'tools/call', { 'name' => 'ask', 'requestState' => state }, token: 'token-reader',
        capabilities: capable)

      expect(retried[0]).to eq(200)
      expect(retried[2].dig('result', 'structuredContent')).to eq('retried' => true)
      expect(log.string).not_to include('request_state_secret is not set')
    end

    it 'serves 2026-07-28 only' do
      expect(otto.mcp_server.protocol.settings.protocol_versions).to eq(%w[2026-07-28])
      expect(otto.mcp_server).to be_hosted
    end

    it 'does not warn that the endpoint is unauthenticated' do
      otto

      expect(log.string).not_to include('enabled without authentication')
    end

    it 'can be enabled from Otto.new with the mcp_ spellings' do
      app = Otto.new(nil, mcp_enabled: true, mcp_hosted: true, mcp_endpoint: '/mcp', mcp_authenticator: authenticator,
        mcp_resource_uri: resource_uri, mcp_authorization_servers: ['https://auth.example.com'], mcp_rate_limiting: false,
        mcp_rate_limit_counter: MCPTestCounter.new,
        mcp_request_state_secret: 'request-state-secret-0123456789abcdef')

      expect(app.mcp_server).to be_hosted
      expect(modern_call(app, 'server/discover', {}, token: 'token-reader')[0]).to eq(200)
    end
  end

  describe 'registering tools and resources' do
    let(:definition) { { description: 'A tool.', input_schema: { type: 'object' }, output_schema: { type: 'object' }, scopes: [] } }

    it 'requires a tool to state its output schema and its scopes' do
      expect { otto.register_mcp_tool('t', ->(_a, _e) {}, **definition.except(:output_schema, :scopes)) }
        .to raise_error(ArgumentError, /must state output_schema: and scopes:.*scopes: \[\] admits every authenticated caller/)
      expect { otto.register_mcp_tool('t', ->(_a, _e) {}, **definition.except(:scopes)) }
        .to raise_error(ArgumentError, /must state scopes:/)
    end

    it 'refuses an output schema of false or scopes of false, which state nothing it can check' do
      expect { otto.register_mcp_tool('t', ->(_a, _e) {}, **definition, output_schema: false) }
        .to raise_error(ArgumentError, /output_schema must be a Hash/)
      expect { otto.register_mcp_tool('t', ->(_a, _e) {}, **definition, scopes: false) }
        .to raise_error(ArgumentError, /scopes must be a String or an Array/)
      expect { otto.register_mcp_resource('docs/a', -> { 'a' }, description: 'A', scopes: false) }
        .to raise_error(ArgumentError, /scopes must be a String or an Array/)
    end

    it 'treats a nil output schema or nil scopes as not stated' do
      expect { otto.register_mcp_tool('t', ->(_a, _e) {}, **definition, output_schema: nil) }
        .to raise_error(ArgumentError, /must state output_schema:/)
      expect { otto.register_mcp_tool('t', ->(_a, _e) {}, **definition, scopes: nil) }
        .to raise_error(ArgumentError, /must state scopes:/)
      expect { otto.register_mcp_resource('docs/a', -> { 'a' }, description: 'A', scopes: nil) }
        .to raise_error(ArgumentError, /must state scopes:/)
    end

    it 'refuses a tool or resource handed straight to the registry without those statements' do
      registry = otto.mcp_server.protocol.registry

      expect { registry.register_tool('legacy', 'Legacy', {}, 'TestMCPTool.echo') }
        .to raise_error(ArgumentError, /must be declared with register_mcp_tool/)
      expect { registry.register_resource('docs/a', 'a', 'A', 'text/plain', -> { 'a' }) }
        .to raise_error(ArgumentError, /must state scopes:/)
    end

    # Tool.new turns an omitted scopes: into [], so the scopes alone do not
    # show whether the tool was meant for every authenticated caller.
    it 'refuses a prebuilt tool handed straight to the registry with scopes: omitted' do
      registry = build_hosted(protocol_versions: '2026-07-28').mcp_server.protocol.registry
      tool     = Otto::MCP::Tool.new(name: 't', handler: ->(_a, _e) { {} }, **definition.except(:scopes))

      expect { registry.add_tool(tool) }.to raise_error(ArgumentError, 'MCP tool t on a hosted endpoint must state scopes:')
      expect(registry.tool?('t')).to be(false)
    end

    it 'takes a prebuilt tool handed straight to the registry with scopes: []' do
      app = build_hosted(protocol_versions: '2026-07-28')
      app.mcp_server.protocol.registry.add_tool(Otto::MCP::Tool.new(name: 't', handler: ->(_a, _e) { {} }, **definition))

      expect(modern_call(app, 'tools/list', token: 'token-reader')[2].dig('result', 'tools').map { |tool| tool['name'] }).to eq(%w[t])
    end

    # Route lines load into a server that exists but is not enabled yet, for
    # example with mcp_http: false. Enabling it as hosted afterwards must not
    # adopt them.
    it 'refuses to be enabled over tools or resources that were registered first' do
      routes = create_test_routes_file('early_mcp_routes.txt', [
                                         'POST /mcp/echo TOOL echo TestMCPTool.echo',
                                         'GET /mcp/users MCP users TestMCPTool.echo',
                                       ])
      app = Otto.new(routes, mcp_enabled: true, mcp_http: false)

      expect { app.enable_mcp!(**hosted_options) }
        .to raise_error(ArgumentError, /hosted: true must be enabled before any tool or resource is registered\. Already registered: echo, users/)
      expect(app.mcp_server).not_to be_enabled
    end

    describe 'an output schema' do
      let(:leaky) do
        { type: 'object', additionalProperties: false,
          properties: { state: { type: 'string' }, receipt: { type: 'object', properties: { id: { type: 'string' } } } } }
      end

      it 'is refused when a place in it can match members it does not describe, naming the JSON pointer' do
        expect { otto.register_mcp_tool('t', ->(_a, _e) {}, **definition, output_schema: leaky) }
          .to raise_error(ArgumentError, 'MCP tool t on a hosted endpoint must describe every member of its result in output_schema: ' \
                                         '#/properties/receipt can match an object and states neither additionalProperties nor ' \
                                         'unevaluatedProperties. A stated additionalProperties: true or items: true is accepted.')
        expect(otto.mcp_server.protocol.registry.list_tools).to be_empty
      end

      it 'is refused when it is empty' do
        expect { otto.register_mcp_tool('t', ->(_a, _e) {}, **definition, output_schema: {}) }
          .to raise_error(ArgumentError, /# can match an object .*; # can match an array/)
      end

      it 'is refused in the same way when the tool is handed straight to the registry' do
        tool = Otto::MCP::Tool.new(name: 't', handler: ->(_a, _e) {}, **definition, output_schema: leaky)

        expect { otto.mcp_server.protocol.registry.add_tool(tool) }.to raise_error(ArgumentError, %r{#/properties/receipt})
      end

      it 'is accepted with a stated additionalProperties: true' do
        stated = leaky.merge(properties: leaky[:properties].merge(receipt: { type: 'object', additionalProperties: true }))

        expect { otto.register_mcp_tool('t', ->(_a, _e) {}, **definition, output_schema: stated) }.not_to raise_error
      end

      # The root is closed for every declared tool, so a bare object root
      # describes every member: it has none.
      it 'is accepted as a bare object root, which Otto closes' do
        otto.register_mcp_tool('t', ->(_a, _e) { { leaked: 'x' } }, **definition)

        expect(call('tools/call', { 'name' => 't' })[0]).to eq(500)
      end

      # Each of these let a handler return a receipt with HTTP 200 before the
      # walk read if and contains and refused other references.
      secret = { 'secret_value' => 's3cr3t', 'reveal_url' => 'https://onetime.example/secret/abc' }
      closed = ->(receipt, others = {}) { { type: 'object', additionalProperties: false, properties: { receipt: receipt } }.merge(others) }
      {
        'an open object in if, beside unevaluatedProperties' =>
          [{ type: 'object', properties: { state: { enum: %w[queued] } }, if: { properties: { receipt: { type: 'object' } } },
             unevaluatedProperties: false }, { state: 'queued', receipt: secret }],
        'an open object in if patternProperties, beside unevaluatedProperties' =>
          [{ type: 'object', properties: { state: { enum: %w[queued] } }, if: { patternProperties: { '^x_' => { type: 'object' } } },
             unevaluatedProperties: false }, { state: 'queued', x_receipt: secret }],
        'an open object in contains, beside unevaluatedItems' =>
          [{ type: 'object', additionalProperties: false,
             properties: { items: { type: 'array', contains: { type: 'object' }, unevaluatedItems: false } } }, { items: [secret] }],
        'a $ref to an allOf entry' => [closed.call({ '$ref' => '#/allOf/0' }, allOf: [{}]), { receipt: secret }],
        'a $ref to an anyOf entry of true' => [closed.call({ '$ref' => '#/anyOf/0' }, anyOf: [true, { type: 'object' }]),
                                               { receipt: secret }],
        'a $ref to then' => [closed.call({ '$ref' => '#/then' }, if: true, then: {}), { receipt: secret }],
        'a $ref to a dependentSchemas entry' => [closed.call({ '$ref' => '#/dependentSchemas/x' }, dependentSchemas: { x: {} }),
                                                 { receipt: secret }],
        'a $ref into not' => [closed.call({ '$ref' => '#/not/not' }, not: { not: {} }), { receipt: secret }],
        'a $ref into if' => [closed.call({ '$ref' => '#/if' }, if: { type: 'object' }), { receipt: secret }],
        'a $ref into propertyNames' => [closed.call({ '$ref' => '#/$defs/n/propertyNames' },
                                                    '$defs' => { n: { type: 'string', propertyNames: { maxLength: 64 } } }),
                                        { receipt: secret }],
        'an $anchor in an allOf entry' => [closed.call({ '$ref' => '#open' }, allOf: [{ '$anchor' => 'open' }]), { receipt: secret }],
        'a $ref into an unknown keyword' => [closed.call({ '$ref' => '#/x-parts/open' }, 'x-parts' => { open: { type: 'object' } }),
                                             { receipt: secret }],
      }.each do |label, (schema, result)|
        it "is refused with #{label}, so no such result is ever sent" do
          expect { otto.register_mcp_tool('t', ->(_a, _e) { result }, **definition, output_schema: schema) }
            .to raise_error(ArgumentError, /must describe every member of its result/)
          expect(call('tools/call', { 'name' => 't' })[2].to_s).not_to include('s3cr3t')
        end
      end

      # The root takes its members from oneOf or $ref, so Otto closes it with
      # unevaluatedProperties, which counts those members as evaluated.
      {
        'oneOf' => [{ type: 'object', oneOf: [
          { properties: { state: { const: 'queued' }, id: { type: 'string' } }, required: ['state'], additionalProperties: false },
          { properties: { state: { const: 'failed' }, reason: { type: 'string' } }, required: ['state'], additionalProperties: false },
        ] }, { 'state' => 'queued', 'id' => 'op_1' }],
        '$ref' => [{ type: 'object', '$ref' => '#/$defs/out',
                     '$defs' => { out: { type: 'object', properties: { id: { type: 'string' } }, additionalProperties: false } } },
                   { 'id' => 'op_1' }],
      }.each do |label, (schema, result)|
        it "is accepted with a root that takes its members from #{label}, and its results are sent" do
          otto.register_mcp_tool('t', ->(_a, _e) { result }, **definition, output_schema: schema)

          expect(call('tools/call', { 'name' => 't' })[2].dig('result', 'structuredContent')).to eq(result)
        end
      end
    end

    it 'accepts scopes: [] as an explicit statement that any authenticated caller may use the tool' do
      otto.register_mcp_tool('whoami', ->(_a, env) { { subject: env['otto.mcp.auth'].subject } }, **definition,
        output_schema: { type: 'object', properties: { subject: { type: 'string' } } })

      expect(call('tools/call', { 'name' => 'whoami' }, token: 'token-reader')[2].dig('result', 'structuredContent'))
        .to eq('subject' => 'cust_reader')
    end

    it 'requires a resource to state its scopes' do
      expect { otto.register_mcp_resource('docs/a', -> { 'a' }, description: 'A') }.to raise_error(ArgumentError, /must state scopes:/)
    end

    it 'refuses a TOOL route line, which cannot state schemas or scopes' do
      routes = create_test_routes_file('hosted_mcp_tool_routes.txt', ['POST /mcp/echo TOOL echo TestMCPTool.echo'])

      expect { otto.load(routes) }.to raise_error(Otto::RouteDefinitionError, /TOOL route "echo" cannot be loaded on a hosted MCP endpoint/)
    end

    it 'refuses an MCP resource route line' do
      routes = create_test_routes_file('hosted_mcp_resource_routes.txt', ['GET /mcp/users MCP users TestMCPTool.echo'])

      expect { otto.load(routes) }.to raise_error(Otto::RouteDefinitionError, /MCP route "users" cannot be loaded/)
    end

    # Otto freezes its configuration at the first request. Under RSpec that
    # step is skipped, so the example takes it explicitly.
    it 'cannot change once the configuration is frozen' do
      app = Otto.new
      app.enable_mcp!(**hosted_options)
      app.freeze_configuration!

      expect { app.register_mcp_tool('late', ->(_a, _e) {}, **definition) }.to raise_error(FrozenError)
      expect { app.mcp_server.define_tool('late', ->(_a, _e) {}, **definition) }.to raise_error(FrozenError)
      expect { app.mcp_server.protocol.registry.add_tool(Otto::MCP::Tool.new(name: 'late', handler: ->(_a, _e) {}, **definition)) }
        .to raise_error(FrozenError)
      expect(modern_call(app, 'tools/list', {}, token: 'token-reader')[0]).to eq(200)
    end
  end

  describe 'a request that reaches the protocol handler without a verified caller' do
    it 'refuses to serve a request the authentication middleware did not vouch for' do
      env = modern_env('tools/list', {}, token: 'token-reader')
      env['otto.mcp.auth'] = nil
      status, headers, = otto.mcp_server.protocol.handle_request(env)

      expect(status).to eq(401)
      expect(headers['www-authenticate']).to include('resource_metadata=')
    end

    it 'does not accept a context that its own authenticator did not produce on this request' do
      forged   = Otto::MCP::Auth::Context.new(subject: 'cust_forged', scopes: 'handoff:read', audience: resource_uri)
      protocol = otto.mcp_server.protocol

      unvouched = modern_env('tools/list')
      unvouched['otto.mcp.auth'] = forged
      expect(protocol.handle_request(unvouched).first).to eq(401)

      other_endpoint = modern_env('tools/list')
      other_endpoint['otto.mcp.auth']         = forged
      other_endpoint['otto.mcp.auth.voucher'] = build_hosted.mcp_server.protocol.settings.auth
      expect(protocol.handle_request(other_endpoint).first).to eq(401)
    end
  end
end
