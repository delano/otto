# spec/otto/mcp/registration_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

RSpec.describe Otto::MCP::Registration do
  include_context 'with rack attack isolation'

  let(:otto) do
    create_minimal_otto.tap { |app| app.enable_mcp!(allow_unauthenticated: true, enable_rate_limiting: false) }
  end
  let(:registry)   { otto.mcp_server.protocol.registry }
  let(:definition) { { description: 'Echo the message.', input_schema: { type: 'object', properties: { message: { type: 'string' } } } } }

  describe '#register_mcp_tool' do
    it 'registers a declared tool from a block' do
      tool = otto.register_mcp_tool('echo', **definition) { |arguments, _env| arguments['message'] }

      expect(tool).to be_a(Otto::MCP::Tool).and be_declared
      expect(registry.call_tool('echo', { 'message' => 'hi' }, {})).to eq(content: [{ type: 'text', text: 'hi' }])
    end

    it 'registers a declared tool from a callable or a "Class.method" String' do
      otto.register_mcp_tool('from_lambda', ->(arguments, _env) { arguments['message'] }, **definition)
      otto.register_mcp_tool('from_string', 'TestMCPTool.echo', **definition)

      expect(registry.call_tool('from_lambda', { 'message' => 'a' }, {})[:content].first[:text]).to eq('a')
      expect(registry.call_tool('from_string', { 'message' => 'b' }, {})[:content].first[:text]).to eq('echo:b')
    end

    it 'does not require an output schema or scopes on an endpoint that is not hosted' do
      expect { otto.register_mcp_tool('echo', ->(_a, _e) {}, **definition) }.not_to raise_error
    end

    it 'accepts an output schema with nested places left open on an endpoint that is not hosted' do
      nested = { type: 'object', properties: { meta: { type: 'object' } } }

      expect(otto.register_mcp_tool('echo', ->(_a, _e) {}, **definition, output_schema: nested).output_schema)
        .to include('additionalProperties' => false, 'properties' => { 'meta' => { 'type' => 'object' } })
    end

    it 'refuses a name that is taken, by a declared tool or by a route line' do
      otto.register_mcp_tool('echo', ->(_a, _e) {}, **definition)
      registry.register_tool('legacy', 'Legacy', {}, 'TestMCPTool.echo')

      expect { otto.register_mcp_tool('echo', ->(_a, _e) {}, **definition) }.to raise_error(ArgumentError, /already registered/)
      expect { otto.register_mcp_tool('legacy', ->(_a, _e) {}, **definition) }.to raise_error(ArgumentError, /already registered/)
    end

    it 'refuses an unknown definition keyword' do
      expect { otto.register_mcp_tool('echo', ->(_a, _e) {}, **definition, scope: 'typo') }.to raise_error(ArgumentError, /scope/)
    end

    it 'refuses a missing description or input schema' do
      expect { otto.register_mcp_tool('echo', ->(_a, _e) {}, input_schema: { type: 'object' }) }.to raise_error(ArgumentError, /description/)
      expect { otto.register_mcp_tool('echo', ->(_a, _e) {}, description: 'Echo.') }.to raise_error(ArgumentError, /input_schema/)
    end

    it 'raises when MCP is not enabled' do
      expect { create_minimal_otto.register_mcp_tool('echo', ->(_a, _e) {}, **definition) }
        .to raise_error(ArgumentError, /MCP is not enabled\. Call enable_mcp!/)
    end

    it 'raises when the MCP server exists but its HTTP endpoint was not enabled' do
      app = Otto.new(nil, mcp_stdio: true, mcp_http: false)

      expect { app.register_mcp_tool('echo', ->(_a, _e) {}, **definition) }.to raise_error(ArgumentError, /MCP is not enabled/)
    end

    it 'raises FrozenError once the configuration is frozen' do
      otto.freeze_configuration!

      expect { otto.register_mcp_tool('echo', ->(_a, _e) {}, **definition) }.to raise_error(FrozenError)
    end
  end

  describe '#register_mcp_resource' do
    it 'registers a resource whose handler takes nothing or the env' do
      otto.register_mcp_resource('docs/plain', -> { 'plain' }, description: 'Plain')
      otto.register_mcp_resource('docs/env', description: 'Env', name: 'With env', mime_type: 'text/markdown') { |env| env['PATH_INFO'] }

      expect(registry.list_resources).to eq([
                                              { uri: 'docs/plain', name: 'plain', description: 'Plain', mimeType: 'text/plain' },
                                              { uri: 'docs/env', name: 'With env', description: 'Env', mimeType: 'text/markdown' },
                                            ])
      expect(registry.read_resource('docs/env', { 'PATH_INFO' => '/_mcp' }).dig(:contents, 0, :text)).to eq('/_mcp')
    end

    it 'refuses a missing handler, an unknown keyword, or scopes with no authenticator' do
      expect { otto.register_mcp_resource('docs/a', description: 'A') }.to raise_error(ArgumentError, /handler must respond to #call/)
      expect { otto.register_mcp_resource('docs/a', -> { 'a' }, description: 'A', scope: 'x') }
        .to raise_error(ArgumentError, 'Unknown MCP resource option(s): :scope')
      expect { otto.register_mcp_resource('docs/a', -> { 'a' }, description: 'A', scopes: %w[read]) }
        .to raise_error(ArgumentError, /no authenticator/)
    end

    it 'raises when MCP is not enabled, and FrozenError once the configuration is frozen' do
      expect { create_minimal_otto.register_mcp_resource('docs/a', -> { 'a' }, description: 'A') }
        .to raise_error(ArgumentError, /MCP is not enabled/)

      otto.freeze_configuration!
      expect { otto.register_mcp_resource('docs/a', -> { 'a' }, description: 'A') }.to raise_error(FrozenError)
    end
  end

  describe 'route lines beside declared tools' do
    it 'still load on an endpoint that is not hosted' do
      routes = create_test_routes_file('mixed_mcp_routes.txt', ['POST /mcp/echo TOOL echo TestMCPTool.echo'])
      otto.register_mcp_tool('declared', ->(_a, _e) { 'd' }, **definition)

      otto.load(routes)

      expect(registry.list_tools.map { |tool| tool[:name] }).to eq(%w[declared echo])
    end

    # The router logs and drops most errors from an MCP or TOOL line. A line
    # that would replace a declared tool, and so drop its schemas and scopes,
    # stops the boot instead.
    it 'stop the boot when a TOOL line names a declared tool' do
      routes = create_test_routes_file('clashing_mcp_tool_routes.txt', ['POST /mcp/echo TOOL declared TestMCPTool.echo'])
      otto.register_mcp_tool('declared', ->(_a, _e) { 'd' }, **definition)

      expect { otto.load(routes) }.to raise_error(Otto::RouteDefinitionError, 'MCP tool declared is declared and cannot be replaced')
      expect(registry.call_tool('declared', {}, {})).to eq(content: [{ type: 'text', text: 'd' }])
    end
  end

  describe 'replacing a resource' do
    let(:otto) do
      create_minimal_otto.tap do |app|
        app.enable_mcp!(enable_rate_limiting: false, authenticator: ->(_token, _env) {})
      end
    end

    before { otto.register_mcp_resource('docs/private', -> { 'closed' }, description: 'Private', scopes: %w[read]) }

    it 'is refused by register_mcp_resource, with or without scopes' do
      expect { otto.register_mcp_resource('docs/private', -> { 'open' }, description: 'Private') }
        .to raise_error(ArgumentError, 'MCP resource docs/private is already registered')
      expect { otto.register_mcp_resource('docs/private', -> { 'open' }, description: 'Private', scopes: %w[read]) }
        .to raise_error(ArgumentError, 'MCP resource docs/private is already registered')
    end

    it 'stops the boot when an MCP line names a resource that requires scopes' do
      routes = create_test_routes_file('clashing_mcp_resource_routes.txt', ['GET /mcp/x MCP docs/private TestMCPTool.echo'])

      expect { otto.load(routes) }
        .to raise_error(Otto::RouteDefinitionError, 'MCP resource docs/private requires scopes and cannot be replaced')
      expect { registry.read_resource('docs/private') }.to raise_error(Otto::MCP::InsufficientScopeError)
    end
  end

  # The same checks, end to end through the endpoint: what a 2024-11-05
  # client sees.
  describe 'a declared tool called through the endpoint' do
    let(:otto) do
      create_minimal_otto.tap do |app|
        app.enable_mcp!(protocol_versions: '2024-11-05', allow_unauthenticated: true, enable_rate_limiting: false)
      end
    end
    let(:log) { StringIO.new }
    let(:status_schema) do
      { type: 'object', properties: { state: { type: 'string' } }, required: ['state'], additionalProperties: false }
    end
    let(:invocations) { [] }

    around do |example|
      previous    = Otto.logger
      Otto.logger = Logger.new(log)
      example.run
    ensure
      Otto.logger = previous
    end

    before do
      calls = invocations
      otto.register_mcp_tool('status', description: 'Report where a handoff stands.', output_schema: status_schema,
        input_schema: { type: 'object', properties: { operation_id: { type: 'string' } }, required: ['operation_id'] }) do |arguments, _env|
        calls << arguments
        raise Otto::MCP::ToolError, 'That handoff has expired.' if arguments['operation_id'] == 'op_expired'

        arguments['operation_id'] == 'op_leaky' ? { state: 'queued', reveal_key: 'k3y-value' } : { state: 'queued' }
      end
    end

    def post(method_name, params = {})
      body = JSON.generate({ jsonrpc: '2.0', id: 1, method: method_name, params: params })
      status, _headers, response = otto.call(Rack::MockRequest.env_for('/_mcp', method: 'POST', input: body,
        'CONTENT_TYPE' => 'application/json'))
      [status, JSON.parse(response.to_a.join)]
    end

    it 'lists the tool with both schemas' do
      tool = post('tools/list')[1].dig('result', 'tools').first

      expect(tool).to include('name' => 'status', 'outputSchema' => a_hash_including('required' => ['state']))
      expect(tool.dig('inputSchema', 'additionalProperties')).to be(false)
    end

    # 2024-11-05 lists invalid arguments among the protocol errors.
    it 'answers arguments that do not conform with -32602 and the violations, without running the handler' do
      status, body = post('tools/call', 'name' => 'status', 'arguments' => { 'secret' => 'hunter2' })

      expect(status).to eq(400)
      expect(body).to match('jsonrpc' => '2.0', 'id' => 1, 'error' => {
                              'code' => -32_602, 'message' => 'Invalid params',
                              'data' => contain_exactly('object at root is missing required properties: operation_id',
                                'object property at `/secret` is a disallowed additional property')
                            })
      expect(body.to_json).not_to include('hunter2')
      expect(invocations).to be_empty
    end

    it 'returns a conforming value as structured content and its JSON text' do
      status, body = post('tools/call', 'name' => 'status', 'arguments' => { 'operation_id' => 'op_1' })

      expect(status).to eq(200)
      expect(body['result']).to eq('content' => [{ 'type' => 'text', 'text' => '{"state":"queued"}' }],
        'structuredContent' => { 'state' => 'queued' })
    end

    it 'withholds a value that does not conform, and logs the rule without the value' do
      status, body = post('tools/call', 'name' => 'status', 'arguments' => { 'operation_id' => 'op_leaky' })

      expect(status).to eq(500)
      expect(body['error']).to eq('code' => -32_603, 'message' => 'Internal error', 'data' => 'Tool execution failed')
      expect(log.string).to include('MCP tool call failed', 'tool_output_invalid', '/additionalProperties')
      expect(body.to_json + log.string).not_to include('k3y-value')
    end

    it 'returns the message of a ToolError as a tool error' do
      _status, body = post('tools/call', 'name' => 'status', 'arguments' => { 'operation_id' => 'op_expired' })

      expect(body['result']).to eq('content' => [{ 'type' => 'text', 'text' => 'That handoff has expired.' }], 'isError' => true)
    end
  end
end
