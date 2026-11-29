# spec/otto/mcp/tool_schemas_endpoint_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# Which parts of a tool's schemas Otto reads as schemas, seen through the
# endpoint: a $ref in an embedded schema resource, schema keywords inside
# values, and x-mcp-header in a tool registered positionally.
# spec/otto/mcp/tool_spec.rb covers the same rules on Otto::MCP::Tool.
RSpec.describe 'MCP tool schemas on an endpoint' do # rubocop:disable RSpec/DescribeClass -- end-to-end behaviour of several classes
  include_context 'with rack attack isolation'
  include_context 'with mcp 2026-07-28 requests'

  let(:date) { { type: 'string', pattern: '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' } }
  let(:embedded) do
    { type: 'object', required: ['day'],
      properties: { day: { '$id' => 'https://schemas.example/day.json', '$defs' => { date: date }, '$ref' => '#/$defs/date' } } }
  end
  let(:literal) { { '$ref' => 'daily.json', '$id' => 'https://elsewhere.example/x', '$anchor' => 'here' } }

  def build(**options)
    create_minimal_otto.tap { |app| app.enable_mcp!(http_endpoint: '/mcp', enable_rate_limiting: false, **options) }
  end

  describe 'on an endpoint that is not hosted' do
    let(:otto) { build(allow_unauthenticated: true, protocol_versions: %w[2026-07-28]) }

    it 'checks arguments against a $ref resolved in the embedded resource it is in' do
      otto.register_mcp_tool('schedule', description: 'Schedule.', input_schema: embedded) { |arguments, _env| arguments['day'] }

      expect(modern_call(otto, 'tools/call', { 'name' => 'schedule', 'arguments' => { 'day' => '2026-11-29' } })[2]
        .dig('result', 'content', 0, 'text')).to eq('2026-11-29')
      expect(modern_call(otto, 'tools/call', { 'name' => 'schedule', 'arguments' => { 'day' => 'soon' } })[2]['result'])
        .to include('isError' => true)
    end

    it 'registers and serves a tool with $ref, $id and $anchor keys in const, enum, default and examples' do
      properties = { a: { const: literal }, b: { enum: [literal] }, c: { type: 'object', default: literal },
                     d: { type: 'object', examples: [literal] } }
      otto.register_mcp_tool('report', description: 'Report.', input_schema: { type: 'object', properties: properties },
        output_schema: { type: 'object', properties: properties }) { |arguments, _env| arguments }

      response = modern_call(otto, 'tools/call', { 'name' => 'report', 'arguments' => { 'a' => literal, 'b' => literal } })

      expect(response[0]).to eq(200)
      expect(response[2].dig('result', 'structuredContent')).to eq('a' => literal, 'b' => literal)
    end
  end

  # A positional registration gives a schema that Otto advertises as it is.
  describe 'a tool registered positionally with x-mcp-header' do
    let(:schema) { { type: 'object', properties: { region: { type: 'string', 'x-mcp-header' => 'Region' } } } }

    %w[2026-07-28 2024-11-05].each do |version|
      it "is refused on an endpoint that serves #{version}" do
        registry = build(allow_unauthenticated: true, protocol_versions: [version]).mcp_server.protocol.registry

        expect { registry.register_tool('regional', 'Regional', schema, ->(_a, _e) { 'ok' }) }
          .to raise_error(ArgumentError, 'MCP tool regional input_schema uses x-mcp-header, which Otto does not support')
        expect(registry.list_tools).to be_empty
      end
    end

    it 'is not in a 2026-07-28 tools/list after the refusal' do
      otto = build(allow_unauthenticated: true, protocol_versions: %w[2026-07-28])
      expect { otto.mcp_server.protocol.registry.register_tool('regional', 'Regional', schema, ->(_a, _e) { 'ok' }) }
        .to raise_error(ArgumentError)

      expect(modern_call(otto, 'tools/list')[2].dig('result', 'tools')).to eq([])
    end
  end

  # A hosted output schema keeps the rules of its closure check: a $ref is
  # #, #/$defs/<name> or #/definitions/<name>, and no $id below the root.
  describe 'on a hosted endpoint' do
    let(:resource_uri) { 'https://mcp.example.com/mcp' }
    let(:otto) do
      uri = resource_uri
      authenticator = lambda do |token, _env|
        next unless token == 'token-reader'

        Otto::MCP::Auth::Context.new(subject: 'cust_reader', client_id: 'client_a', scopes: [], audience: uri,
          issuer: 'https://auth.example.com')
      end
      build(hosted: true, protocol_versions: %w[2026-07-28], authenticator: authenticator, resource_uri: resource_uri,
        authorization_servers: ['https://auth.example.com'], request_state_secret: 'request-state-secret-0123456789abcdef',
        rate_limit_counter: MCPTestCounter.new)
    end
    let(:definition) { { description: 'A tool.', input_schema: { type: 'object' }, scopes: [] } }

    it 'refuses an output schema with an embedded resource, though the $ref in it resolves' do
      output = { type: 'object', additionalProperties: false, properties: embedded[:properties] }

      expect { otto.register_mcp_tool('t', ->(_a, _e) {}, **definition, output_schema: output) }
        .to raise_error(ArgumentError, %r{output_schema: #/properties/day has \$id, which only the root may have\. })
      expect(otto.mcp_server.protocol.registry.list_tools).to be_empty
    end

    it 'accepts an output schema with $ref, $id and $anchor keys in const, enum, default and examples' do
      output = { type: 'object', additionalProperties: false,
                 properties: { a: { const: literal }, b: { enum: [literal] },
                               c: { type: 'string', default: literal, examples: [literal] } } }
      otto.register_mcp_tool('t', ->(_a, _e) { { a: literal, c: 'x' } }, **definition, output_schema: output)

      response = modern_call(otto, 'tools/call', { 'name' => 't' }, token: 'token-reader')

      expect(response[0]).to eq(200)
      expect(response[2].dig('result', 'structuredContent')).to eq('a' => literal, 'c' => 'x')
    end
  end
end
