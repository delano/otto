# spec/otto/mcp/invalid_arguments_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# Arguments that fail a declared tool's input schema. The 2024-11-05 text
# lists "Invalid arguments" under "**Protocol Errors**"
# (docs/specification/2024-11-05/server/tools.mdx:231-233), and Otto reads
# such arguments as that, so that revision answers them with -32602. The
# 2026-07-28 text lists "Input validation errors" under "**Tool Execution
# Errors**" (docs/specification/2026-07-28/server/tools.mdx:765-767), so
# that revision answers them with a tool result.
RSpec.describe 'MCP tool arguments that fail the input schema' do # rubocop:disable RSpec/DescribeClass -- end-to-end behaviour of several classes
  include_context 'with rack attack isolation'
  include_context 'with mcp 2026-07-28 requests'

  let(:ran)     { [] }
  let(:audited) { [] }
  let(:schema)  { { type: 'object', properties: { n: { type: 'integer' } }, required: ['n'], additionalProperties: false } }
  let(:invalid) do
    {
      'a missing member' => [{}, ['object at root is missing required properties: n']],
      'a member of the wrong type' => [{ 'n' => 'x' }, ['value at `/n` is not an integer']],
      'a member the schema does not name' => [{ 'n' => 1, 'z' => 2 }, ['object property at `/z` is a disallowed additional property']],
    }
  end

  around do |example|
    previous    = Otto.logger
    Otto.logger = Logger.new(StringIO.new)
    example.run
  ensure
    Otto.logger = previous
  end

  def build(versions, validation)
    calls   = ran
    entries = audited
    create_minimal_otto.tap do |app|
      app.enable_mcp!(http_endpoint: '/mcp', protocol_versions: versions, allow_unauthenticated: true,
        enable_rate_limiting: false, enable_validation: validation, audit: ->(entry) { entries << entry })
      app.register_mcp_tool('t', description: 'Count.', input_schema: schema) do |arguments, _env|
        calls << arguments
        'ran'
      end
    end
  end

  def legacy_call(app, arguments)
    body = JSON.generate({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 't', arguments: arguments } })
    status, _headers, response = app.call(Rack::MockRequest.env_for('/mcp', method: 'POST', input: body,
      'CONTENT_TYPE' => 'application/json'))
    [status, JSON.parse(response.to_a.join)]
  end

  [true, false].each do |validation|
    context "with 2024-11-05 and enable_validation: #{validation}" do
      let(:app) { build(%w[2024-11-05], validation) }

      it 'answers each with 400 and -32602, the violations as data, and runs no handler' do
        invalid.each_value do |arguments, violations|
          status, body = legacy_call(app, arguments)

          expect(status).to eq(400)
          expect(body).to eq('jsonrpc' => '2.0', 'id' => 1,
            'error' => { 'code' => -32_602, 'message' => 'Invalid params', 'data' => violations })
        end
        expect(ran).to be_empty
        expect(audited.map { |entry| entry[:outcome] }).to all(eq('invalid_arguments'))
        expect(audited.size).to eq(invalid.size)
      end

      it 'runs the handler for arguments that conform' do
        status, body = legacy_call(app, { 'n' => 1 })

        expect(status).to eq(200)
        expect(body['result']).to eq('content' => [{ 'type' => 'text', 'text' => 'ran' }])
        expect(ran).to eq([{ 'n' => 1 }])
      end
    end

    context "with 2026-07-28 and enable_validation: #{validation}" do
      let(:app) { build(%w[2026-07-28], validation) }

      it 'answers each with a tool result with isError: true, and runs no handler' do
        invalid.each_value do |arguments, violations|
          status, _headers, body = modern_call(app, 'tools/call', { 'name' => 't', 'arguments' => arguments })

          expect(status).to eq(200)
          expect(body['result']).to include('isError' => true,
            'content' => [{ 'type' => 'text', 'text' => "Invalid arguments for tool t: #{violations.join('; ')}" }])
        end
        expect(ran).to be_empty
        expect(audited.map { |entry| entry[:outcome] }).to all(eq('invalid_arguments'))
        expect(audited.size).to eq(invalid.size)
      end
    end
  end

  it 'goes by the revision each request is served under on an endpoint that serves both' do
    app = build(%w[2026-07-28 2024-11-05], true)

    expect(legacy_call(app, {})[1].dig('error', 'code')).to eq(-32_602)
    expect(modern_call(app, 'tools/call', { 'name' => 't', 'arguments' => {} })[2]['result']).to include('isError' => true)
    expect(ran).to be_empty
  end

  it 'leaves the values out of the data, and cuts each violation' do
    long = 'k' * 400
    app  = build(%w[2024-11-05], false)
    data = legacy_call(app, { 'n' => 's3cr3t', long => 1 })[1].dig('error', 'data')

    expect(data.size).to eq(2)
    expect(data.map(&:length).max).to eq(Otto::MCP::Registry::MAX_VIOLATION_CHARS)
    expect(data.join).not_to include('s3cr3t', long)
  end

  it 'leaves Registry#call_tool answering with a tool result' do
    app = build(%w[2024-11-05], false)

    expect(app.mcp_server.protocol.registry.call_tool('t', {}, nil)).to include(isError: true)
  end
end
