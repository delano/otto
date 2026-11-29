# spec/otto/mcp/non_object_members_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# A params or arguments member that is given must be an object, under both
# revisions and whether or not the validation middleware runs. Only an
# omitted member stands for an empty object. null and false are given.
RSpec.describe 'MCP params and arguments that are not objects' do # rubocop:disable RSpec/DescribeClass -- end-to-end behaviour of the protocol handlers
  include_context 'with rack attack isolation'

  let(:ran) { [] }

  def build(version, validation)
    calls = ran
    create_minimal_otto.tap do |app|
      app.enable_mcp!(http_endpoint: '/mcp', allow_unauthenticated: true, enable_rate_limiting: false,
        enable_validation: validation, protocol_versions: [version])
      app.register_mcp_tool('declared', description: 'Takes no required argument.', input_schema: { type: 'object' }) do |arguments, _env|
        calls << arguments
        'ran'
      end
      app.mcp_server.protocol.registry.register_tool('positional', 'Positional', { type: 'object' }, lambda { |arguments, _env|
        calls << arguments
        'ran'
      })
    end
  end

  # @param params [Hash, Object] the params member; :omit leaves it out
  def post(app, version, method_name, params)
    payload = { 'jsonrpc' => '2.0', 'id' => 7, 'method' => method_name }
    payload['params'] = params unless params == :omit
    env = Rack::MockRequest.env_for('/mcp', method: 'POST', 'CONTENT_TYPE' => 'application/json', input: JSON.generate(payload))
    if version == '2026-07-28'
      env['HTTP_MCP_PROTOCOL_VERSION'] = version
      env['HTTP_MCP_METHOD']           = method_name
      env['HTTP_MCP_NAME']             = params['name'] if params.is_a?(Hash) && params['name']
    end
    status, _headers, body = app.call(env)
    [status, JSON.parse(body.to_a.join)]
  end

  def tool_params(version, name, arguments)
    params = { 'name' => name }
    params['arguments'] = arguments unless arguments == :omit
    return params unless version == '2026-07-28'

    params.merge('_meta' => { 'io.modelcontextprotocol/protocolVersion' => version,
                              'io.modelcontextprotocol/clientCapabilities' => {} })
  end

  tools          = %w[declared positional]
  bad_arguments  = { 'false' => false, 'null' => nil, 'an Array' => [], 'a String' => 'x' }
  bad_params     = bad_arguments.merge('a number' => 1)
  settings       = %w[2024-11-05 2026-07-28].product([true, false])

  settings.each do |version, validation|
    context "with #{version} and enable_validation: #{validation}" do
      let(:app) { build(version, validation) }

      tools.each do |tool|
        it "runs the #{tool} tool with an empty object when arguments is omitted" do
          status, body = post(app, version, 'tools/call', tool_params(version, tool, :omit))

          expect(status).to eq(200)
          expect(body.dig('result', 'content', 0, 'text')).to eq('ran')
          expect(ran).to eq([{}])
        end

        bad_arguments.each do |label, arguments|
          it "answers arguments of #{label} for the #{tool} tool with -32602, without running it" do
            status, body = post(app, version, 'tools/call', tool_params(version, tool, arguments))

            expect(status).to eq(400)
            expect(body).to eq('jsonrpc' => '2.0', 'id' => 7,
              'error' => { 'code' => -32_602, 'message' => 'Invalid params', 'data' => 'arguments must be an object' })
            expect(ran).to be_empty
          end
        end
      end

      # The validation middleware refuses these first, with -32600, before
      # either handler reads the body.
      bad_params.each do |label, params|
        it "answers params of #{label} with #{validation ? -32_600 : -32_602}" do
          status, body = post(app, version, 'tools/list', params)
          error        = validation ? { 'code' => -32_600, 'message' => 'Invalid Request' } : { 'code' => -32_602, 'message' => 'Invalid params' }

          expect(status).to eq(400)
          expect(body).not_to have_key('result')
          expect(body['id']).to eq(7)
          expect(body['error']).to include(error)
        end
      end
    end
  end

  it 'still serves a 2024-11-05 request that leaves params out' do
    status, body = post(build('2024-11-05', false), '2024-11-05', 'tools/list', :omit)

    expect(status).to eq(200)
    expect(body.dig('result', 'tools').map { |tool| tool['name'] }).to eq(%w[declared positional])
  end
end
