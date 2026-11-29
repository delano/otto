# spec/otto/mcp/schema_validation_middleware_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

RSpec.describe Otto::MCP::SchemaValidationMiddleware do
  let(:app) { ->(_env) { [200, { 'content-type' => 'text/plain' }, ['OK']] } }

  # Missing "id", and a bad jsonrpc version: rejected by the MCP request schema.
  let(:invalid_body) { JSON.generate({ jsonrpc: '1.0', method: 'tools/list' }) }

  before do
    Otto::MCP::Validator.ensure_available!
  rescue Otto::OptionalDependencyError => e
    skip e.message
  end

  def post(path, endpoint:, body: invalid_body, protocol_versions: %w[2024-11-05])
    env = Rack::MockRequest.env_for(path, method: 'POST', input: body, 'CONTENT_TYPE' => 'application/json')
    env['otto.mcp_http_endpoint'] = endpoint
    described_class.new(app, protocol_versions: protocol_versions).call(env)
  end

  it 'rejects an invalid request on the endpoint' do
    status, headers, body = post('/a', endpoint: '/a')

    expect(status).to eq(400)
    expect(headers['content-type']).to eq('application/json')
    expect(JSON.parse(body.join).dig('error', 'message')).to eq('Invalid Request')
  end

  # A batch or a bare value is valid JSON with no id to echo. Looking for one
  # used to raise, and the endpoint answered 500.
  ['[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]', '7', '"tools/list"', 'null'].each do |payload|
    it "rejects the non-object body #{payload[0, 12]} with 400" do
      status, _headers, body = post('/a', endpoint: '/a', body: payload)

      expect(status).to eq(400)
      expect(JSON.parse(body.join)).to include('id' => nil, 'error' => include('code' => -32_600))
    end
  end

  # The error returns only a String or an Integer id, as the 2026-07-28
  # dispatcher does. Any other id is unknown, and an unknown id is left out
  # for a request served under 2026-07-28 and null for any other. An
  # endpoint that serves both is covered in request_revision_spec.rb.
  describe 'the id of the error, end to end' do
    def validation_error(versions, id)
      otto = create_minimal_otto
      otto.enable_mcp!(http_endpoint: '/mcp', protocol_versions: versions, allow_unauthenticated: true,
        enable_rate_limiting: false, enable_validation: true)
      # An extra member fails the envelope schema, which has
      # additionalProperties: false.
      body = JSON.generate({ jsonrpc: '2.0', id: id, method: 'tools/list', params: {}, extra: 1 })
      env  = Rack::MockRequest.env_for('/mcp', method: 'POST', input: body, 'CONTENT_TYPE' => 'application/json')
      env['HTTP_MCP_PROTOCOL_VERSION'] = versions.first
      env['HTTP_MCP_METHOD']           = 'tools/list'
      status, _headers, response = otto.call(env)

      expect(status).to eq(400)
      JSON.parse(response.to_a.join)
    end

    unknown = { 'a Boolean' => true, 'false' => false, 'a Float' => 1.5, 'an Array' => [1], 'a Hash' => { 'a' => 1 }, 'null' => nil }

    unknown.each do |label, id|
      it "leaves out #{label} id under 2026-07-28" do
        expect(validation_error(%w[2026-07-28], id)).not_to have_key('id')
      end

      it "answers #{label} id with a null id under 2024-11-05" do
        expect(validation_error(%w[2024-11-05], id)).to include('id' => nil, 'error' => include('code' => -32_600))
      end
    end

    it 'returns a String or an Integer id under either revision' do
      [%w[2026-07-28], %w[2024-11-05]].each do |versions|
        expect(validation_error(versions, 'req-1')).to include('id' => 'req-1')
        expect(validation_error(versions, 7)).to include('id' => 7)
      end
    end
  end

  # The router dispatches the endpoint by exact literal match; a prefix match
  # here parsed and rejected bodies posted to /admin beside an endpoint at /a.
  it 'leaves a sibling path that shares the endpoint prefix alone' do
    expect(post('/admin', endpoint: '/a').first).to eq(200)
    expect(post('/a/b', endpoint: '/a').first).to eq(200)
  end

  it 'validates only the root when the endpoint is the root' do
    expect(post('/anything', endpoint: '/').first).to eq(200)
    expect(post('/', endpoint: '/').first).to eq(400)
  end

  it 'validates the trailing-slash form the router dispatches to the endpoint' do
    expect(post('/a/', endpoint: '/a').first).to eq(400)
  end
end
