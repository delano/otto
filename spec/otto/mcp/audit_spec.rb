# spec/otto/mcp/audit_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# The audit line Otto writes for every tools/call and resources/read, and the
# audit: callable that receives the same entry.
RSpec.describe Otto::MCP::Audit do
  include_context 'with rack attack isolation'
  include_context 'with mcp 2026-07-28 requests'

  let(:resource_uri) { 'https://mcp.example.com/mcp' }
  let(:log)          { StringIO.new }
  let(:entries)      { [] }
  let(:url_capable)  { { 'elicitation' => { 'url' => {} } } }
  # The only keys an entry has.
  let(:entry_keys) { %i[method path ip country user_agent tool resource outcome duration subject client_id tenant issuer] }
  let(:authenticator) do
    known = token
    uri   = resource_uri
    lambda do |presented, _env|
      next nil unless presented == known

      Otto::MCP::Auth::Context.new(subject: 'cust_1', client_id: 'client_a', tenant: 'org_1', scopes: 'docs:read',
        audience: uri, issuer: 'https://auth.example.com')
    end
  end

  # Values that must never reach the audit line or the audit Hash.
  def token = 'token-6f1d2c9e'
  def argument_value = 'argument-7c4e'
  def result_value = 'result-2b9a'
  def state_value = 'state-5d3f'
  def input_url = 'https://example.com/handoffs/url-8e2c'
  def input_message = 'message-4a7b'
  def error_message = 'tool-error-9f1c'
  def secrets = [token, argument_value, result_value, state_value, 'url-8e2c', input_message, error_message]

  around do |example|
    previous    = Otto.logger
    Otto.logger = Logger.new(log)
    example.run
  ensure
    Otto.logger = previous
  end

  def build_endpoint(protocol_versions: '2026-07-28', **options)
    collected = entries
    create_minimal_otto.tap do |app|
      app.enable_mcp!(protocol_versions: protocol_versions, http_endpoint: '/mcp', authenticator: authenticator,
        enable_rate_limiting: false, caller_rate_limits: false, request_state_secret: 'request-state-secret-0123456789abcdef',
        audit: ->(entry) { collected << entry }, **options)
      register_tools(app)
    end
  end

  def register_tools(app)
    result = result_value
    app.register_mcp_tool('echo', description: 'Echo.', input_schema: { type: 'object', properties: { text: { type: 'string' } } },
      output_schema: { type: 'object', properties: { text: { type: 'string' } }, additionalProperties: false }) do |arguments, _env|
      { text: "#{arguments['text']} #{result}" }
    end
    app.register_mcp_tool('fail', description: 'Fail.', input_schema: { type: 'object' }) { raise error_message }
    app.register_mcp_tool('refuse', description: 'Refuse.', input_schema: { type: 'object' }) { raise Otto::MCP::ToolError, error_message }
    app.register_mcp_tool('admin', description: 'Admin.', input_schema: { type: 'object' }, scopes: ['admin']) { {} }
    app.register_mcp_tool('ask', description: 'Ask.', input_schema: { type: 'object' }) do |_arguments, env|
      next { done: env['otto.mcp.call'].state['op'] } if env['otto.mcp.call'].retry?

      Otto::MCP::InputRequired.url('k', url: input_url, message: input_message, state: { 'op' => state_value })
    end
    app.register_mcp_resource('docs/a', description: 'A doc.', scopes: ['docs:read']) { result_value }
  end

  def call_tool(app, name, arguments = {}, **)
    modern_call(app, 'tools/call', { 'name' => name, 'arguments' => arguments }, token: token, **)
  end

  def audit_lines
    log.string.lines.grep(/MCP call --/)
  end

  describe 'one entry per call' do
    let(:app) { build_endpoint }

    it 'names the tool, the outcome, the duration and the verified caller' do
      call_tool(app, 'echo', { 'text' => 'hi' })

      expect(entries.size).to eq(1)
      expect(entries.first).to include(method: 'POST', path: '/mcp', tool: 'echo', outcome: 'ok', subject: 'cust_1',
        client_id: 'client_a', tenant: 'org_1', issuer: 'https://auth.example.com')
      expect(entries.first[:duration]).to be_a(Integer).and(be >= 0)
      expect(audit_lines.size).to eq(1)
      expect(audit_lines.first).to include('INFO', entries.first.inspect)
    end

    it 'is frozen, and the same entry the log line has' do
      call_tool(app, 'echo')

      expect(entries.first).to be_frozen
      expect(audit_lines.first).to include(entries.first.inspect)
    end

    it 'names a resource that was read' do
      modern_call(app, 'resources/read', { 'uri' => 'docs/a' }, token: token)

      expect(entries.map { |entry| entry.slice(:resource, :outcome) }).to eq([{ resource: 'docs/a', outcome: 'ok' }])
    end

    it 'is not written for a list or for discovery' do
      modern_call(app, 'tools/list', {}, token: token)
      modern_call(app, 'resources/list', {}, token: token)
      modern_call(app, 'server/discover', {}, token: token)

      expect(entries).to be_empty
      expect(audit_lines).to be_empty
    end

    # A resource URI or tool name that is not registered is whatever the
    # client sent, such as a secret link the model was given.
    it 'writes a placeholder for a tool or resource that is not registered' do
      reveal  = 'https://secrets.example/secret/3x7k9q2m1v8b4n6c'
      receipt = 'receipt-key-9f8e7d6c5b4a'

      modern_call(app, 'resources/read', { 'uri' => reveal }, token: token)
      call_tool(app, receipt)
      call_tool(app, 7)

      expected = [
        { resource: '[unregistered]', outcome: 'invalid_request' },
        { tool: '[unregistered]', outcome: 'invalid_request' },
        { tool: '[unregistered]', outcome: 'invalid_request' },
      ]
      expect(entries.map { |entry| entry.slice(:tool, :resource, :outcome) }).to eq(expected)
      expect(log.string).not_to include(reveal, receipt)
      expect(described_class::UNREGISTERED).to eq('[unregistered]')
    end
  end

  describe 'the outcome' do
    let(:app) { build_endpoint }

    {
      'ok' => -> { call_tool(app, 'echo') },
      'tool_error' => -> { call_tool(app, 'refuse') },
      'invalid_arguments' => -> { call_tool(app, 'echo', { 'text' => 1 }) },
      'input_required' => -> { call_tool(app, 'ask', capabilities: url_capable) },
      'refused_scope' => -> { call_tool(app, 'admin') },
      'invalid_request' => -> { call_tool(app, 'missing') },
      'failed' => -> { call_tool(app, 'fail') },
    }.each do |outcome, make_call|
      it "is #{outcome} when the call ends that way" do
        instance_exec(&make_call)

        expect(entries.map { |entry| entry[:outcome] }).to eq([outcome])
      end
    end

    it 'is input_required when the client cannot open the URL the handler asked for' do
      expect(call_tool(app, 'ask')[0]).to eq(400)

      expect(entries.map { |entry| entry[:outcome] }).to eq(['input_required'])
    end

    it 'is invalid_request for a requestState that was not issued for the call' do
      modern_call(app, 'tools/call', { 'name' => 'ask', 'arguments' => {}, 'requestState' => 'v1.forged' }, token: token)

      expect(entries.map { |entry| entry[:outcome] }).to eq(['invalid_request'])
    end

    it 'is one of OUTCOMES' do
      expect(described_class::OUTCOMES).to eq(%w[ok tool_error invalid_arguments input_required refused_scope forbidden invalid_request failed])
    end
  end

  describe 'under 2024-11-05' do
    let(:app) { build_endpoint(protocol_versions: '2024-11-05') }

    def legacy(method_name, params)
      env = Rack::MockRequest.env_for('/mcp', method: 'POST', 'CONTENT_TYPE' => 'application/json', 'HTTP_AUTHORIZATION' => "Bearer #{token}",
                                              input: JSON.generate({ jsonrpc: '2.0', id: 1, method: method_name, params: params }))
      app.call(env)
    end

    it 'is written the same way' do
      legacy('tools/call', { name: 'echo', arguments: { text: argument_value } })
      legacy('tools/call', { name: 'missing' })
      legacy('resources/read', { uri: "secret://#{argument_value}" })
      legacy('tools/call', { name: 'admin' })
      legacy('resources/read', { uri: 'docs/a' })
      legacy('tools/call', { name: 'ask' })

      expected = [
        { tool: 'echo', outcome: 'ok' },
        { tool: '[unregistered]', outcome: 'invalid_request' },
        { resource: '[unregistered]', outcome: 'invalid_request' },
        { tool: 'admin', outcome: 'refused_scope' },
        { resource: 'docs/a', outcome: 'ok' },
        { tool: 'ask', outcome: 'input_required' },
      ]
      expect(entries.map { |entry| entry.slice(:tool, :resource, :outcome) }).to eq(expected)
      expect(log.string).not_to include(argument_value, result_value)
    end
  end

  describe 'what an entry never contains' do
    it 'leaves out arguments, results, request state, input request URLs and messages, and the token itself' do
      app = build_endpoint

      call_tool(app, 'echo', { 'text' => argument_value }, headers: { 'HTTP_X_MCP_TOKEN' => token })
      call_tool(app, 'echo', { 'text' => 7, argument_value => argument_value })
      call_tool(app, 'refuse')
      call_tool(app, 'fail')
      state = call_tool(app, 'ask', {}, capabilities: url_capable)[2].dig('result', 'requestState')
      retried = modern_call(app, 'tools/call', { 'name' => 'ask', 'arguments' => {}, 'requestState' => state,
                                                 'inputResponses' => { 'k' => { 'action' => 'accept', 'content' => { 'v' => argument_value } } } },
        token: token, capabilities: url_capable)
      modern_call(app, 'resources/read', { 'uri' => 'docs/a' }, token: token)

      expect(retried[2].to_s).to include(state_value) # the handler saw the state
      expect(entries.map { |entry| entry[:outcome] }).to eq(%w[ok invalid_arguments tool_error failed input_required ok ok])
      expect(entries.map(&:keys).flatten.uniq - entry_keys).to be_empty
      everything = entries.map(&:inspect).join + audit_lines.join
      (secrets + [state]).each { |secret| expect(everything).not_to include(secret) }
    end
  end

  describe 'the audit: callable' do
    it 'does not change the response when it raises, and only its class is logged' do
      failing = ->(_entry) { raise ArgumentError, "callable-#{argument_value}" }
      app     = build_endpoint(audit: failing)

      status, _headers, body = call_tool(app, 'echo', { 'text' => 'hi' })

      expect(status).to eq(200)
      expect(body.dig('result', 'structuredContent')).to eq('text' => "hi #{result_value}")
      expect(log.string).to include('MCP audit callable failed', 'ArgumentError')
      expect(log.string).not_to include("callable-#{argument_value}")
    end

    it 'is given the same entry as the line, with the placeholder for an unregistered name' do
      app = build_endpoint
      modern_call(app, 'resources/read', { 'uri' => "https://secrets.example/#{argument_value}" }, token: token)

      expect(entries.first).to include(resource: '[unregistered]')
      expect(audit_lines.first).to include(entries.first.inspect)
      expect(entries.first.inspect).not_to include(argument_value)
    end

    it 'is optional: the line is written without one' do
      app = create_minimal_otto
      app.enable_mcp!(protocol_versions: '2026-07-28', http_endpoint: '/mcp', authenticator: authenticator,
        enable_rate_limiting: false, caller_rate_limits: false)
      register_tools(app)

      call_tool(app, 'echo')

      expect(audit_lines.size).to eq(1)
    end

    it 'must respond to #call' do
      expect { build_endpoint(audit: 'AuditLog') }.to raise_error(ArgumentError, /audit must respond to #call\(entry\)/)
    end
  end

  it 'is written on an endpoint with static tokens, with no caller' do
    collected = entries
    app       = create_minimal_otto
    app.enable_mcp!(protocol_versions: '2026-07-28', http_endpoint: '/mcp', auth_tokens: [token], enable_rate_limiting: false,
      audit: ->(entry) { collected << entry })
    app.register_mcp_tool('echo', description: 'Echo.', input_schema: { type: 'object' }) { 'x' }

    call_tool(app, 'echo')

    expect(audit_lines.size).to eq(1)
    expect(entries.first).to include(tool: 'echo', outcome: 'ok', subject: nil, client_id: nil, tenant: nil, issuer: nil)
    expect(audit_lines.first).not_to include(token)
  end
end
