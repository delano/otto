# spec/otto/mcp/implied_scopes_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# "Servers **MUST** account for scope hierarchies, where a broader scope
# implies narrower ones, when deciding whether a token is sufficient for an
# operation." (2026-07-28/basic/authorization/index.mdx:424-425)
RSpec.describe 'MCP implied_scopes' do # rubocop:disable RSpec/DescribeClass -- an option, checked at boot and on every call
  include_context 'with rack attack isolation'
  include_context 'with mcp 2026-07-28 requests'

  let(:resource_uri) { 'https://mcp.example.com/mcp' }
  let(:seen_scopes)  { [] }
  # token => the scope it was granted
  let(:tokens) { { 'token-files' => 'files', 'token-files-write' => 'files:write', 'token-files-read' => 'files:read' } }
  let(:authenticator) do
    uri   = resource_uri
    known = tokens
    lambda do |token, _env|
      next nil unless known.key?(token)

      Otto::MCP::Auth::Context.new(subject: 'cust_1', client_id: 'client_a', scopes: known[token], audience: uri,
        issuer: 'https://auth.example.com')
    end
  end

  def build_endpoint(implied_scopes)
    seen = seen_scopes
    create_minimal_otto.tap do |app|
      app.enable_mcp!(protocol_versions: '2026-07-28', http_endpoint: '/mcp', authenticator: authenticator,
        resource_uri: resource_uri, authorization_servers: ['https://auth.example.com'], enable_rate_limiting: false,
        caller_rate_limits: false, implied_scopes: implied_scopes)
      app.register_mcp_tool('read_file', description: 'Read a file.', input_schema: { type: 'object' },
        scopes: ['files:read']) do |_arguments, env|
        seen << env['otto.mcp.auth'].scopes
        'contents'
      end
      app.register_mcp_tool('delete_file', description: 'Delete a file.', input_schema: { type: 'object' },
        scopes: ['files:delete']) { 'deleted' }
    end
  end

  def tool_names(app, token)
    modern_call(app, 'tools/list', {}, token: token)[2].dig('result', 'tools').map { |tool| tool['name'] }
  end

  def call_tool(app, name, token)
    modern_call(app, 'tools/call', { 'name' => name, 'arguments' => {} }, token: token)[0]
  end

  describe 'on every call' do
    let(:app) { build_endpoint('files' => %w[files:read files:write], 'files:write' => 'files:delete') }

    it 'lists and calls a tool that requires a scope the granted one implies' do
      expect(tool_names(app, 'token-files')).to eq(%w[read_file delete_file])
      expect(call_tool(app, 'read_file', 'token-files')).to eq(200)
    end

    it 'follows implication through more than one step' do
      expect(call_tool(app, 'delete_file', 'token-files')).to eq(200)
      expect(call_tool(app, 'delete_file', 'token-files-write')).to eq(200)
    end

    it 'gives a narrower scope nothing broader' do
      expect(tool_names(app, 'token-files-read')).to eq(%w[read_file])
      expect(call_tool(app, 'delete_file', 'token-files-read')).to eq(403)
    end

    it 'shows the handler the granted scopes and the scopes they imply' do
      call_tool(app, 'read_file', 'token-files')

      expect(seen_scopes).to eq([%w[files files:read files:write files:delete]])
    end
  end

  # An authenticator may return a subclass of Context with methods of its
  # own that handlers call.
  it 'keeps the class of the context the authenticator returned' do
    tenant_context = Class.new(Otto::MCP::Auth::Context) { def org_admin? = true }
    uri            = resource_uri
    seen           = []
    app = create_minimal_otto.tap do |built|
      built.enable_mcp!(protocol_versions: '2026-07-28', http_endpoint: '/mcp', enable_rate_limiting: false, caller_rate_limits: false,
        authenticator: lambda { |_token, _env|
          tenant_context.new(subject: 'cust_1', scopes: 'files', audience: uri, issuer: 'https://auth.example.com')
        },
        resource_uri: uri, authorization_servers: ['https://auth.example.com'], implied_scopes: { 'files' => 'files:read' })
      built.register_mcp_tool('read_file', description: 'Read a file.', input_schema: { type: 'object' }, scopes: ['files:read']) do |_a, env|
        seen << [env['otto.mcp.auth'].class, env['otto.mcp.auth'].org_admin?, env['otto.mcp.auth'].scopes]
        'contents'
      end
    end

    expect(call_tool(app, 'read_file', 'token-files')).to eq(200)
    expect(seen).to eq([[tenant_context, true, %w[files files:read]]])
  end

  it 'derives a subclass\'s state from the widened scopes' do
    write_context = Class.new(Otto::MCP::Auth::Context) do
      attr_reader :can_write

      # A Data instance is frozen once Context#initialize returns.
      def initialize(**members)
        granted    = members.fetch(:scopes, [])
        @can_write = (granted.is_a?(String) ? granted.split : granted.to_a).include?('files:write')
        super
      end
    end
    uri  = resource_uri
    seen = []
    app = create_minimal_otto.tap do |built|
      built.enable_mcp!(protocol_versions: '2026-07-28', http_endpoint: '/mcp', enable_rate_limiting: false, caller_rate_limits: false,
        authenticator: lambda { |_token, _env|
          write_context.new(subject: 'cust_1', scopes: 'files', audience: uri, issuer: 'https://auth.example.com')
        },
        resource_uri: uri, authorization_servers: ['https://auth.example.com'], implied_scopes: { 'files' => 'files:write' })
      built.register_mcp_tool('write_file', description: 'Write a file.', input_schema: { type: 'object' }, scopes: ['files:write']) do |_a, env|
        seen << env['otto.mcp.auth'].can_write
        'written'
      end
    end

    expect(call_tool(app, 'write_file', 'token-files')).to eq(200)
    expect(seen).to eq([true])
  end

  # A subclass that takes keywords of its own cannot be built again from
  # Context's members. It gets a copy with its state instead of a 500.
  it 'widens a subclass whose #initialize takes keywords of its own' do
    role_context = Class.new(Otto::MCP::Auth::Context) do
      attr_reader :role, :built

      def initialize(role:, **members)
        @role  = role
        @built = (@built || 0) + 1
        super(**members)
      end
    end
    uri  = resource_uri
    seen = []
    app = create_minimal_otto.tap do |built|
      built.enable_mcp!(protocol_versions: '2026-07-28', http_endpoint: '/mcp', enable_rate_limiting: false, caller_rate_limits: false,
        authenticator: lambda { |_token, _env|
          role_context.new(role: 'admin', subject: 'cust_1', scopes: 'files', audience: uri, issuer: 'https://auth.example.com')
        },
        resource_uri: uri, authorization_servers: ['https://auth.example.com'], implied_scopes: { 'files' => 'files:read' })
      built.register_mcp_tool('read_file', description: 'Read a file.', input_schema: { type: 'object' }, scopes: ['files:read']) do |_a, env|
        context = env['otto.mcp.auth']
        seen << [context.class, context.role, context.built, context.scopes, context.frozen?]
        'contents'
      end
    end

    expect(call_tool(app, 'read_file', 'token-files')).to eq(200)
    expect(seen).to eq([[role_context, 'admin', 1, %w[files files:read], true]])
  end

  it 'leaves exact matching alone without the option' do
    app = create_minimal_otto.tap do |plain|
      plain.enable_mcp!(protocol_versions: '2026-07-28', http_endpoint: '/mcp', authenticator: authenticator,
        enable_rate_limiting: false, caller_rate_limits: false)
      plain.register_mcp_tool('read_file', description: 'Read a file.', input_schema: { type: 'object' },
        scopes: ['files:read']) { 'contents' }
    end

    expect(call_tool(app, 'read_file', 'token-files')).to eq(403)
  end

  describe 'at boot' do
    def enable(implied_scopes, **options)
      create_minimal_otto.enable_mcp!(authenticator: authenticator, enable_rate_limiting: false, caller_rate_limits: false,
        implied_scopes: implied_scopes, **options)
    end

    it 'is closed under implication, and a cycle ends' do
      normalized = Otto::MCP::Options.normalize(authenticator: authenticator, caller_rate_limits: false,
        implied_scopes: { 'a' => 'b', 'b' => %w[c a], 'c' => 'a' })

      expect(normalized[:implied_scopes]).to eq('a' => %w[b c], 'b' => %w[c a], 'c' => %w[a b])
      expect(normalized[:implied_scopes]).to be_frozen
    end

    it 'refuses a value that is not a non-empty Hash' do
      [{}, %w[files files:read], 'files'].each do |value|
        expect { enable(value) }.to raise_error(ArgumentError, /implied_scopes must be a non-empty Hash/)
      end
    end

    it 'refuses a key or value that is not an OAuth scope token' do
      [{ files: 'files:read' }, { 'files' => ['files read'] }, { 'files' => [1] }, { 'two words' => 'x' }].each do |value|
        expect { enable(value) }.to raise_error(ArgumentError, /implied_scopes scopes must be/)
      end
    end

    it 'refuses the option without an authenticator' do
      expect { create_minimal_otto.enable_mcp!(allow_unauthenticated: true, implied_scopes: { 'a' => 'b' }) }
        .to raise_error(ArgumentError, /implied_scopes apply to an authenticator/)
    end
  end
end
