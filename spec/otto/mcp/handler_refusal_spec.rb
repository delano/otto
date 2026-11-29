# spec/otto/mcp/handler_refusal_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# A tool or resource handler that refuses the caller with
# Otto::Security::AuthorizationError, as a route handler does in Otto's
# two-layer authorization, gets the 403 that error has elsewhere in Otto.
RSpec.describe 'an MCP handler that raises Otto::ForbiddenError' do # rubocop:disable RSpec/DescribeClass -- behaviour of both protocol handlers
  include_context 'with rack attack isolation'
  include_context 'with mcp 2026-07-28 requests'

  let(:resource_uri) { 'https://mcp.example.com/mcp' }
  let(:log)          { StringIO.new }
  let(:entries)      { [] }
  let(:authenticator) do
    uri = resource_uri
    lambda do |token, _env|
      next nil unless token == 'token-a'

      Otto::MCP::Auth::Context.new(subject: 'cust_1', client_id: 'client_a', audience: uri, issuer: 'https://auth.example.com')
    end
  end

  around do |example|
    previous    = Otto.logger
    Otto.logger = Logger.new(log)
    example.run
  ensure
    Otto.logger = previous
  end

  def build_endpoint(protocol_versions)
    collected = entries
    create_minimal_otto.tap do |app|
      app.enable_mcp!(protocol_versions: protocol_versions, http_endpoint: '/mcp', authenticator: authenticator,
        resource_uri: resource_uri, authorization_servers: ['https://auth.example.com'], enable_rate_limiting: false,
        caller_rate_limits: false, request_state_secret: 'request-state-secret-0123456789abcdef',
        audit: ->(entry) { collected << entry })
      app.register_mcp_tool('delete_post', description: 'Delete a post.', input_schema: { type: 'object' }) do
        raise Otto::Security::AuthorizationError.new("Cannot delete another user's post", resource: 'Post', action: 'delete')
      end
      app.register_mcp_resource('posts/1', description: 'A post.') { raise Otto::ForbiddenError, 'Not your post' }
    end
  end

  def legacy_call(app, method_name, params)
    body = JSON.generate({ jsonrpc: '2.0', id: 1, method: method_name, params: params })
    env  = Rack::MockRequest.env_for('/mcp', method: 'POST', input: body, 'CONTENT_TYPE' => 'application/json',
      'HTTP_AUTHORIZATION' => 'Bearer token-a')
    status, headers, response = app.call(env)
    [status, headers, JSON.parse(response.to_a.join)]
  end

  {
    '2026-07-28' => ->(app, method_name, params) { modern_call(app, method_name, params, token: 'token-a') },
    '2024-11-05' => ->(app, method_name, params) { legacy_call(app, method_name, params) },
  }.each do |version, send_call|
    context "with #{version}" do
      let(:app) { build_endpoint(version) }

      it 'answers a tool that refuses the caller with 403 and the error message' do
        status, headers, body = instance_exec(app, 'tools/call', { 'name' => 'delete_post', 'arguments' => {} }, &send_call)

        expect(status).to eq(403)
        expect(headers).not_to have_key('www-authenticate')
        expect(body['error']).to eq('code' => 403, 'message' => 'Forbidden', 'data' => "Cannot delete another user's post")
        expect(body['id']).to eq(1)
      end

      it 'answers a resource that refuses the caller with 403' do
        status, _headers, body = instance_exec(app, 'resources/read', { 'uri' => 'posts/1' }, &send_call)

        expect(status).to eq(403)
        expect(body['error']).to eq('code' => 403, 'message' => 'Forbidden', 'data' => 'Not your post')
      end

      it 'records the outcome forbidden' do
        instance_exec(app, 'tools/call', { 'name' => 'delete_post', 'arguments' => {} }, &send_call)
        instance_exec(app, 'resources/read', { 'uri' => 'posts/1' }, &send_call)

        expect(entries.map { |entry| entry.slice(:tool, :resource, :outcome) })
          .to eq([{ tool: 'delete_post', outcome: 'forbidden' }, { resource: 'posts/1', outcome: 'forbidden' }])
      end

      it 'logs a warning with the error context and no backtrace' do
        instance_exec(app, 'tools/call', { 'name' => 'delete_post', 'arguments' => {} }, &send_call)

        refusal = log.string.lines.grep(/MCP call refused by the handler/)
        expect(refusal.size).to eq(1)
        expect(refusal.first).to include('WARN', 'delete_post', 'client_a', 'Post', 'delete')
        expect(log.string).not_to include('ERROR', 'MCP tool call failed')
      end
    end
  end
end
