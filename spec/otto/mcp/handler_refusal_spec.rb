# spec/otto/mcp/handler_refusal_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# A tool or resource handler that refuses the caller with
# Otto::Security::AuthorizationError, as a route handler does in Otto's
# two-layer authorization, gets the body that error gets from a route. A
# tool's refusal is a tool result with isError: true. A resource's is a 403
# JSON-RPC error, or the answer to an unregistered resource when the
# application registered the error as 404. The registered status is never
# copied to the response.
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
      yield app if block_given?
      app.enable_mcp!(protocol_versions: protocol_versions, http_endpoint: '/mcp', authenticator: authenticator,
        resource_uri: resource_uri, authorization_servers: ['https://auth.example.com'], enable_rate_limiting: false,
        caller_rate_limits: false, request_state_secret: 'request-state-secret-0123456789abcdef',
        audit: ->(entry) { collected << entry })
      app.register_mcp_tool('delete_post', description: 'Delete a post.', input_schema: { type: 'object' }) do
        raise Otto::Security::AuthorizationError.new("Cannot delete another user's post", resource: 'Post', action: 'delete')
      end
      app.register_mcp_resource('posts/1', description: 'A post.') { raise Otto::ForbiddenError, 'Not your post' }
      app.register_mcp_tool('stored_message', description: 'Refuse with stored bytes.', input_schema: { type: 'object' }) do
        raise Otto::ForbiddenError, (+"Owned by caf\xE9").force_encoding(Encoding::UTF_8)
      end
      # Ruby has no converter from Windows-1258 to UTF-8.
      app.register_mcp_tool('unconvertible', description: 'Refuse in Windows-1258.', input_schema: { type: 'object' }) do
        raise Otto::ForbiddenError, (+"Owned by caf\xE9").force_encoding(Encoding::Windows_1258)
      end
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

      def tool_text(body)
        JSON.parse(body.dig('result', 'content', 0, 'text'))
      end

      it 'answers a tool that refuses the caller with a tool result with isError' do
        status, headers, body = instance_exec(app, 'tools/call', { 'name' => 'delete_post', 'arguments' => {} }, &send_call)

        expect(status).to eq(200)
        expect(headers).not_to have_key('www-authenticate')
        expect(body).not_to have_key('error')
        expect(body['id']).to eq(1)
        expect(body.dig('result', 'isError')).to be(true)
        expect(tool_text(body)).to eq('error' => 'AuthorizationError', 'message' => "Cannot delete another user's post")
      end

      it 'answers a resource that refuses the caller with 403' do
        status, _headers, body = instance_exec(app, 'resources/read', { 'uri' => 'posts/1' }, &send_call)

        expect(status).to eq(403)
        expect(body['error']).to eq('code' => 403, 'message' => 'Forbidden',
          'data' => { 'error' => 'ForbiddenError', 'message' => 'Not your post' })
      end

      # An application that hides another tenant's objects registers the
      # error as 404. That status is not copied: 404 with -32601 means an
      # unknown method.
      context 'when the application registered the error as 404' do
        let(:hiding) do
          build_endpoint(version) do |built|
            built.register_error_handler(Otto::Security::AuthorizationError, status: 404, log_level: :info) do |_error, _request|
              { error: 'NotFound', message: 'Not found' }
            end
            built.register_error_handler(Otto::ForbiddenError, status: 404, log_level: :info)
          end
        end

        it 'answers a tool with a tool result that has the registered body' do
          status, _headers, body = instance_exec(hiding, 'tools/call', { 'name' => 'delete_post', 'arguments' => {} }, &send_call)

          expect(status).to eq(200)
          expect(body.dig('result', 'isError')).to be(true)
          expect(tool_text(body)).to eq('error' => 'NotFound', 'message' => 'Not found')
          expect(log.string.lines.grep(/MCP call refused by the handler/).first).to include('INFO')
        end

        it 'answers a resource as one that is not registered' do
          refused = instance_exec(hiding, 'resources/read', { 'uri' => 'posts/1' }, &send_call)
          unknown = instance_exec(hiding, 'resources/read', { 'uri' => 'posts/9' }, &send_call)
          without_uri = ->(response) { [response[0], response[2]['error'].except('data')] }

          expect(without_uri.call(refused)).to eq(without_uri.call(unknown))
          expect(refused[2]['error']['code']).not_to eq(-32_601)
          expect(refused[2].to_s).not_to include('Not your post')
        end
      end

      it 'answers a message that is not valid UTF-8 with the bytes replaced' do
        names = %w[stored_message unconvertible]
        names.each do |name|
          status, _headers, body = instance_exec(app, 'tools/call', { 'name' => name, 'arguments' => {} }, &send_call)

          expect(status).to eq(200)
          expect(tool_text(body)['message']).to eq("Owned by caf\uFFFD")
        end
        expect(entries.map { |entry| entry[:outcome] }).to eq(%w[forbidden forbidden])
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

      # The error's own resource is a type name, such as Post, and must not
      # take the place of the URI the client read.
      it 'logs the resource read beside the error\'s own context' do
        error = Otto::Security::AuthorizationError.new('No', resource: 'Post', action: 'read')
        app   = build_endpoint(version).tap { |built| built.register_mcp_resource('posts/2', description: 'B.') { raise error } }
        instance_exec(app, 'resources/read', { 'uri' => 'posts/2' }, &send_call)

        refusal = log.string.lines.grep(/MCP call refused by the handler/).first
        expect(refusal).to match(%r{resource.{1,4}"posts/2"})
        expect(refusal).to match(/refusal.{1,4}\{.*resource.{1,4}"Post"/)
      end
    end
  end
end
