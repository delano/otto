# spec/otto/mcp/input_request_urls_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# The URLs an endpoint sends in an input request: input_request_origins, and
# what a hosted endpoint requires. spec/otto/mcp/input_required_spec.rb
# covers what Otto::MCP::InputRequired.url refuses when it is called.
RSpec.describe 'MCP input request URLs' do # rubocop:disable RSpec/DescribeClass -- end-to-end behaviour of several classes
  include_context 'with rack attack isolation'
  include_context 'with mcp 2026-07-28 requests'

  let(:resource_uri) { 'https://mcp.example.com/mcp' }
  let(:log)          { StringIO.new }
  let(:url_capable)  { { 'elicitation' => { 'url' => {} } } }
  let(:authenticator) do
    uri = resource_uri
    lambda do |token, _env|
      next unless token == 'token-a'

      Otto::MCP::Auth::Context.new(subject: 'cust_1', client_id: 'client_a', audience: uri, issuer: 'https://auth.example.com')
    end
  end
  let(:endpoint_options) do
    { protocol_versions: '2026-07-28', http_endpoint: '/mcp', authenticator: authenticator, enable_rate_limiting: false,
      rate_limit_counter: MCPTestCounter.new, request_state_secret: 'request-state-secret-0123456789abcdef' }
  end
  let(:hosted_options) do
    endpoint_options.except(:protocol_versions).merge(hosted: true, resource_uri: resource_uri,
      authorization_servers: ['https://auth.example.com'])
  end

  around do |example|
    previous    = Otto.logger
    Otto.logger = Logger.new(log)
    example.run
  ensure
    Otto.logger = previous
  end

  # A tool that sends the person to the URL given as its argument.
  def build_endpoint(**options)
    create_minimal_otto.tap do |app|
      app.enable_mcp!(**options)
      app.register_mcp_tool('handoff', description: 'Send the person to a page.',
        input_schema: { type: 'object', properties: { url: { type: 'string' } }, required: ['url'] },
        output_schema: { type: 'object' }, scopes: []) do |arguments, _env|
        Otto::MCP::InputRequired.url('handoff', url: arguments['url'], message: 'Continue on the page.')
      end
    end
  end

  def ask(app, url)
    modern_call(app, 'tools/call', { 'name' => 'handoff', 'arguments' => { 'url' => url } }, token: 'token-a', capabilities: url_capable)
  end

  def sent?(response)
    response[0] == 200 && response[2].dig('result', 'resultType') == 'input_required'
  end

  def refused?(response)
    response[0] == 500 && response[2].dig('error', 'code') == -32_603 && !response[2].to_s.include?('example')
  end

  describe 'input_request_origins' do
    let(:app) { build_endpoint(**endpoint_options, input_request_origins: ['https://app.example.com', 'http://localhost:3000']) }

    it 'admits a URL on a listed origin' do
      expect(sent?(ask(app, 'https://app.example.com/handoffs/1'))).to be(true)
      expect(sent?(ask(app, 'http://localhost:3000/handoffs/1'))).to be(true)
    end

    it 'compares the origin without regard to case or a default port' do
      expect(sent?(ask(app, 'HTTPS://App.Example.COM:443/handoffs/1'))).to be(true)
    end

    it 'refuses any other origin as a server error, without sending the URL' do
      ['https://evil.example.com/handoffs/1', 'https://app.example.com:8443/h', 'http://app.example.com/h',
       'http://localhost:3001/h'].each do |url|
        expect(refused?(ask(app, url))).to be(true), url
      end
    end

    it 'logs the code input_request_url_refused and the reason, without the URL' do
      ask(app, 'https://evil.example.com/handoffs/secret-path')

      expect(log.string).to include('input_request_url_refused', 'origin not in input_request_origins')
      expect(log.string).not_to include('evil.example.com', 'secret-path')
    end

    it 'records the call as failed in the audit line' do
      ask(app, 'https://evil.example.com/h')

      expect(log.string.lines.grep(/MCP call --/).first).to include({ outcome: 'failed' }.inspect.delete_prefix('{').delete_suffix('}'))
    end

    it 'refuses every input request when it is empty' do
      empty = build_endpoint(**endpoint_options, input_request_origins: [])

      expect(refused?(ask(empty, 'https://app.example.com/h'))).to be(true)
    end

    it 'admits any origin when it is not set' do
      open = build_endpoint(**endpoint_options)

      expect(sent?(ask(open, 'http://anywhere.example/h'))).to be(true)
    end

    it 'takes http or https entries with a DNS name or an IP address and an optional port' do
      app = build_endpoint(**endpoint_options, input_request_origins: ['HTTPS://App.Example.com:443', 'http://192.0.2.10:8080',
                                                                       'https://[2001:db8::1]', 'https://xn--bcher-kva.example'])

      expect(app.mcp_server.protocol.settings.input_request_origins)
        .to eq(['https://app.example.com', 'http://192.0.2.10:8080', 'https://[2001:db8::1]', 'https://xn--bcher-kva.example'])
    end

    {
      'a path' => 'https://app.example.com/path',
      'a trailing slash' => 'https://app.example.com/',
      'a user name' => 'https://user@app.example.com',
      'a user name and password' => 'https://user:secret-pw@app.example.com',
      'a wildcard' => 'https://*.example.com',
      'a trailing dot' => 'https://app.example.com.',
      'a name that is not ASCII' => 'https://bücher.example',
      'another scheme' => 'ftp://app.example.com',
      'a port that is not a number' => 'https://app.example.com:port',
      'a port out of range' => 'https://app.example.com:70000',
      'an IPv6 address that is not one' => 'https://[zz::1]',
      'a query' => 'https://app.example.com?x=1',
    }.each do |label, entry|
      it "refuses an entry with #{label}, without printing it" do
        expect { build_endpoint(**endpoint_options, input_request_origins: ['https://ok.example', entry]) }
          .to raise_error(ArgumentError, %r{\AMCP input_request_origins\[1\] must be http:// or https:// with a DNS name}) { |error|
            expect(error.message).not_to include(entry)
          }
      end
    end

    it 'refuses a value that is not a String or an Array' do
      expect { build_endpoint(**endpoint_options, input_request_origins: 5) }
        .to raise_error(ArgumentError, /input_request_origins must be a String or an Array of Strings, got Integer/)
    end
  end

  # A handler can build the answer with InputRequired.new, which checks
  # nothing. The endpoint checks again when it sends it.
  it 'refuses a URL with userinfo that did not come from InputRequired.url' do
    app = build_endpoint(**endpoint_options)
    app.register_mcp_tool('raw', description: 'Build the request by hand.', input_schema: { type: 'object' },
      output_schema: { type: 'object' }, scopes: []) do
      request = { 'method' => 'elicitation/create', 'params' => { 'mode' => 'url', 'url' => 'https://u:p@app.example.com/', 'message' => 'm' } }
      Otto::MCP::InputRequired.new(requests: { 'k' => request }, state: {}, ttl: 60)
    end

    response = modern_call(app, 'tools/call', { 'name' => 'raw', 'arguments' => {} }, token: 'token-a', capabilities: url_capable)

    expect(response[0]).to eq(500)
    expect(log.string).to include('input_request_url_refused', 'contains a user name or password')
  end

  describe 'on a hosted endpoint' do
    it 'refuses every input request while input_request_origins is not set' do
      app = build_endpoint(**hosted_options)

      expect(refused?(ask(app, 'https://app.example.com/h'))).to be(true)
      expect(log.string).to include('input_request_origins is not set')
    end

    it 'sends https URLs on a listed origin' do
      app = build_endpoint(**hosted_options, input_request_origins: ['https://app.example.com'])

      expect(sent?(ask(app, 'https://app.example.com/h'))).to be(true)
    end

    it 'refuses a URL that is not https' do
      app = build_endpoint(**hosted_options, input_request_origins: ['https://app.example.com'])

      expect(refused?(ask(app, 'http://app.example.com/h'))).to be(true)
      expect(log.string).to include('not https')
    end

    it 'refuses to boot with an input_request_origins entry that is not https' do
      expect { build_endpoint(**hosted_options, input_request_origins: ['https://app.example.com', 'http://app.example.com']) }
        .to raise_error(ArgumentError, %r{hosted: true sends input requests to https URLs only, got input_request_origins http://app\.example\.com})
    end
  end
end
