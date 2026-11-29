# spec/otto/mcp/origin_guard_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

RSpec.describe Otto::MCP::OriginGuard do
  subject(:guard) { described_class.new(app, '/mcp', ['https://app.example.com'], protocol_versions: %w[2026-07-28]) }

  let(:reached) { [] }
  let(:app) do
    lambda { |env|
      reached << env['PATH_INFO']
      [200, {}, ['ok']]
    }
  end

  def request(path: '/mcp', origin: nil, host: 'mcp.example.com')
    env = Rack::MockRequest.env_for(path, method: 'POST', 'HTTP_HOST' => host)
    env['HTTP_ORIGIN'] = origin if origin
    guard.call(env)
  end

  it 'passes a request with no Origin header' do
    expect(request.first).to eq(200)
  end

  it 'passes a listed origin, compared without regard to case' do
    expect(request(origin: 'https://app.example.com').first).to eq(200)
    expect(request(origin: 'HTTPS://App.Example.com').first).to eq(200)
  end

  {
    'an unlisted origin' => 'https://evil.example',
    'a listed host on another scheme' => 'http://app.example.com',
    'a listed host on another port' => 'https://app.example.com:8443',
    'an opaque origin' => 'null',
    'an empty Origin header' => '',
  }.each do |label, origin|
    it "answers 403 to #{label} without reaching the app" do
      status, headers, body = request(origin: origin)

      expect(status).to eq(403)
      expect(headers['content-type']).to eq('application/json')
      expect(JSON.parse(body.first)).to eq(
        'jsonrpc' => '2.0', 'error' => { 'code' => 403, 'message' => 'Forbidden', 'data' => 'Origin not allowed' }
      )
      expect(reached).to be_empty
    end
  end

  # The body has not been read, so the id is unknown. A 2024-11-05 error has
  # an id, so a request answered under that revision gets an empty body.
  describe 'the body of the 403' do
    def refuse(versions, header = nil)
      env = Rack::MockRequest.env_for('/mcp', method: 'POST', 'HTTP_ORIGIN' => 'https://evil.example')
      env['HTTP_MCP_PROTOCOL_VERSION'] = header if header
      described_class.new(app, '/mcp', [], protocol_versions: versions).call(env)
    end

    it 'has no id on an endpoint that serves only 2026-07-28, whatever the header' do
      [nil, '2024-11-05', '2026-07-28'].each do |header|
        status, headers, body = refuse(%w[2026-07-28], header)

        expect(status).to eq(403)
        expect(headers['content-type']).to eq('application/json')
        expect(JSON.parse(body.first)).not_to have_key('id')
      end
    end

    it 'is empty on an endpoint that serves only 2024-11-05, whatever the header' do
      [nil, '2024-11-05', '2026-07-28'].each do |header|
        status, headers, body = refuse(%w[2024-11-05], header)

        expect(status).to eq(403)
        expect(headers).not_to have_key('content-type')
        expect(body.to_a.join).to eq('')
      end
    end

    # A header that names no 2024-11-05 revision is a request the
    # dispatcher would serve under 2026-07-28, whatever version it names.
    it 'goes by the request header on an endpoint that serves both' do
      both = %w[2026-07-28 2024-11-05]

      expect(JSON.parse(refuse(both, '2026-07-28')[2].first)).not_to have_key('id')
      expect(JSON.parse(refuse(both, '2025-11-25')[2].first)).not_to have_key('id')
      expect(refuse(both, '2024-11-05')[2].to_a.join).to eq('')
      expect(refuse(both)[2].to_a.join).to eq('')
    end
  end

  # A browser leaves the scheme's default port out of the origin it sends.
  describe 'a default port' do
    def status_for(allowed, origin)
      env = Rack::MockRequest.env_for('/mcp', method: 'POST', 'HTTP_ORIGIN' => origin)
      described_class.new(app, '/mcp', allowed.map { |entry| described_class.normalize(entry) },
        protocol_versions: %w[2026-07-28]).call(env).first
    end

    it 'is the same origin as no port, for https 443 and http 80, on either side' do
      expect(status_for(['https://ui.example:443'], 'https://ui.example')).to eq(200)
      expect(status_for(['https://ui.example'], 'https://ui.example:443')).to eq(200)
      expect(status_for(['http://ui.example:80'], 'http://ui.example')).to eq(200)
      expect(status_for(['http://ui.example'], 'http://ui.example:80')).to eq(200)
      expect(status_for(['https://[::1]:443'], 'https://[::1]')).to eq(200)
    end

    it 'is the default of its own scheme only, and another port still refuses' do
      expect(status_for(['https://ui.example:443'], 'https://ui.example:8443')).to eq(403)
      expect(status_for(['http://ui.example:80'], 'http://ui.example:8080')).to eq(403)
      expect(status_for(['https://ui.example:80'], 'https://ui.example')).to eq(403)
      expect(status_for(['http://ui.example:443'], 'http://ui.example')).to eq(403)
    end

    it 'is left out of allowed_origins at enable_mcp!, and the browser origin is admitted' do
      otto = create_minimal_otto
      otto.enable_mcp!(http_endpoint: '/mcp', protocol_versions: '2026-07-28', allow_unauthenticated: true,
        enable_rate_limiting: false, allowed_origins: ['https://ui.example:443', 'http://ui.example:80'])
      post = lambda do |origin|
        env = Rack::MockRequest.env_for('/mcp', method: 'POST', input: '{}', 'CONTENT_TYPE' => 'application/json',
          'HTTP_ORIGIN' => origin)
        otto.call(env).first
      end

      expect(otto.mcp_server.instance_variable_get(:@allowed_origins)).to eq(%w[https://ui.example http://ui.example])
      expect([post.call('https://ui.example'), post.call('http://ui.example')]).not_to include(403)
      expect([post.call('https://ui.example:8443'), post.call('http://ui.example:8080')]).to eq([403, 403])
    end

    it 'is left out by normalize, which keeps any other port' do
      expect(described_class.normalize('HTTPS://UI.Example:443')).to eq('https://ui.example')
      expect(described_class.normalize('http://ui.example:80')).to eq('http://ui.example')
      expect(described_class.normalize('https://ui.example:8443')).to eq('https://ui.example:8443')
      expect(described_class.normalize('https://[::443]')).to eq('https://[::443]')
    end
  end

  it 'refuses an origin that equals the Host header, as a rebound page would send' do
    expect(request(origin: 'https://rebound.example', host: 'rebound.example').first).to eq(403)
  end

  it 'answers 403 to an origin with bytes that are invalid in its encoding' do
    expect(request(origin: (+"https://app.example.com\xFF").force_encoding(Encoding::UTF_8)).first).to eq(403)
    expect(request(origin: "https://app.example.com\xFF".b).first).to eq(403)
  end

  it 'does not echo the origin it refuses' do
    expect(request(origin: 'https://evil.example')[2].first).not_to include('evil.example')
  end

  it 'leaves other paths alone, including one that shares the prefix' do
    expect(request(path: '/mcp-admin', origin: 'https://evil.example').first).to eq(200)
    expect(request(path: '/', origin: 'https://evil.example').first).to eq(200)
  end

  it 'matches the endpoint as the router does, with or without a trailing slash' do
    expect(request(path: '/mcp/', origin: 'https://evil.example').first).to eq(403)
  end

  it 'refuses every origin when the list is empty' do
    closed = described_class.new(app, '/mcp', [], protocol_versions: %w[2026-07-28])
    env    = Rack::MockRequest.env_for('/mcp', method: 'POST', 'HTTP_ORIGIN' => 'https://app.example.com')

    expect(closed.call(env).first).to eq(403)
  end
end
