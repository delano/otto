# spec/otto/mcp/auth/token_middleware_spec.rb
#
# frozen_string_literal: true

require_relative '../../../spec_helper'

RSpec.describe Otto::MCP::Auth::TokenMiddleware do
  let(:app) { ->(_env) { [200, { 'content-type' => 'text/plain' }, ['OK']] } }
  let(:security_config) { Otto::Security::Config.new }

  def mcp_env(headers = {})
    { 'PATH_INFO' => '/_mcp', 'REQUEST_METHOD' => 'POST' }.merge(headers)
  end

  describe 'fail-closed behavior (issue #258)' do
    it 'returns 401 when the security config carries no authenticator' do
      status, headers, body = described_class.new(app, security_config).call(mcp_env)

      expect(status).to eq(401)
      expect(headers['content-type']).to eq('application/json')
      expect(JSON.parse(body.join).dig('error', 'message')).to eq('Unauthorized')
    end

    it 'returns 401 when no security config was supplied at all' do
      status, = described_class.new(app).call(mcp_env('HTTP_AUTHORIZATION' => 'Bearer abc'))

      expect(status).to eq(401)
    end

    it 'returns 401 when the authenticator is cleared after mounting' do
      security_config.mcp_auth = Otto::MCP::Auth::TokenAuth.new(['abc'])
      middleware = described_class.new(app, security_config)
      expect(middleware.call(mcp_env('HTTP_AUTHORIZATION' => 'Bearer abc')).first).to eq(200)

      security_config.mcp_auth = nil

      expect(middleware.call(mcp_env('HTTP_AUTHORIZATION' => 'Bearer abc')).first).to eq(401)
    end
  end

  describe 'a refusal by the static tokens' do
    let(:logged) { Hash.new { |hash, level| hash[level] = [] } }
    let(:middleware) do
      security_config.mcp_auth = Otto::MCP::Auth::TokenAuth.new(['abc'])
      described_class.new(app, security_config)
    end

    before do
      %i[info warn].each { |level| allow(Otto.logger).to receive(level) { |line| logged[level] << line } }
    end

    it 'is logged at info when no token was sent' do
      expect(middleware.call(mcp_env).first).to eq(401)
      expect(logged[:info].join).to include('MCP request has no token')
      expect(logged[:warn]).to be_empty
    end

    it 'is logged as a warning for an Authorization header of another scheme, without its value' do
      expect(middleware.call(mcp_env('HTTP_AUTHORIZATION' => 'Basic dXNlcjpwYXNzd29yZA==')).first).to eq(401)
      expect(logged[:warn].join).to include('MCP Authorization header is not a usable token')
      expect(logged[:info].join).not_to include('MCP')
      expect(logged.values.join).not_to include('dXNlcjpwYXNzd29yZA==')
    end

    it 'is logged as a warning for a token that matches none, without the token' do
      expect(middleware.call(mcp_env('HTTP_AUTHORIZATION' => 'Bearer wrong-token')).first).to eq(401)
      expect(logged[:warn].join).to include('MCP token refused')
      expect(logged.values.join).not_to include('wrong-token')
    end
  end

  describe 'non-MCP paths' do
    it 'passes through without consulting the authenticator' do
      status, = described_class.new(app, security_config).call('PATH_INFO' => '/other')

      expect(status).to eq(200)
    end

    it 'honors the endpoint advertised in env' do
      env = { 'PATH_INFO' => '/api/mcp', 'otto.mcp_http_endpoint' => '/api/mcp' }

      expect(described_class.new(app, security_config).call(env).first).to eq(401)
    end

    # The router dispatches the endpoint by exact literal match; a prefix match
    # here answered 401 for /admin beside an endpoint at /a, and for every
    # route beside an endpoint at /.
    it 'passes through a sibling path that merely shares the endpoint prefix' do
      middleware = described_class.new(app, security_config)

      expect(middleware.call('PATH_INFO' => '/admin', 'otto.mcp_http_endpoint' => '/a').first).to eq(200)
      expect(middleware.call('PATH_INFO' => '/a/b', 'otto.mcp_http_endpoint' => '/a').first).to eq(200)
      expect(middleware.call('PATH_INFO' => '/a', 'otto.mcp_http_endpoint' => '/a').first).to eq(401)
    end

    it 'guards only the root when the endpoint is the root' do
      middleware = described_class.new(app, security_config)

      expect(middleware.call('PATH_INFO' => '/anything', 'otto.mcp_http_endpoint' => '/').first).to eq(200)
      expect(middleware.call('PATH_INFO' => '/', 'otto.mcp_http_endpoint' => '/').first).to eq(401)
    end

    it 'guards the trailing-slash form the router dispatches to the endpoint' do
      middleware = described_class.new(app, security_config)

      expect(middleware.call('PATH_INFO' => '/a/', 'otto.mcp_http_endpoint' => '/a').first).to eq(401)
    end
  end

  # Only what the authenticator returns reaches the handler. A token left in
  # env would reach every handler, error handler and error report.
  describe 'the token headers' do
    let(:seen) { [] }
    let(:app) do
      lambda { |env|
        seen << env.slice(*described_class::CREDENTIAL_ENV_KEYS)
        [200, {}, ['OK']]
      }
    end

    it 'are removed before a request with a static token reaches the app, from either header' do
      security_config.mcp_auth = Otto::MCP::Auth::TokenAuth.new(['abc'])
      middleware               = described_class.new(app, security_config)

      [{ 'HTTP_AUTHORIZATION' => 'Bearer abc' }, { 'HTTP_X_MCP_TOKEN' => 'abc' },
       { 'HTTP_AUTHORIZATION' => 'Bearer abc', 'HTTP_X_MCP_TOKEN' => 'other' }].each do |headers|
        env = mcp_env(headers)

        expect(middleware.call(env).first).to eq(200)
        expect(env.keys & described_class::CREDENTIAL_ENV_KEYS).to be_empty
      end
      expect(seen).to eq([{}, {}, {}])
    end

    it 'are removed before a request with a verified bearer token reaches the app' do
      context = Otto::MCP::Auth::Context.new(subject: 'cust_1')
      security_config.mcp_auth = Otto::MCP::Auth::BearerAuth.new(->(_token, _env) { context })
      env = mcp_env('HTTP_AUTHORIZATION' => 'Bearer good-token', 'HTTP_X_MCP_TOKEN' => 'good-token')

      expect(described_class.new(app, security_config).call(env).first).to eq(200)
      expect(seen).to eq([{}])
      expect(env['otto.mcp.auth']).to be(context)
    end

    it 'are removed from a refused request after its challenge is built' do
      security_config.mcp_auth = Otto::MCP::Auth::BearerAuth.new(->(_token, _env) {})
      env = mcp_env('HTTP_AUTHORIZATION' => 'Bearer nope')

      status, headers, = described_class.new(app, security_config).call(env)

      expect(status).to eq(401)
      expect(headers['www-authenticate']).to eq('Bearer error="invalid_token"')
      expect(env).not_to have_key('HTTP_AUTHORIZATION')
    end

    it 'are removed when the authenticator raises' do
      security_config.mcp_auth = Otto::MCP::Auth::BearerAuth.new(->(_token, _env) { raise IOError, 'down' })
      env = mcp_env('HTTP_AUTHORIZATION' => 'Bearer good-token')

      expect { described_class.new(app, security_config).call(env) }.to raise_error(Otto::MCP::AuthenticatorError)
      expect(env).not_to have_key('HTTP_AUTHORIZATION')
    end

    it 'are left alone on a path that is not the endpoint' do
      env = { 'PATH_INFO' => '/other', 'HTTP_AUTHORIZATION' => 'Bearer abc' }

      described_class.new(app, security_config).call(env)

      expect(seen).to eq([{ 'HTTP_AUTHORIZATION' => 'Bearer abc' }])
    end
  end

  # The body has not been read, so the id is unknown. A 2026-07-28 error may
  # leave it out and a 2024-11-05 error has one, so a request answered under
  # 2024-11-05 gets the status and the challenge with an empty body.
  describe 'the body of the 401' do
    def refuse(auth, versions, header)
      security_config.mcp_auth = auth
      env = mcp_env('HTTP_AUTHORIZATION' => 'Bearer nope')
      env['HTTP_MCP_PROTOCOL_VERSION'] = header if header
      status, headers, body = described_class.new(app, security_config, protocol_versions: versions).call(env)
      [status, headers, body.to_a.join]
    end

    let(:static) { Otto::MCP::Auth::TokenAuth.new(['abc']) }
    let(:bearer) { Otto::MCP::Auth::BearerAuth.new(->(_token, _env) {}) }
    let(:both)   { %w[2026-07-28 2024-11-05] }

    it 'has no id on an endpoint that serves only 2026-07-28, whatever the header' do
      [static, bearer].product([nil, '2024-11-05']).each do |auth, header|
        status, headers, text = refuse(auth, %w[2026-07-28], header)

        expect([status, headers['content-type']]).to eq([401, 'application/json'])
        expect(JSON.parse(text)).to eq('jsonrpc' => '2.0', 'error' => { 'code' => 401, 'message' => 'Unauthorized', 'data' => 'Valid token required' })
      end
    end

    it 'is empty on an endpoint that serves only 2024-11-05, and keeps the challenge' do
      static_refusal = refuse(static, %w[2024-11-05], '2026-07-28')
      bearer_refusal = refuse(bearer, %w[2024-11-05], nil)

      expect([static_refusal[0], static_refusal[2]]).to eq([401, ''])
      expect(static_refusal[1]).to eq({})
      expect([bearer_refusal[0], bearer_refusal[2]]).to eq([401, ''])
      expect(bearer_refusal[1]).to eq('www-authenticate' => 'Bearer error="invalid_token"')
    end

    # A header that names no 2024-11-05 revision is a request the
    # dispatcher would serve under 2026-07-28, whatever version it names.
    it 'goes by the request header on an endpoint that serves both' do
      [static, bearer].each do |auth|
        expect(JSON.parse(refuse(auth, both, '2026-07-28')[2])).not_to have_key('id')
        expect(JSON.parse(refuse(auth, both, '2025-11-25')[2])).not_to have_key('id')
        expect(refuse(auth, both, nil)[2]).to eq('')
        expect(refuse(auth, both, '2024-11-05')[2]).to eq('')
      end
      expect(refuse(bearer, both, nil)[1]).to include('www-authenticate' => 'Bearer error="invalid_token"')
    end

    it 'goes by the header end to end, for a static token on an endpoint that serves both' do
      otto = Otto.new
      otto.enable_mcp!(protocol_versions: both, http_endpoint: '/mcp', auth_tokens: ['abc'], enable_rate_limiting: false)
      post = lambda do |header|
        env = Rack::MockRequest.env_for('/mcp', method: 'POST', input: '{}', 'CONTENT_TYPE' => 'application/json')
        env['HTTP_MCP_PROTOCOL_VERSION'] = header if header
        otto.call(env)
      end

      status, _headers, body = post.call('2026-07-28')
      expect(status).to eq(401)
      expect(JSON.parse(body.to_a.join)).not_to have_key('id')
      expect(post.call(nil)[2].to_a.join).to eq('')
    end
  end

  describe 'Otto::Security::Config#mcp_auth= (the authenticator this middleware reads)' do
    subject(:config) { Otto::Security::Config.new }

    it 'accepts an authenticator' do
      auth = Otto::MCP::Auth::TokenAuth.new(['abc'])
      config.mcp_auth = auth

      expect(config.mcp_auth).to be(auth)
    end

    it 'accepts any object responding to #authenticate' do
      duck = Class.new { define_method(:authenticate) { |_env| true } }.new
      config.mcp_auth = duck

      expect(config.mcp_auth).to be(duck)
    end

    it 'accepts nil, which fails the middleware closed' do
      config.mcp_auth = Otto::MCP::Auth::TokenAuth.new(['abc'])
      config.mcp_auth = nil

      expect(config.mcp_auth).to be_nil
    end

    it 'rejects an object that cannot authenticate' do
      expect { config.mcp_auth = Object.new }
        .to raise_error(ArgumentError, /must respond to #authenticate.*got Object/)
    end

    it 'rejects a bare token String' do
      expect { config.mcp_auth = 'a-token' }
        .to raise_error(ArgumentError, /must respond to #authenticate/)
    end

    it 'leaves the previous authenticator in place after a rejected assignment' do
      auth = Otto::MCP::Auth::TokenAuth.new(['abc'])
      config.mcp_auth = auth
      expect { config.mcp_auth = Object.new }.to raise_error(ArgumentError)

      expect(config.mcp_auth).to be(auth)
    end

    it 'raises when the configuration is frozen' do
      config.freeze

      expect { config.mcp_auth = Otto::MCP::Auth::TokenAuth.new(['abc']) }
        .to raise_error(FrozenError, /Cannot modify frozen configuration/)
    end
  end
end
