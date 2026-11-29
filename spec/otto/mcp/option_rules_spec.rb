# spec/otto/mcp/option_rules_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# The options that select protocol revisions, the authenticator and the
# hosted profile. spec/otto/mcp/options_spec.rb covers the options that
# predate them, and pins the canonical hash those produce.
RSpec.describe Otto::MCP::OptionRules do
  let(:authenticator) { ->(_token, _env) {} }
  let(:protected_endpoint) do
    { authenticator: authenticator, resource_uri: 'https://mcp.example.com/mcp',
      authorization_servers: ['https://auth.example.com'] }
  end

  def norm(opts, scope = :explicit)
    Otto::MCP::Options.normalize(opts, scope)
  end

  it 'emits none of them unless supplied' do
    expect(norm({}).keys & Otto::MCP::Options::EXTENDED_ALIASES.keys).to be_empty
  end

  it 'accepts every option under its mcp_ alias, in both scopes' do
    Otto::MCP::Options::EXTENDED_ALIASES.each do |canonical, (plain, prefixed)|
      expect(plain).to eq(canonical)
      expect(prefixed).to eq(:"mcp_#{canonical}")
    end

    expect(norm({ mcp_cache_ttl_ms: 5 }, :constructor)[:cache_ttl_ms]).to eq(5)
    expect(norm(mcp_cache_ttl_ms: 5)[:cache_ttl_ms]).to eq(5)
  end

  # The hash given to Otto.new also configures the rest of Otto and may hold
  # an application's own options, so a bare name there is not read as MCP's.
  # Dropping it would leave an endpoint without the authenticator it asked
  # for, so it raises.
  describe 'the bare spelling in the hash given to Otto.new' do
    Otto::MCP::Options::EXTENDED_ALIASES.each_key do |option|
      it "raises for #{option}, naming the mcp_ spelling" do
        expect { norm({ option => Object.new }, :constructor) }
          .to raise_error(ArgumentError, /reads MCP option\(s\) #{option}: only as mcp_#{option}:/)
      end
    end

    it 'stops a bare authenticator from leaving the endpoint without authentication' do
      asked    = []
      verifier = lambda { |token, _env|
        asked << token
        nil
      }

      expect do
        Otto.new(nil, mcp_enabled: true, http_endpoint: '/mcp', mcp_rate_limiting: false,
          authenticator: verifier, resource_uri: 'https://mcp.example.com/mcp',
          authorization_servers: ['https://auth.example.com'])
      end.to raise_error(ArgumentError, /authenticator:, resource_uri:, authorization_servers: only as mcp_authenticator:/)
      expect(asked).to be_empty
    end

    it 'leaves an application free to keep such options of its own while MCP is off' do
      otto = Otto.new(nil, instructions: 123, hosted: 'eu-west', allowed_origins: :any)

      expect(otto.mcp_server).to be_nil
      expect(otto.option).to include(instructions: 123, hosted: 'eu-west', allowed_origins: :any)
    end

    it 'still refuses an unknown mcp_ spelling' do
      expect { norm({ mcp_hostd: true }, :constructor) }.to raise_error(ArgumentError, /Unknown MCP option\(s\): :mcp_hostd/)
    end
  end

  it 'refuses two spellings of one option that disagree' do
    expect { norm(cache_ttl_ms: 1, mcp_cache_ttl_ms: 2) }.to raise_error(ArgumentError, /Conflicting MCP options for cache_ttl_ms/)
  end

  it 'is idempotent under the scope enable! applies, for a full configuration' do
    once = norm(protected_endpoint.merge(scopes_supported: %w[a], allowed_origins: ['https://App.example.com'],
                             request_state_secret: 's' * 32, server_info: { name: 'N', version: '1' },
                             instructions: 'Use it well.', cache_ttl_ms: 1000))

    expect(norm(once, :explicit)).to eq(once)
  end

  it 'reaches enable! intact from the mcp_ spellings given to Otto.new' do
    prefixed = protected_endpoint.merge(cache_ttl_ms: 1000).transform_keys { |key| :"mcp_#{key}" }

    expect(norm(norm(prefixed, :constructor), :explicit)).to eq(norm(protected_endpoint.merge(cache_ttl_ms: 1000)))
  end

  describe 'protocol_versions' do
    it 'accepts a String or an Array and orders newest first' do
      expect(norm(protocol_versions: '2026-07-28')[:protocol_versions]).to eq(%w[2026-07-28])
      expect(norm(protocol_versions: %w[2024-11-05 2026-07-28 2024-11-05])[:protocol_versions]).to eq(%w[2026-07-28 2024-11-05])
    end

    it 'names the supported revisions when one is not' do
      expect { norm(protocol_versions: %w[2025-11-25]) }
        .to raise_error(ArgumentError, /"2025-11-25" not supported\. Supported: 2026-07-28, 2024-11-05/)
    end

    [[], [nil], 20_260_728].each do |invalid|
      it "refuses #{invalid.inspect}" do
        expect { norm(protocol_versions: invalid) }.to raise_error(ArgumentError, /protocol_versions must be/)
      end
    end
  end

  describe 'authenticator' do
    it 'accepts anything that responds to #call' do
      expect(norm(authenticator: authenticator)[:authenticator]).to be(authenticator)
      expect(norm(authenticator: authenticator.method(:call))[:authenticator]).to respond_to(:call)
    end

    it 'refuses an object that cannot be called' do
      expect { norm(authenticator: 'MyVerifier') }.to raise_error(ArgumentError, /must respond to #call\(token, env\)/)
    end

    it 'refuses to be combined with static tokens' do
      expect { norm(authenticator: authenticator, auth_tokens: ['t']) }
        .to raise_error(ArgumentError, /authenticator and auth_tokens cannot both be set/)
    end

    it 'refuses to be combined with allow_unauthenticated' do
      expect { norm(authenticator: authenticator, allow_unauthenticated: true) }
        .to raise_error(ArgumentError, /contradict each other/)
    end
  end

  describe 'a supplied nil' do
    Otto::MCP::Options::EXTENDED_ALIASES.each_key do |option|
      it "is refused for #{option}, so a failed lookup cannot unset a protection" do
        expect { norm(option => nil) }.to raise_error(ArgumentError, /#{option} was supplied as nil/)
      end
    end
  end

  describe 'resource_uri and authorization_servers' do
    let(:resource_message) do
      'MCP resource_uri must be an absolute https URI without a fragment. http is accepted only for localhost, 127.0.0.1 and [::1]'
    end

    def issuer_message(index)
      "MCP authorization_servers[#{index}] must be an absolute https URI without a query or fragment. " \
        'http is accepted only for localhost, 127.0.0.1 and [::1]'
    end

    it 'must be set together' do
      expect { norm(authenticator: authenticator, resource_uri: 'https://mcp.example.com/mcp') }
        .to raise_error(ArgumentError, /Set both or neither/)
      expect { norm(authenticator: authenticator, authorization_servers: ['https://auth.example.com']) }
        .to raise_error(ArgumentError, /Set both or neither/)
    end

    it 'need an authenticator' do
      expect { norm(resource_uri: 'https://mcp.example.com/mcp', authorization_servers: ['https://auth.example.com']) }
        .to raise_error(ArgumentError, /resource_uri apply to an authenticator/)
      expect { norm(scopes_supported: %w[a]) }.to raise_error(ArgumentError, /scopes_supported apply to an authenticator/)
    end

    ['mcp.example.com', 'ftp://mcp.example.com', 'https://mcp.example.com/mcp#frag', '/mcp', 'https://', 42, 'not a uri',
     'http://mcp.example.com/mcp', 'http://localhost.example.com/mcp', 'http://127.0.0.2/mcp'].each do |invalid|
      it "refuses #{invalid.inspect} as a resource URI" do
        expect { norm(protected_endpoint.merge(resource_uri: invalid)) }
          .to raise_error(ArgumentError, /\AMCP resource_uri must be an absolute https URI without a fragment/)
      end
    end

    it 'refuses an empty or malformed list of authorization servers, naming the entry' do
      expect { norm(protected_endpoint.merge(authorization_servers: [])) }.to raise_error(ArgumentError, /authorization_servers must be/)
      expect { norm(protected_endpoint.merge(authorization_servers: ['https://auth.example.com', 'auth.example.com'])) }
        .to raise_error(ArgumentError, issuer_message(1))
      expect { norm(protected_endpoint.merge(authorization_servers: [nil])) }
        .to raise_error(ArgumentError, /authorization_servers\[0\] must be an absolute .*, got NilClass\. http is/)
    end

    # Outside hosted, http is accepted for a loopback host only, for
    # development. A hosted endpoint refuses it there too.
    it 'refuses http for a public host, outside hosted too' do
      expect { norm(protected_endpoint.merge(resource_uri: 'http://mcp.example.com/mcp')) }.to raise_error(ArgumentError, resource_message)
      expect { norm(protected_endpoint.merge(authorization_servers: %w[https://auth.example.com http://auth2.example.com])) }
        .to raise_error(ArgumentError, issuer_message(1))
    end

    ['http://localhost:9292/mcp', 'http://LOCALHOST/mcp', 'http://127.0.0.1:9292/mcp', 'http://[::1]:9292/mcp'].each do |local|
      it "accepts #{local} outside hosted, for development" do
        normalized = norm(protected_endpoint.merge(resource_uri: local, authorization_servers: [local.sub('/mcp', '')]))

        expect(normalized[:resource_uri]).to eq(local)
        expect(normalized[:authorization_servers]).to eq([local.sub('/mcp', '')])
      end
    end

    it 'accepts a query in the resource URI' do
      expect(norm(protected_endpoint.merge(resource_uri: 'https://mcp.example.com/mcp?tenant=a'))[:resource_uri])
        .to eq('https://mcp.example.com/mcp?tenant=a')
    end

    ['https://auth.example.com/?tenant=a', 'https://auth.example.com/?', 'http://localhost:9393/?tenant=a'].each do |issuer|
      it "refuses the query of #{issuer.inspect} as an authorization server, on every endpoint" do
        expect { norm(protected_endpoint.merge(authorization_servers: [issuer])) }.to raise_error(ArgumentError, issuer_message(0))
        hosted = protected_endpoint.merge(hosted: true, request_state_secret: 's' * 32, authorization_servers: [issuer])
        expect { norm(hosted) }.to raise_error(ArgumentError, issuer_message(0))
      end
    end

    # A URL could contain a password. full_message includes the cause, and
    # a URI::InvalidURIError quotes the URL.
    [['a fragment', 'https://admin:pa55word@auth.example.com/#x'], ['a port that does not parse', 'https://admin:pa55word@auth.example.com:99999x/'],
     ['no host', 'https://admin:pa55word@']].each do |label, url|
      it "does not print a URL with #{label} that it refuses, in the message or a cause" do
        expect { norm(protected_endpoint.merge(authorization_servers: [url])) }.to raise_error(ArgumentError) { |error|
          expect(error.message).to eq(issuer_message(0))
          expect(error.cause).to be_nil
          expect(error.full_message(highlight: false)).not_to include('pa55word')
        }
        expect { norm(protected_endpoint.merge(resource_uri: url)) }.to raise_error(ArgumentError) { |error|
          expect(error.message).to eq(resource_message)
          expect(error.cause).to be_nil
          expect(error.full_message(highlight: false)).not_to include('pa55word')
        }
      end
    end
  end

  describe 'hosted' do
    let(:hosted) { protected_endpoint.merge(hosted: true, request_state_secret: 's' * 32) }

    it 'serves 2026-07-28 unless told otherwise' do
      expect(norm(hosted)[:protocol_versions]).to eq(%w[2026-07-28])
    end

    it 'refuses a revision that opens with initialize' do
      expect { norm(hosted.merge(protocol_versions: %w[2026-07-28 2024-11-05])) }
        .to raise_error(ArgumentError, /hosted: true serves 2026-07-28 only, got protocol_versions 2024-11-05/)
    end

    it 'names everything that is missing' do
      expect { norm(hosted: true) }
        .to raise_error(ArgumentError, 'MCP hosted: true requires authenticator, resource_uri, authorization_servers, request_state_secret')
    end

    # Each process would otherwise generate its own key and refuse the
    # states the others issued.
    it 'requires a request_state_secret' do
      expect { norm(hosted.except(:request_state_secret)) }
        .to raise_error(ArgumentError, 'MCP hosted: true requires request_state_secret')
    end

    it 'requires https for the resource URI and every authorization server, naming each that is not' do
      expect { norm(hosted.merge(resource_uri: 'http://localhost:9292/mcp')) }
        .to raise_error(ArgumentError, /requires https URLs with no user name or password .*, got resource_uri\z/)
      expect { norm(hosted.merge(authorization_servers: %w[https://auth.example.com http://[::1]:9393])) }
        .to raise_error(ArgumentError, /got authorization_servers\[1\]\z/)
    end

    it 'refuses a user name or password in those URLs without printing them' do
      [['https://user:pa55word@mcp.example.com/mcp', ['https://auth.example.com'], 'resource_uri'],
       ['https://mcp.example.com/mcp', ['https://pa55word@auth.example.com'], 'authorization_servers[0]'],
       ['https://mcp.example.com/mcp', ['https://@auth.example.com'], 'authorization_servers[0]']].each do |resource, servers, named|
        expect { norm(hosted.merge(resource_uri: resource, authorization_servers: servers)) }
          .to raise_error(ArgumentError) { |error|
            expect(error.message).to end_with("got #{named}")
            expect(error.message).not_to include('pa55word')
          }
      end
    end

    it 'accepts the https scheme in any case, and an @ after the authority' do
      expect { norm(hosted.merge(resource_uri: 'HTTPS://mcp.example.com/mcp/@me')) }.not_to raise_error
    end

    it 'leaves http and userinfo to an endpoint that is not hosted' do
      local = { authenticator: authenticator, resource_uri: 'http://localhost:9292/mcp',
                authorization_servers: ['http://user@localhost:9393'] }

      expect(norm(local)[:resource_uri]).to eq('http://localhost:9292/mcp')
    end

    it 'refuses static tokens and an acknowledged open endpoint' do
      expect { norm(hosted.merge(auth_tokens: ['t'])) }.to raise_error(ArgumentError, /cannot both be set/)
      expect { norm(hosted.merge(allow_unauthenticated: true)) }.to raise_error(ArgumentError, /contradict/)
    end

    it 'must be exactly true or false' do
      expect { norm(hosted: 'true') }.to raise_error(ArgumentError, /hosted must be true or false/)
    end

    it 'is idempotent under the scope enable! applies' do
      once = norm(hosted)

      expect(norm(once, :explicit)).to eq(once)
    end
  end

  describe 'allowed_origins' do
    it 'normalizes case and accepts a single String' do
      expect(norm(allowed_origins: 'HTTPS://App.Example.com')[:allowed_origins]).to eq(['https://app.example.com'])
    end

    it 'accepts an empty list, which admits no browser origin' do
      expect(norm(allowed_origins: [])[:allowed_origins]).to eq([])
    end

    ['https://app.example.com/', 'https://app.example.com/path', 'app.example.com', '*', 'https://app.example.com?x=1', 7].each do |invalid|
      it "refuses #{invalid.inspect}" do
        expect { norm(allowed_origins: [invalid]) }.to raise_error(ArgumentError, %r{scheme://host\[:port\]})
      end
    end
  end

  describe 'request_state_secret' do
    it 'needs at least 32 bytes and does not print what it was given' do
      expect { norm(request_state_secret: 'too-short-to-use') }
        .to raise_error(ArgumentError) { |error| expect(error.message).not_to include('too-short-to-use') }
      expect(norm(request_state_secret: 's' * 32)[:request_state_secret]).to eq('s' * 32)
    end

    it 'is not printed when two spellings of it disagree' do
      first  = 'first-secret-0123456789abcdefghijkl'
      second = 'second-secret-0123456789abcdefghijk'

      [{ request_state_secret: first, mcp_request_state_secret: second },
       { request_state_secret: first, 'request_state_secret' => second }].each do |opts|
        expect { norm(opts) }.to raise_error(ArgumentError) { |error|
          expect(error.message).to include('Conflicting MCP options', '[REDACTED]')
          expect(error.message).not_to include(first, second)
        }
      end
    end

    it 'is redacted in the options Otto keeps' do
      otto = Otto.new(nil, mcp_request_state_secret: 's3cr3t' * 8)

      expect(otto.option.inspect).not_to include('s3cr3t')
    end
  end

  describe 'server_info, instructions and cache_ttl_ms' do
    it 'accepts Symbol or String keys for server_info' do
      expect(norm(server_info: { name: 'Onetime Secret', 'version' => '1.2.3', title: 'Secrets' })[:server_info])
        .to eq('name' => 'Onetime Secret', 'version' => '1.2.3', 'title' => 'Secrets')
    end

    [{}, { name: 'N' }, { name: 'N', version: 1 }, { name: ' ', version: '1' }, { name: 'N', version: '1', url: 'x' }, 'N 1'].each do |invalid|
      it "refuses #{invalid.inspect} as server_info" do
        expect { norm(server_info: invalid) }.to raise_error(ArgumentError, /server_info must be a Hash/)
      end
    end

    it 'refuses blank instructions and a negative or fractional ttl' do
      expect { norm(instructions: ' ') }.to raise_error(ArgumentError, /instructions must be a non-blank String/)
      expect { norm(cache_ttl_ms: -1) }.to raise_error(ArgumentError, /cache_ttl_ms must be an Integer of 0 or more/)
      expect { norm(cache_ttl_ms: 1.5) }.to raise_error(ArgumentError, /cache_ttl_ms must be an Integer of 0 or more/)
    end
  end
end
