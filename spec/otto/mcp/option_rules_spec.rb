# spec/otto/mcp/option_rules_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# The options that select the authenticator.
# spec/otto/mcp/options_spec.rb covers the options that predate them, and
# pins the canonical hash those produce.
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

    expect(norm({ mcp_authenticator: authenticator }, :constructor)[:authenticator]).to be(authenticator)
    expect(norm(mcp_authenticator: authenticator)[:authenticator]).to be(authenticator)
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
      otto = Otto.new(nil, authenticator: 'single sign-on', resource_uri: :any)

      expect(otto.mcp_server).to be_nil
      expect(otto.option).to include(authenticator: 'single sign-on', resource_uri: :any)
    end

    it 'still refuses an unknown mcp_ spelling' do
      expect { norm({ mcp_hostd: true }, :constructor) }.to raise_error(ArgumentError, /Unknown MCP option\(s\): :mcp_hostd/)
    end
  end

  it 'refuses two spellings of one option that disagree' do
    expect { norm(scopes_supported: %w[a], mcp_scopes_supported: %w[b]) }
      .to raise_error(ArgumentError, /Conflicting MCP options for scopes_supported/)
  end

  it 'is idempotent under the scope enable! applies, for a full configuration' do
    once = norm(protected_endpoint.merge(scopes_supported: %w[a]))

    expect(norm(once, :explicit)).to eq(once)
  end

  it 'reaches enable! intact from the mcp_ spellings given to Otto.new' do
    prefixed = protected_endpoint.merge(scopes_supported: %w[a]).transform_keys { |key| :"mcp_#{key}" }

    expect(norm(norm(prefixed, :constructor), :explicit)).to eq(norm(protected_endpoint.merge(scopes_supported: %w[a])))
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

    ['mcp.example.com', 'ftp://mcp.example.com', 'https://mcp.example.com/mcp#frag', '/mcp', 'https://', 42, 'not a uri'].each do |invalid|
      it "refuses #{invalid.inspect} as a resource URI" do
        expect { norm(protected_endpoint.merge(resource_uri: invalid)) }
          .to raise_error(ArgumentError, /resource_uri must be an absolute http or https URI without a fragment/)
      end
    end

    it 'refuses an empty or malformed list of authorization servers' do
      expect { norm(protected_endpoint.merge(authorization_servers: [])) }.to raise_error(ArgumentError, /authorization_servers must be/)
      expect { norm(protected_endpoint.merge(authorization_servers: ['auth.example.com'])) }
        .to raise_error(ArgumentError, /authorization_servers must be an absolute/)
    end
  end
end
