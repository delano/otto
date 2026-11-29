# spec/otto/mcp/option_rules_request_guards_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# caller_rate_limits, rate_limit_counter, max_body_bytes, audit and
# input_request_origins as Otto::MCP::Options.normalize reads them.
# spec/otto/mcp/option_rules_spec.rb checks for every extended option that a
# bare spelling in Otto.new and a supplied nil are refused.
RSpec.describe Otto::MCP::OptionRules do
  let(:authenticator) { ->(_token, _env) {} }
  let(:counter)       { ->(_key, _period) { 1 } }
  let(:hosted) do
    { hosted: true, authenticator: authenticator, resource_uri: 'https://mcp.example.com/mcp',
      authorization_servers: ['https://auth.example.com'], rate_limit_counter: counter,
      request_state_secret: 'request-state-secret-0123456789abcdef' }
  end

  def norm(opts, scope = :explicit)
    Otto::MCP::Options.normalize(opts, scope)
  end

  it 'emits none of them unless supplied' do
    expect(norm({}).keys & %i[caller_rate_limits rate_limit_counter max_body_bytes audit input_request_origins]).to be_empty
  end

  it 'reads them from Otto.new under their mcp_ spelling' do
    canonical = norm({ mcp_authenticator: authenticator, mcp_caller_rate_limits: { requests_per_minute: 5 },
                       mcp_rate_limit_counter: counter, mcp_max_body_bytes: 4096, mcp_audit: counter,
                       mcp_input_request_origins: ['https://app.example.com'] }, :constructor)

    expect(canonical).to include(caller_rate_limits: { requests_per_minute: 5, tool_calls_per_minute: 20 },
      rate_limit_counter: counter, max_body_bytes: 4096, audit: counter, input_request_origins: ['https://app.example.com'])
  end

  it 'is idempotent under the scope enable! applies' do
    once = norm(authenticator: authenticator, caller_rate_limits: { 'tenant_requests_per_minute' => 50 }, rate_limit_counter: counter,
                max_body_bytes: 4096, audit: counter, input_request_origins: ['HTTPS://App.example.com:443'])

    expect(norm(once, :explicit)).to eq(once)
  end

  it 'does not print the counter or the audit callable in a conflict' do
    expect { norm(audit: counter, mcp_audit: authenticator) }
      .to raise_error(ArgumentError, 'Conflicting MCP options for audit: :audit=[REDACTED], :mcp_audit=[REDACTED]')
    expect { norm(rate_limit_counter: counter, mcp_rate_limit_counter: authenticator) }
      .to raise_error(ArgumentError, /Conflicting MCP options for rate_limit_counter: .*\[REDACTED\]/)
  end

  describe 'caller_rate_limits' do
    it 'merges the limits given over the defaults, with String or Symbol keys' do
      expect(norm(authenticator: authenticator, caller_rate_limits: { 'tool_calls_per_minute' => 3, tenant_requests_per_minute: 90 })[:caller_rate_limits])
        .to eq(requests_per_minute: 120, tool_calls_per_minute: 3, tenant_requests_per_minute: 90)
    end

    it 'accepts false to turn them off' do
      expect(norm(authenticator: authenticator, caller_rate_limits: false)[:caller_rate_limits]).to be(false)
    end

    [true, 120, { requests_per_minute: 0 }, { requests_per_minute: 1.5 }, { per_hour: 10 }, { 'requests_per_minute' => '5' }].each do |invalid|
      it "refuses #{invalid.inspect}" do
        expect { norm(authenticator: authenticator, caller_rate_limits: invalid) }
          .to raise_error(ArgumentError, /caller_rate_limits must be false or a Hash of requests_per_minute, tool_calls_per_minute/)
      end
    end

    it 'needs an authenticator, since it counts verified callers' do
      expect { norm(caller_rate_limits: { requests_per_minute: 5 }) }
        .to raise_error(ArgumentError, /caller_rate_limits apply to an authenticator/)
      expect { norm(auth_tokens: ['t'], rate_limit_counter: counter) }
        .to raise_error(ArgumentError, /rate_limit_counter apply to an authenticator/)
      expect(norm(caller_rate_limits: false)[:caller_rate_limits]).to be(false)
    end
  end

  describe 'rate_limit_counter' do
    it 'must respond to #call(key, period_seconds)' do
      expect { norm(authenticator: authenticator, rate_limit_counter: :redis) }
        .to raise_error(ArgumentError, /rate_limit_counter must respond to #call\(key, period_seconds\), got Symbol/)
    end

    it 'contradicts caller_rate_limits: false' do
      expect { norm(authenticator: authenticator, caller_rate_limits: false, rate_limit_counter: counter) }
        .to raise_error(ArgumentError, /rate_limit_counter and caller_rate_limits: false contradict each other/)
    end
  end

  describe 'on a hosted endpoint' do
    it 'keeps caller rate limits and the body limit on' do
      expect { norm(**hosted.except(:rate_limit_counter), caller_rate_limits: false, max_body_bytes: false) }
        .to raise_error(ArgumentError, /hosted: true refuses caller_rate_limits: false and max_body_bytes: false/)
    end

    it 'accepts limits of its own and https input_request_origins' do
      expect(norm(**hosted, caller_rate_limits: { tool_calls_per_minute: 5 }, max_body_bytes: 8192,
                            input_request_origins: ['https://app.example.com'])).to include(max_body_bytes: 8192)
    end
  end
end
