# spec/otto/mcp/input_required_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

RSpec.describe Otto::MCP::InputRequired do
  let(:arguments) { { url: 'https://example.com/handoffs/pending', message: 'Enter the secret on example.com.' } }

  it 'builds a URL elicitation request under the given key' do
    required = described_class.url('handoff', **arguments, state: { 'operation_id' => 'op_1' })

    expect(required.requests).to eq('handoff' => {
                                      'method' => 'elicitation/create',
                                      'params' => { 'mode' => 'url', 'url' => 'https://example.com/handoffs/pending', 'message' => 'Enter the secret on example.com.' },
                                    })
    expect(required.state).to eq('operation_id' => 'op_1')
    expect(required.ttl).to eq(described_class::DEFAULT_TTL)
    expect(required.required_capabilities).to eq('elicitation' => { 'url' => {} })
  end

  it 'accepts a state up to MAX_STATE_BYTES of JSON, which still fits when sealed' do
    largest = { 'k' => 'a' * (described_class::MAX_STATE_BYTES - 8) }
    codec   = Otto::MCP::RequestState.new('s' * 32)

    required = described_class.url('handoff', **arguments, state: largest)
    sealed   = codec.seal(required.state, binding: 'b', ttl: 60)

    expect(JSON.generate(largest).bytesize).to eq(described_class::MAX_STATE_BYTES)
    expect(codec.open(sealed, binding: 'b')).to eq(largest)
  end

  it 'refuses a larger state when the request is built, not when the client retries' do
    expect { described_class.url('handoff', **arguments, state: { 'k' => 'a' * described_class::MAX_STATE_BYTES }) }
      .to raise_error(ArgumentError, /state must be at most 8192 bytes of JSON/)
  end

  it 'has an empty state when none is given' do
    expect(described_class.url('handoff', **arguments).state).to eq({})
  end

  {
    'a blank key' => [' ', {}],
    'a non-String key' => [:handoff, {}],
    'a relative URL' => ['k', { url: '/handoffs/pending' }],
    'a URL with another scheme' => ['k', { url: 'javascript:alert(1)' }],
    'a URL with no host' => ['k', { url: 'https:///path' }],
    'a URL that does not parse' => ['k', { url: 'https://exa mple.com' }],
    'a URL with a user name and password' => ['k', { url: 'https://user:pass@example.com/p' }],
    'a URL with a user name' => ['k', { url: 'https://example.com@evil.example/p' }],
    'a URL with an empty user name' => ['k', { url: 'https://@example.com/p' }],
    'a blank message' => ['k', { message: '' }],
    'a state that is not a Hash' => ['k', { state: 'op_1' }],
    'a ttl of zero' => ['k', { ttl: 0 }],
    'a ttl over the maximum' => ['k', { ttl: described_class::MAX_TTL + 1 }],
  }.each do |label, (key, overrides)|
    it "refuses #{label}" do
      expect { described_class.url(key, **arguments, **overrides) }.to raise_error(ArgumentError, /MCP input request/)
    end
  end

  it 'says why a URL with userinfo is refused' do
    expect { described_class.url('k', **arguments, url: 'https://u:p@example.com/') }
      .to raise_error(ArgumentError, 'MCP input request url must not contain a user name or password')
  end

  it 'accepts an @ in the path or query' do
    expect { described_class.url('k', **arguments, url: 'https://example.com/p?email=a@example.com') }.not_to raise_error
  end

  describe '.origin' do
    it 'is the scheme and host in lower case, with a port only when it is not the default' do
      expect(described_class.origin('HTTPS://Example.COM:443/a')).to eq('https://example.com')
      expect(described_class.origin('http://example.com:80')).to eq('http://example.com')
      expect(described_class.origin('https://example.com:8443/a?b')).to eq('https://example.com:8443')
      expect(described_class.origin('https://[::1]:8443/')).to eq('https://[::1]:8443')
    end
  end
end
