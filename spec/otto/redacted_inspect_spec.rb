# spec/otto/redacted_inspect_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'
require 'pp'

# Objects that hold secrets must not print them from #inspect. Ruby's native
# FrozenError message embeds the receiver's #inspect, and Otto's error handler
# logs error.message, so a write to a frozen config would otherwise put the
# secret in the log. Integration spec over several classes, not one.
# rubocop:disable-next RSpec/DescribeClass
RSpec.describe 'Secrets in #inspect output' do
  let(:csrf_secret)        { 'csrf-secret-value-0123456789abcdef' }
  let(:correlation_secret) { 'correlation-secret-value-0123456789' }
  let(:mcp_token)          { 'mcp-token-value-0123456789abcdef' }

  def frozen_error_message
    yield
    raise 'expected FrozenError'
  rescue FrozenError => e
    e.message
  end

  describe Otto::Security::Config do
    let(:config) do
      cfg = described_class.new
      cfg.csrf_secret = csrf_secret
      cfg
    end

    it 'redacts a configured CSRF secret' do
      expect(config.inspect).not_to include(csrf_secret)
      expect(config.inspect).to include('@csrf_secret=[REDACTED]')
    end

    it 'redacts a generated CSRF secret' do
      generated = described_class.new
      secret    = generated.instance_variable_get(:@csrf_secret)

      expect(generated.inspect).not_to include(secret)
      expect(generated.inspect).to include('@csrf_secret=[REDACTED]')
    end

    it 'keeps the Object#inspect shape and the other settings' do
      expect(config.inspect).to match(/\A#<Otto::Security::Config:0x\h+ @/)
      expect(config.inspect).to include('@csrf_token_key="_csrf_token"')
    end

    it 'keeps the secret out of the FrozenError message from a write after deep_freeze!' do
      config.deep_freeze!
      message = frozen_error_message { config.max_request_size = 1 }

      expect(message).to start_with("can't modify frozen Otto::Security::Config")
      expect(message).not_to include(csrf_secret)
    end

    it 'redacts MCP tokens and the correlation secret reachable from the config' do
      config.mcp_auth = Otto::MCP::Auth::TokenAuth.new([mcp_token])
      config.ip_privacy_config.correlation_secret = correlation_secret

      expect(config.inspect).not_to include(mcp_token)
      expect(config.inspect).not_to include(correlation_secret)
    end

    it 'keeps the secret out of the error log for a FrozenError raised in a request' do
      otto = Otto.new(nil)
      otto.security_config.csrf_secret = csrf_secret
      otto.freeze_configuration!
      error = frozen_error_message { otto.security_config.max_request_size = 1 }
      logged = []
      allow(Otto).to receive(:structured_log) { |_level, _message, data| logged << data }

      otto.handle_error(FrozenError.new(error), mock_rack_env(method: 'GET', path: '/'))

      expect(logged).not_to be_empty
      expect(logged.inspect).not_to include(csrf_secret)
    end
  end

  describe 'secrets the caller passed in' do
    it 'keeps the correlation secret out of a FrozenError from a write through its reader' do
      config = Otto::Privacy::Config.new(correlation_secret: +correlation_secret)
      config.deep_freeze!
      message = frozen_error_message { config.correlation_secret << 'x' }

      expect(message).not_to include(correlation_secret)
      expect(config.correlation_secret).to eq(correlation_secret)
    end

    it 'does not freeze the String given as the correlation secret' do
      given  = +correlation_secret
      config = Otto::Privacy::Config.new(correlation_secret: given)
      config.deep_freeze!

      expect(given).not_to be_frozen
    end

    it 'does not freeze the String given as the CSRF secret, and keeps signing with its value' do
      given  = +csrf_secret
      config = Otto::Security::Config.new
      config.csrf_secret = given
      token = config.generate_csrf_token('sess1')
      config.deep_freeze!

      expect(given).not_to be_frozen
      given << 'changed-later'
      expect(config.verify_csrf_token(token, 'sess1')).to be true
      expect(config.instance_variable_get(:@csrf_secret)).to be_frozen
      expect(config.instance_variable_get(:@csrf_secret).inspect).to eq('[REDACTED]')
    end
  end

  describe Otto::Privacy::Config do
    it 'redacts the correlation secret and keeps an unset one visible' do
      config = described_class.new(correlation_secret: correlation_secret)

      expect(config.inspect).not_to include(correlation_secret)
      expect(config.inspect).to include('@correlation_secret=[REDACTED]')
      expect(described_class.new.inspect).to include('@correlation_secret=nil')
    end

    it 'keeps the secret out of the FrozenError message from a write after deep_freeze!' do
      config = described_class.new(correlation_secret: correlation_secret)
      config.deep_freeze!
      message = frozen_error_message { config.octet_precision = 2 }

      expect(message).to start_with("can't modify frozen Otto::Privacy::Config")
      expect(message).not_to include(correlation_secret)
    end
  end

  describe Otto::MCP::Auth::TokenAuth do
    # Otto::Core::Freezable only shallow-freezes a TokenAuth, and a Set keeps
    # a String subclass key as given, so TokenAuth freezes its own state.
    it 'freezes its token Set and every token when built' do
      auth   = described_class.new([mcp_token, "#{mcp_token}-2"])
      tokens = auth.instance_variable_get(:@tokens)

      expect(tokens).to be_frozen
      expect(tokens).to all(be_frozen)
      expect(tokens.inspect).to eq('[REDACTED] (2)')
      env = { 'HTTP_AUTHORIZATION' => "Bearer #{mcp_token}" }
      expect(auth.authenticate(env)).to be true
    end

    it 'redacts the tokens and shows how many there are' do
      auth = described_class.new([mcp_token, "#{mcp_token}-2"])

      expect(auth.inspect).not_to include(mcp_token)
      expect(auth.inspect).to include('@tokens=[REDACTED] (2)')
    end
  end

  describe 'Otto with MCP bearer tokens' do
    let(:otto) do
      Otto.new(nil, mcp_enabled: true, mcp_http: true, mcp_validation: false,
                    mcp_rate_limiting: false, mcp_auth_tokens: [mcp_token])
    end

    it 'keeps the tokens out of Otto#inspect' do
      expect(otto.inspect).not_to include(mcp_token)
      # Hash#inspect prints `key: value` from Ruby 3.4 and `:key=>value` before.
      expect(otto.inspect).to match(/mcp_auth_tokens(: |=>)\[REDACTED\] \(1\)/)
    end

    it 'keeps the tokens out of the MCP server #inspect' do
      expect(otto.mcp_server.inspect).not_to include(mcp_token)
      expect(otto.mcp_server.inspect).to include('@auth_tokens=[REDACTED] (1)')
    end

    it 'prints an object reachable from itself once' do
      # Otto -> @mcp_server -> @otto_instance -> Otto
      expect(otto.inspect).to match(/#<Otto:0x\h+ \.\.\.>/)
    end

    it 'keeps the tokens out of the server and TokenAuth copies' do
      server_tokens = otto.mcp_server.instance_variable_get(:@auth_tokens)
      auth_tokens   = otto.security_config.mcp_auth.instance_variable_get(:@tokens)

      expect(server_tokens).not_to equal(otto.option[:mcp_auth_tokens])
      expect(server_tokens.inspect).not_to include(mcp_token)
      expect(auth_tokens.inspect).not_to include(mcp_token)
    end
  end

  describe 'Otto with an MCP authenticator' do
    let(:signing_key) { 'verifier-signing-key-0123456789abcdef' }
    let(:verifier_class) do
      Class.new do
        def initialize(key)
          @signing_key = key
        end

        def call(_token, _env) = nil
      end
    end
    let(:endpoint_options) do
      { protocol_versions: '2026-07-28', resource_uri: 'https://mcp.example.com/mcp',
        authorization_servers: ['https://auth.example.com'] }
    end

    {
      'Otto.new(mcp_authenticator:)' => lambda { |verifier, options|
        Otto.new(nil, mcp_http: true, mcp_rate_limiting: false, mcp_authenticator: verifier,
                      **options.transform_keys { |key| :"mcp_#{key}" })
      },
      'enable_mcp!(authenticator:)' => lambda { |verifier, options|
        Otto.new.tap { |app| app.enable_mcp!(enable_rate_limiting: false, authenticator: verifier, **options) }
      },
    }.each do |entry_point, build|
      context "when enabled with #{entry_point}" do
        let(:otto) { build.call(verifier_class.new(signing_key), endpoint_options) }

        it 'keeps the verifier out of #inspect and pp of the config, the server, the options and the auth object' do
          shown = [otto.security_config, otto.security_config.mcp_auth, otto.mcp_server, otto.option, otto]
                  .flat_map { |object| [object.inspect, object.pretty_inspect] }

          expect(otto.security_config.mcp_auth).to be_a(Otto::MCP::Auth::BearerAuth)
          expect(shown).to all(satisfy { |text| !text.include?(signing_key) })
        end

        it 'shows the auth object verifier as redacted' do
          expect(otto.security_config.mcp_auth.inspect).to include('@verifier=[REDACTED]')
        end
      end
    end

    it 'redacts both spellings of the authenticator in the option Hash' do
      options = Otto::Core::OptionHash.build(authenticator: verifier_class.new(signing_key),
        'mcp_authenticator' => verifier_class.new(signing_key))

      expect(options.inspect).not_to include(signing_key)
      expect(options.pretty_inspect).not_to include(signing_key)
    end
  end

  # The rate limit counter and the audit callable are the application's own
  # objects, and the caller limiter keeps an HMAC key derived from
  # request_state_secret.
  describe 'Otto with an MCP rate limit counter and audit callable' do
    let(:keeper_class) do
      Class.new do
        def initialize(password)
          @password = password
        end

        def call(*) = 1
      end
    end
    let(:state_secret) { 'mcp-state-secret-0123456789abcdef0123456789' }
    let(:digest_key)   { Otto::MCP::CallerLimiter.digest_key(state_secret) }
    let(:sentinels)    { %w[counter-password-0123456789 audit-password-0123456789] }

    def endpoint_options(prefix)
      {
           protocol_versions: '2026-07-28',
               authenticator: ->(_token, _env) {},
          rate_limit_counter: keeper_class.new(sentinels[0]),
                       audit: keeper_class.new(sentinels[1]),
        request_state_secret: state_secret,
      }.transform_keys { |key| :"#{prefix}#{key}" }
    end

    def secret_free?(text)
      sentinels.none? { |sentinel| text.include?(sentinel) } &&
        !text.include?(digest_key.inspect[1..-2]) && !text.b.include?(digest_key.b)
    end

    def shown(otto)
      settings = otto.mcp_server.protocol.settings
      [otto, otto.option, otto.mcp_server, otto.security_config, settings, settings.caller_limiter]
        .flat_map { |object| [object.inspect, object.pretty_inspect] }
    end

    {
      'Otto.new with Symbol keys' => lambda { |spec|
        Otto.new(nil, mcp_http: true, mcp_rate_limiting: false, **spec.endpoint_options('mcp_'))
      },
      'Otto.new with String keys' => lambda { |spec|
        Otto.new(nil, { 'mcp_http' => true, 'mcp_rate_limiting' => false }
          .merge(spec.endpoint_options('mcp_').transform_keys(&:to_s)))
      },
      'enable_mcp! with the bare spelling' => lambda { |spec|
        Otto.new.tap { |app| app.enable_mcp!(enable_rate_limiting: false, **spec.endpoint_options('')) }
      },
      'enable_mcp! with the mcp_ spelling' => lambda { |spec|
        Otto.new.tap { |app| app.enable_mcp!(mcp_rate_limiting: false, **spec.endpoint_options('mcp_')) }
      },
    }.each do |entry_point, build|
      context "when enabled with #{entry_point}" do
        let(:otto) { build.call(self) }

        it 'keeps the callables and the HMAC key out of #inspect and pp' do
          expect(otto.mcp_server.protocol.settings.caller_limiter).to be_a(Otto::MCP::CallerLimiter)
          expect(shown(otto)).to all(satisfy { |text| secret_free?(text) })
        end

        it 'keeps them out of the message of a FrozenError once the configuration is frozen' do
          otto.freeze_configuration!
          protocol = otto.mcp_server.protocol
          messages = [
            frozen_error_message { otto.option[:x] = 1 },
            frozen_error_message { otto.security_config.instance_variable_set(:@x, 1) },
            frozen_error_message { protocol.instance_variable_set(:@x, 1) },
            frozen_error_message { protocol.settings.instance_variable_set(:@x, 1) },
          ]

          expect(messages).to all(satisfy { |text| secret_free?(text) })
        end
      end
    end

    it 'shows the counter, the HMAC key and the audit callable as redacted' do
      otto     = Otto.new.tap { |app| app.enable_mcp!(enable_rate_limiting: false, **endpoint_options('')) }
      settings = otto.mcp_server.protocol.settings

      expect(settings.caller_limiter.inspect).to include('@counter=[REDACTED]', '@digest_key=[REDACTED]')
      expect(settings.inspect).to include('audit=[REDACTED]')
      expect(settings.pretty_inspect).to include('audit=[REDACTED]')
      expect(otto.option.inspect).not_to include('[REDACTED]')
    end

    it 'shows settings without an audit callable or a limiter as nil' do
      expect(Otto::MCP::Settings.default.inspect).to include('caller_limiter=nil', 'audit=nil')
      expect(Otto::MCP::Settings.default.pretty_inspect).to include('audit=nil')
    end

    it 'redacts both spellings of each callable in the option Hash' do
      options = Otto::Core::OptionHash.build(
        rate_limit_counter: keeper_class.new(sentinels[0]), 'mcp_rate_limit_counter' => keeper_class.new(sentinels[0]),
        audit: keeper_class.new(sentinels[1]), 'mcp_audit' => keeper_class.new(sentinels[1])
      )

      expect(secret_free?(options.inspect)).to be(true)
      expect(secret_free?(options.pretty_inspect)).to be(true)
    end
  end

  describe 'pretty_inspect (pp)' do
    it 'redacts the option Hash, including a plain token value assigned after construction' do
      otto = Otto.new(nil, mcp_auth_tokens: [mcp_token])
      expect(otto.option.pretty_inspect).not_to include(mcp_token)
      expect(otto.option.pretty_inspect).to match(/mcp_auth_tokens(: |=>)\[REDACTED\] \(1\)/)

      otto.option[:mcp_auth_tokens] = 'late-token-value-0123456789'
      expect(otto.option.pretty_inspect).not_to include('late-token-value-0123456789')
    end

    it 'redacts a token list and a multi-line token' do
      list  = Otto::Core::RedactedInspect.secret([mcp_token])
      token = Otto::Core::RedactedInspect.secret("first-line-secret\nsecond-line-secret")

      expect(list.pretty_inspect).to eq("[REDACTED] (1)\n")
      expect(token.pretty_inspect).to eq("[REDACTED]\n")
    end

    it 'redacts Otto, the security config and the privacy config' do
      otto = Otto.new(nil, mcp_auth_tokens: [mcp_token])
      otto.security_config.csrf_secret = csrf_secret
      otto.security_config.ip_privacy_config.correlation_secret = correlation_secret

      shown = otto.pretty_inspect + otto.security_config.pretty_inspect
      expect(shown).not_to include(mcp_token)
      expect(shown).not_to include(csrf_secret)
      expect(shown).not_to include(correlation_secret)
    end
  end

  describe 'the Otto.new debug log line' do
    around do |example|
      original = Otto.debug
      Otto.debug = true
      example.run
    ensure
      Otto.debug = original
    end

    it 'logs the options without the MCP tokens' do
      lines = []
      allow(Otto.logger).to receive(:debug) { |message = nil, &block| lines << (message || block&.call).to_s }

      Otto.new(nil, mcp_enabled: true, mcp_http: true, mcp_validation: false,
                    mcp_rate_limiting: false, mcp_auth_tokens: [mcp_token])

      new_otto = lines.grep(/new Otto:/)
      expect(new_otto.size).to eq(1)
      expect(new_otto.first).to include('[REDACTED] (1)')
      expect(lines.join("\n")).not_to include(mcp_token)
    end
  end

  # freeze_configuration! deep-freezes @option and the token list in it. MCP is
  # left disabled here so the freeze does not depend on the MCP middleware;
  # @option keeps the tokens either way.
  describe 'the frozen option Hash of an Otto instance' do
    let(:otto) do
      instance = Otto.new(nil, mcp_auth_tokens: [mcp_token])
      instance.freeze_configuration!
      instance
    end

    it 'keeps the tokens out of the FrozenError from a write to the Hash' do
      message = frozen_error_message { otto.option[:x] = 1 }

      expect(message).to start_with("can't modify frozen")
      expect(message).not_to include(mcp_token)
    end

    it 'keeps the tokens out of the FrozenError from a write to the token list' do
      message = frozen_error_message { otto.option[:mcp_auth_tokens] << 'y' }

      expect(message).to start_with("can't modify frozen")
      expect(message).not_to include(mcp_token)
    end

    it 'keeps the token out of the FrozenError from a write to one token' do
      message = frozen_error_message { otto.option[:mcp_auth_tokens].first << 'y' }

      expect(message).to start_with("can't modify frozen")
      expect(message).not_to include(mcp_token)
    end

    it 'keeps a single String token out of the FrozenError from a write to it' do
      single = Otto.new(nil, mcp_auth_tokens: mcp_token)
      single.freeze_configuration!
      message = frozen_error_message { single.option[:mcp_auth_tokens] << 'y' }

      expect(message).not_to include(mcp_token)
      expect(single.option[:mcp_auth_tokens]).to eq(mcp_token)
      expect(single.option[:mcp_auth_tokens]).to be_a(String)
    end

    context 'with the tokens given as a Set' do
      let(:otto) do
        instance = Otto.new(nil, mcp_auth_tokens: Set[mcp_token])
        instance.freeze_configuration!
        instance
      end

      it 'keeps a Set that prints no token' do
        tokens = otto.option[:mcp_auth_tokens]

        expect(tokens).to be_a(Set)
        expect(tokens).to eq(Set[mcp_token])
        expect(tokens).to include(mcp_token)
        expect([tokens.inspect, tokens.to_s, tokens.pretty_inspect].join).not_to include(mcp_token)
        expect(tokens.inspect).to eq('[REDACTED] (1)')
      end

      it 'keeps the tokens out of the FrozenError from a write to the Set' do
        message = frozen_error_message { otto.option[:mcp_auth_tokens] << 'y' }

        expect(message).to start_with("can't modify frozen")
        expect(message).not_to include(mcp_token)
      end

      it 'keeps the token out of the FrozenError from a write to one token' do
        message = frozen_error_message { otto.option[:mcp_auth_tokens].first << 'y' }

        expect(message).to start_with("can't modify frozen")
        expect(message).not_to include(mcp_token)
      end
    end

    it 'wraps tokens assigned with []= or store after construction' do
      late = Otto.new(nil)
      late.option[:mcp_auth_tokens] = ["#{mcp_token}-a"]
      late.option.store('auth_tokens', "#{mcp_token}-b")
      late.freeze_configuration!

      messages = [
        frozen_error_message { late.option[:mcp_auth_tokens] << 'y' },
        frozen_error_message { late.option[:mcp_auth_tokens].first << 'y' },
        frozen_error_message { late.option['auth_tokens'] << 'y' },
      ]
      expect(messages.join).not_to include(mcp_token)
      expect(late.option[:mcp_auth_tokens]).to eq(["#{mcp_token}-a"])
      expect(late.option['auth_tokens']).to eq("#{mcp_token}-b")
    end

    # Every Hash method that can put a value under a key, including the ones
    # implemented in C that do not call #[]=.
    {
      '[]=' => ->(opts, tokens) { opts[:mcp_auth_tokens] = tokens },
      'store' => ->(opts, tokens) { opts.store(:mcp_auth_tokens, tokens) },
      'merge!' => ->(opts, tokens) { opts.merge!(mcp_auth_tokens: tokens) },
      'merge! with a block' => lambda { |opts, tokens|
        opts[:mcp_auth_tokens] = ['old']
        opts.merge!({ mcp_auth_tokens: tokens }) { |_key, _old, new| new }
      },
      'update' => ->(opts, tokens) { opts.update('mcp_auth_tokens' => tokens) },
      'replace' => ->(opts, tokens) { opts.replace(opts.to_h.merge(auth_tokens: tokens)) },
      'transform_values!' => lambda { |opts, tokens|
        opts[:mcp_auth_tokens] = 'placeholder'
        opts.transform_values! { |value| value == 'placeholder' ? tokens : value }
      },
      'transform_keys!' => lambda { |opts, tokens|
        opts[:staged_tokens] = tokens
        opts.transform_keys!(staged_tokens: :mcp_auth_tokens)
      },
    }.each do |writer, write|
      it "wraps tokens stored with #{writer} after construction" do
        late = Otto.new(nil)
        write.call(late.option, ["#{mcp_token}-w"])
        key = late.option.keys.find { |k| Otto::Core::OptionHash.secret_keys.include?(k) }
        late.freeze_configuration!

        messages = [
          frozen_error_message { late.option[key] << 'y' },
          frozen_error_message { late.option[key].first << 'y' },
          frozen_error_message { late.option[:x] = 1 },
        ]
        expect(messages.join).not_to include(mcp_token)
        expect(late.option[key]).to eq(["#{mcp_token}-w"])
      end
    end

    it 'still reads like the Hash and Array it was' do
      tokens = otto.option[:mcp_auth_tokens]

      expect(otto.option).to be_a(Hash)
      expect(otto.option[:locale]).to eq('en')
      expect(tokens).to be_a(Array)
      expect(tokens).to eq([mcp_token])
      expect([mcp_token]).to eq(tokens)
      expect(tokens).to include(mcp_token)
      expect(tokens.to_a).to eq([mcp_token])
      expect(tokens.map(&:to_s)).to eq([mcp_token])
      expect("#{tokens.first}").to eq(mcp_token) # rubocop:disable Style/RedundantInterpolation
    end
  end

  describe Otto::Security::Authentication::Strategies::APIKeyStrategy do
    it 'keeps the configured keys out of #inspect (it stores digests in a closure)' do
      strategy = described_class.new(api_keys: ['api-key-value-0123456789'])

      expect(strategy.inspect).not_to include('api-key-value-0123456789')
    end
  end
end
