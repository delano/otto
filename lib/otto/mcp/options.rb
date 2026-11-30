# lib/otto/mcp/options.rb
#
# frozen_string_literal: true

require_relative 'option_rules'

class Otto
  module MCP
    # Normalization of MCP configuration options.
    #
    # Otto.new and Otto#enable_mcp! historically accepted different spellings
    # of the same settings and the constructor dropped all but the endpoint
    # (issue #258). Every path now funnels through {.normalize}.
    #
    # One vocabulary: the canonical keys, their +mcp_+-prefixed variants (the
    # constructor needs a namespace inside an options hash that also
    # configures the rest of Otto), and +tool_calls_per_minute+, which is the
    # name the rate-limiting middleware itself uses. Bare generic names such
    # as +endpoint+, +validation+ and +rate_limiting+ are NOT accepted:
    # +rate_limiting:+ is Otto's own general rate-limiting option (a Hash),
    # and the others were documented before #258 but never read.
    #
    # Two strictness rules, selected with the +scope+ argument:
    #
    # +:constructor+ (used by Otto.new / #configure_mcp)
    #   The constructor forwards its ENTIRE options hash here, most of which
    #   configures things other than MCP, so unrecognized keys are ignored.
    #   Unknown +mcp_+-prefixed keys still fail loud, since such a key can
    #   only have been meant for MCP.
    #
    # +:explicit+ (used by Otto#enable_mcp!)
    #   The caller is configuring MCP and nothing else, so any unrecognized
    #   key raises. That turns +enable_mcp!(auth_token: 'x')+ — a
    #   singular-vs-plural typo that silently left the endpoint open — into a
    #   boot failure.
    #
    # The +mcp_+-prefixed gating keys (+mcp_enabled+, +mcp_http+, +mcp_stdio+)
    # decide *whether* MCP is enabled and are read by the constructor itself
    # (Otto::Core::Configuration#configure_mcp) through {.gating_options}. The
    # +:constructor+ scope tolerates them; the +:explicit+ scope rejects them,
    # because +enable_mcp!(mcp_http: false)+ would otherwise be accepted and
    # still mount the endpoint. Their values must be exactly +true+ or
    # +false+: the constructor disables the endpoint on +mcp_http == false+,
    # so a String +"false"+ (from +ENV.fetch+ or YAML) or +nil+ (from an
    # unset +ENV[...]+) would otherwise mount it.
    #
    # Keys may be Strings or Symbols; they are symbolized before anything is
    # read, so +"auth_tokens" => [...]+ configures authentication exactly like
    # +auth_tokens:+. A String key and its Symbol twin are two spellings of one
    # option and conflict when their values differ.
    #
    # Both scopes accept the canonical output of {.normalize}, so normalization
    # is idempotent under either.
    #
    # The options in {EXTENDED_ALIASES} select the protocol revisions, the
    # authenticator, the hosted profile and the request guards. {.normalize} emits one of them
    # only when it was supplied, so the canonical hash for options that
    # predate them is unchanged. {Otto::MCP::OptionRules} validates their
    # values and the combinations they allow.
    #
    # The +:constructor+ scope reads those options from their +mcp_+
    # spellings only, and raises on a bare spelling. A bare +hosted:+ in the
    # hash given to Otto.new may be an application's own option, so it is
    # not read as MCP's; dropping it would leave the endpoint without what
    # +hosted:+ or +authenticator:+ asked for. Normalization of a hash that
    # has them is idempotent under +:explicit+, which is the scope
    # {Otto::MCP::Server#enable!} applies to the canonical hash.
    module Options
      # Canonical MCP option keys and every accepted alias.
      # @api private
      OPTION_ALIASES = {
                http_endpoint: %i[http_endpoint mcp_endpoint],
                  auth_tokens: %i[auth_tokens mcp_auth_tokens],
            enable_validation: %i[enable_validation mcp_validation],
         enable_rate_limiting: %i[enable_rate_limiting mcp_rate_limiting],
          requests_per_minute: %i[requests_per_minute mcp_requests_per_minute],
             tools_per_minute: %i[tools_per_minute tool_calls_per_minute mcp_tool_calls_per_minute],
        allow_unauthenticated: %i[allow_unauthenticated mcp_allow_unauthenticated],
      }.freeze

      # Options that have no entry in {OPTION_DEFAULTS}: absent from the
      # canonical hash unless supplied. Same alias rule as {OPTION_ALIASES}.
      # @api private
      EXTENDED_ALIASES = {
                protocol_versions: %i[protocol_versions mcp_protocol_versions],
                           hosted: %i[hosted mcp_hosted],
                    authenticator: %i[authenticator mcp_authenticator],
                     resource_uri: %i[resource_uri mcp_resource_uri],
            authorization_servers: %i[authorization_servers mcp_authorization_servers],
                 scopes_supported: %i[scopes_supported mcp_scopes_supported],
                   implied_scopes: %i[implied_scopes mcp_implied_scopes],
                  allowed_origins: %i[allowed_origins mcp_allowed_origins],
             request_state_secret: %i[request_state_secret mcp_request_state_secret],
                      server_info: %i[server_info mcp_server_info],
                     instructions: %i[instructions mcp_instructions],
                     cache_ttl_ms: %i[cache_ttl_ms mcp_cache_ttl_ms],
               caller_rate_limits: %i[caller_rate_limits mcp_caller_rate_limits],
               rate_limit_counter: %i[rate_limit_counter mcp_rate_limit_counter],
        refused_tokens_per_minute: %i[refused_tokens_per_minute mcp_refused_tokens_per_minute],
                   max_body_bytes: %i[max_body_bytes mcp_max_body_bytes],
                            audit: %i[audit mcp_audit],
            input_request_origins: %i[input_request_origins mcp_input_request_origins],
      }.freeze

      # Every canonical key and its aliases.
      # @api private
      ALL_ALIASES = OPTION_ALIASES.merge(EXTENDED_ALIASES).freeze

      # The spellings read from the hash given to Otto.new: every spelling of
      # the options in {OPTION_ALIASES}, and the +mcp_+ spelling of the rest.
      # @api private
      CONSTRUCTOR_ALIASES = OPTION_ALIASES.merge(
        EXTENDED_ALIASES.transform_values { |names| names.select { |name| name.start_with?('mcp_') }.freeze }
      ).freeze

      # The endpoint paths Otto routes as exactly that path: +/+, or
      # +/+-separated segments of letters, digits, +-+, +.+, +_+ and +~+,
      # with an optional trailing +/+. Otto::Route compiles a path into a
      # regular expression and escapes only some characters, so a +:name+
      # segment, +*+, or a character such as +?+, +[+ or +|+ makes it match
      # other paths too.
      # @api private
      LITERAL_PATH = %r{\A(?:/|(?:/[A-Za-z0-9._~-]+)+/?)\z}

      # @api private
      SCOPES = %i[constructor explicit].freeze

      # Canonical defaults applied when no alias supplies a value.
      # @api private
      OPTION_DEFAULTS = {
                http_endpoint: '/_mcp',
                  auth_tokens: [].freeze,
            enable_validation: true,
         enable_rate_limiting: true,
        allow_unauthenticated: false,
      }.freeze

      # The limits per IP address when they are not given. They depend on
      # whether the endpoint counts each verified caller, which is known only
      # once a counter is found, so {Otto::MCP::Server#enable!} applies them
      # with {.per_ip_limits} rather than {.normalize}.
      # @api private
      PER_IP_DEFAULTS = {
        requests_per_minute: 60,
           tools_per_minute: 20,
      }.freeze

      # The limits per IP address of an endpoint that counts each verified
      # caller. They count every request before the caller is known, so
      # callers whose client reaches the endpoint from one shared address
      # share them. The request limit is five times the default request limit
      # per caller, and tool calls are counted per caller and tenant only.
      # @api private
      PER_IP_DEFAULTS_WITH_CALLER_LIMITS = {
        requests_per_minute: 600,
           tools_per_minute: false,
      }.freeze

      # +mcp_+-prefixed constructor keys that gate *whether* MCP is enabled
      # rather than configure the server. Otto.new reads them itself, so the
      # :constructor scope tolerates them (and never emits them). #enable_mcp!
      # cannot honour them, so the :explicit scope rejects them.
      # @api private
      GATING_KEYS = %i[mcp_enabled mcp_http mcp_stdio].freeze

      # Every key {.normalize} recognizes, per scope.
      # @api private
      RECOGNIZED_KEYS = {
        constructor: (CONSTRUCTOR_ALIASES.values.flatten + GATING_KEYS).freeze,
           explicit: ALL_ALIASES.values.flatten.freeze,
      }.freeze

      # Normalize a constructor- or #enable_mcp!-style option hash into the
      # single canonical shape consumed by {Otto::MCP::Server#enable!}.
      #
      # +scope+ is positional, not a keyword, so a brace-less hash at the call
      # site (+normalize(auth_tokens: ['t'])+) binds to +opts+ as intended.
      #
      # @param opts [Hash] raw options; String and Symbol keys are equivalent
      # @param scope [Symbol] :explicit (strict; the default) or :constructor
      #   (permissive about non-MCP keys)
      # @return [Hash] canonical hash with keys :http_endpoint, :auth_tokens,
      #   :enable_validation, :enable_rate_limiting, :allow_unauthenticated,
      #   :requests_per_minute and :tools_per_minute when supplied (see
      #   {.per_ip_limits}), and each key of {EXTENDED_ALIASES} that was
      #   supplied
      # @raise [ArgumentError] on an unrecognized key, conflicting aliases or
      #   String/Symbol spellings, values of the wrong type, auth tokens
      #   supplied but empty/blank, or a combination
      #   {Otto::MCP::OptionRules.check!} refuses
      def self.normalize(opts = {}, scope = :explicit)
        raise ArgumentError, "Unknown MCP option scope #{scope.inspect}; expected one of #{SCOPES.inspect}" unless SCOPES.include?(scope)

        opts = symbolize_keys(opts.to_h)
        reject_unrecognized_keys!(opts, scope)
        reject_bare_extended_keys!(opts) if scope == :constructor

        canonical = OPTION_DEFAULTS.dup
        (scope == :constructor ? CONSTRUCTOR_ALIASES : ALL_ALIASES).each do |key, key_aliases|
          supplied = key_aliases.select { |a| opts.key?(a) }
          next if supplied.empty?

          values = supplied.map { |a| opts[a] }
          raise_conflict!(key, supplied.map { |a| [a, opts[a]] }) if values.uniq.size > 1

          canonical[key] = coerce_option(key, values.first)
        end

        OptionRules.check!(canonical)
        canonical
      end

      # @param canonical [Hash] options from {.normalize}
      # @param caller_limits [Boolean] whether the endpoint counts each
      #   verified caller
      # @return [Hash] +:requests_per_minute+ and +:tools_per_minute+, the
      #   values given or the defaults for the endpoint
      # @api private
      def self.per_ip_limits(canonical, caller_limits:)
        defaults = caller_limits ? PER_IP_DEFAULTS_WITH_CALLER_LIMITS : PER_IP_DEFAULTS
        defaults.merge(canonical.slice(*defaults.keys))
      end

      # Read the constructor-only gating keys (+mcp_enabled+, +mcp_http+,
      # +mcp_stdio+) with the same String/Symbol tolerance as {.normalize}.
      #
      # Otto.new decides *whether* to enable MCP from these before it
      # normalizes the rest, and it used to read them as raw Symbol keys, so
      # +Otto.new(nil, "mcp_enabled" => true)+ silently did nothing while the
      # String-keyed +"auth_tokens"+ beside it was documented as accepted.
      #
      # Every gating value present must be exactly +true+ or +false+.
      # #configure_mcp disables the HTTP endpoint only on +mcp_http == false+,
      # so +mcp_http: ENV.fetch('MCP_HTTP', 'false')+ (a String, truthy) or
      # +mcp_http: ENV['MCP_HTTP']+ with the variable unset (+nil+, not
      # +false+) would each mount the endpoint the caller meant to disable.
      # An explicit +nil+ is rejected rather than treated as absent for that
      # reason, matching the other boolean options and +auth_tokens: nil+.
      #
      # @param opts [Hash, nil] raw constructor options
      # @return [Hash{Symbol=>Boolean}] the gating keys present in +opts+
      # @raise [ArgumentError] when a String key and its Symbol twin disagree,
      #   or when a gating value is anything but +true+ or +false+ (including
      #   the Strings +"true"+ / +"false"+, Integers and +nil+)
      def self.gating_options(opts)
        gating = symbolize_keys(opts.to_h).slice(*GATING_KEYS)
        gating.each { |key, value| coerce_boolean!(key, value) }
        gating
      end

      # Symbolize option keys once, so String-keyed options configure the
      # server instead of passing the unrecognized-key guard (which already
      # symbolized) and then being ignored by normalization — which is how
      # +enable_mcp!("auth_tokens" => [...])+ served the endpoint without
      # authentication.
      #
      # A String key and its Symbol twin are two spellings of one option: equal
      # values collapse, differing values conflict. Keys that cannot be
      # symbolized are kept as-is for the unrecognized-key guard.
      # @api private
      def self.symbolize_keys(opts)
        seen = {} # symbolized key => [original spelling, value]
        opts.each do |key, value|
          sym = key.respond_to?(:to_sym) ? key.to_sym : key
          raise_conflict!(sym, [seen[sym], [key, value]]) if seen.key?(sym) && seen[sym].last != value

          seen[sym] = [key, value]
        end

        seen.transform_values(&:last)
      end
      private_class_method :symbolize_keys

      # Every spelling of the options whose values a conflict error does not
      # print: bearer tokens, key material, and the callables, whose #inspect
      # can show what they were built with.
      # @api private
      SECRET_SPELLINGS = ALL_ALIASES.values_at(:auth_tokens, :request_state_secret, :authenticator, :rate_limit_counter,
        :audit).flatten.freeze

      # @api private
      def self.raise_conflict!(key, spellings)
        secret = SECRET_SPELLINGS.include?(key)
        shown  = spellings.map { |spelling, value| "#{spelling.inspect}=#{secret ? '[REDACTED]' : value.inspect}" }

        raise ArgumentError, "Conflicting MCP options for #{key}: #{shown.join(', ')}"
      end
      private_class_method :raise_conflict!

      # Reject keys the given scope cannot accept.
      #
      # :explicit rejects anything unrecognized, including the constructor-only
      # gating keys, which it explains by name. :constructor rejects only
      # unrecognized +mcp_+-prefixed keys, because it is handed Otto's whole
      # options hash and most keys legitimately belong to other subsystems.
      # @api private
      def self.reject_unrecognized_keys!(opts, scope)
        recognized = RECOGNIZED_KEYS.fetch(scope)
        unknown    = opts.keys.reject { |k| recognized.include?(k) }
        unknown.select! { |k| k.to_s.start_with?('mcp_') } if scope == :constructor
        return if unknown.empty?

        message = "Unknown MCP option(s): #{unknown.map(&:inspect).join(', ')}. "
        gating  = unknown & GATING_KEYS
        unless gating.empty?
          message += "#{gating.map(&:inspect).join(', ')} gate whether MCP is enabled and are " \
                     'constructor-only: pass them to Otto.new. #enable_mcp! always enables the ' \
                     'HTTP endpoint, so it cannot honour them. '
        end

        raise ArgumentError,
              message + "Recognized MCP options (#{scope}): #{recognized.map(&:inspect).join(', ')}"
      end
      private_class_method :reject_unrecognized_keys!

      # Otto.new reads the options in {EXTENDED_ALIASES} only under their
      # +mcp_+ spelling, and is called with MCP enabled. A bare
      # +authenticator:+ or +hosted:+ beside it would otherwise be dropped,
      # and the endpoint would come up without the authentication or the
      # hosted checks it was meant to have.
      # @api private
      def self.reject_bare_extended_keys!(opts)
        bare = EXTENDED_ALIASES.keys & opts.keys
        return if bare.empty?

        raise ArgumentError,
              "Otto.new reads MCP option(s) #{bare.map { |key| "#{key}:" }.join(', ')} only as " \
              "#{bare.map { |key| "mcp_#{key}:" }.join(', ')}. Use that spelling, or pass the options to " \
              'enable_mcp!. While MCP is enabled, an application cannot keep an option of its own ' \
              'under one of these names in the hash given to Otto.new.'
      end
      private_class_method :reject_bare_extended_keys!

      # @api private
      def self.positive_integer!(key, value, alternative = '')
        return value if value.is_a?(Integer) && value.positive?

        raise ArgumentError, "MCP #{key} must be a positive Integer#{alternative}, got #{value.inspect}"
      end
      private_class_method :positive_integer!

      # @api private
      def self.coerce_option(key, value)
        case key
        when :auth_tokens
          coerce_auth_tokens!(value)
        when :enable_validation, :enable_rate_limiting, :allow_unauthenticated
          coerce_boolean!(key, value)
        when :requests_per_minute
          positive_integer!(key, value)
        when :tools_per_minute
          # false leaves tool calls out of the limits per IP address.
          value == false ? value : positive_integer!(key, value, ' or false')
        when :http_endpoint
          unless value.is_a?(String) && value.start_with?('/')
            raise ArgumentError,
                  "MCP http_endpoint must be a String path starting with '/', got #{value.inspect}"
          end

          # The router would match any other path as a pattern, while the MCP
          # authentication, validation and rate-limit guards compare the path
          # exactly. A request for /acme/mcp would reach an endpoint at
          # /:tenant/mcp, and one for /mcp an endpoint at /mcp/?, without
          # passing any of them.
          unless value.match?(LITERAL_PATH)
            raise ArgumentError,
                  "MCP http_endpoint must be a literal path of '/'-separated segments of letters, digits, " \
                  "'-', '.', '_' and '~', got #{value.inspect}"
          end

          # A frozen copy: the route keeps its own copy of the path, and the
          # guards compare this one, so a later change to the caller's String
          # must not reach it.
          String.new(value).freeze
        else
          OptionRules.coerce(key, value)
        end
      end
      private_class_method :coerce_option

      # Coerce and validate the configured bearer tokens.
      #
      # A literal empty Array is the one accepted "no tokens" spelling: it is
      # unambiguous, and it is what {.normalize} itself emits when the key is
      # omitted, which keeps normalization idempotent. Every other empty shape
      # (+nil+, +''+, +[nil]+, +['']+) raises, because those are what
      # +auth_tokens: ENV['MCP_TOKEN']+ produces when the variable is unset —
      # silently serving the endpoint to anyone.
      # @api private
      def self.coerce_auth_tokens!(value)
        return [] if value.is_a?(Array) && value.empty?

        tokens  = value.is_a?(String) ? [value] : Array(value)
        invalid = tokens.grep_v(String)
        unless invalid.empty?
          raise ArgumentError,
                "MCP auth_tokens must be Strings, got #{invalid.map(&:class).uniq.join(', ')}"
        end

        raise_empty_auth_tokens!(value) if tokens.empty?

        blank = tokens.select { |token| token.strip.empty? }
        unless blank.empty?
          raise ArgumentError,
                "MCP auth_tokens must not be blank, got #{blank.map(&:inspect).join(', ')}. " \
                'A blank token cannot be presented by a client and would not protect the endpoint.'
        end

        tokens
      end
      private_class_method :coerce_auth_tokens!

      # @api private
      def self.raise_empty_auth_tokens!(value)
        raise ArgumentError,
              "MCP auth_tokens was supplied as #{value.inspect} but resolves to no tokens. " \
              "This is what auth_tokens: ENV['MCP_TOKEN'] does when the variable is unset, " \
              'and it would expose the MCP endpoint to any caller. Supply at least one token, ' \
              'or omit auth_tokens entirely and pass allow_unauthenticated: true to serve the ' \
              'endpoint without authentication on purpose.'
      end
      private_class_method :raise_empty_auth_tokens!

      # @api private
      def self.coerce_boolean!(key, value)
        return value if [true, false].include?(value)

        raise ArgumentError, "MCP #{key} must be true or false, got #{value.inspect}"
      end
      private_class_method :coerce_boolean!
    end
  end
end
