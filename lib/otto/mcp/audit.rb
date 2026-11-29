# lib/otto/mcp/audit.rb
#
# frozen_string_literal: true

class Otto
  module MCP
    # One log line for each +tools/call+ and +resources/read+, and the same
    # Hash for the endpoint's +audit:+ callable.
    #
    # The entry names the request (method, path, masked IP, user agent), the
    # tool or resource, the outcome, the duration in microseconds and the
    # verified caller: its subject, client ID, tenant and issuer. It never
    # contains arguments, results, request state, input request URLs or
    # messages, or the token itself. A tool name or resource URI is written
    # only when it names one the endpoint registered: anything else is what
    # the client sent, and can be a secret link.
    module Audit
      MESSAGE = 'MCP call'

      # What a call ended as.
      #
      # - +ok+: the tool or resource returned a result
      # - +tool_error+: the handler raised Otto::MCP::ToolError
      # - +invalid_arguments+: the arguments failed the input schema, and the
      #   handler did not run
      # - +input_required+: the handler asked for input
      # - +refused_scope+: the caller lacks a scope, and the handler did not run
      # - +forbidden+: the handler raised Otto::ForbiddenError, such as
      #   Otto::Security::AuthorizationError
      # - +invalid_request+: the tool or resource is unknown, or the request's
      #   params or requestState were refused, and no handler ran
      # - +failed+: the handler raised, its result failed the output schema,
      #   or its input request could not be sent
      OUTCOMES = %w[ok tool_error invalid_arguments input_required refused_scope forbidden invalid_request failed].freeze

      # Written in place of a tool name or resource URI that is not registered.
      UNREGISTERED = '[unregistered]'

      # The +tool:+ or +resource:+ member of an entry.
      #
      # @param registry [Otto::MCP::Registry]
      # @param kind [Symbol] +:tool+ or +:resource+
      # @param name [Object] what the request named
      # @return [Hash]
      def self.target(registry, kind, name)
        registered = name.is_a?(String) && (kind == :tool ? registry.tool?(name) : registry.resource?(name))
        { kind => registered ? name : UNREGISTERED }
      end

      # Time one call and write its entry.
      #
      # @param env [Hash] Rack env
      # @param auth [Otto::MCP::Auth::Context, nil] the verified caller
      # @param target [Hash] from {.target}
      # @param callable [#call, nil] the endpoint's +audit:+ option
      # @yieldreturn [Array(Array, String)] the Rack response and one of
      #   {OUTCOMES}
      # @return [Array] the Rack response
      def self.around(env, auth, target, callable)
        started           = Otto::Utils.now_in_μs
        response, outcome = yield
        outcome           = 'invalid_request' if target.value?(UNREGISTERED)
        record(env, auth, target, outcome, Otto::Utils.now_in_μs - started, callable)
        response
      end

      # @param env [Hash] Rack env
      # @param auth [Otto::MCP::Auth::Context, nil] the verified caller
      # @param target [Hash] +tool:+ or +resource:+ and its name
      # @param outcome [String] one of {OUTCOMES}
      # @param duration [Integer] microseconds the call took
      # @param callable [#call, nil] the endpoint's +audit:+ option
      # @return [Hash] the entry, frozen
      def self.record(env, auth, target, outcome, duration, callable = nil)
        entry = entry(env, auth, target, outcome, duration)
        Otto.structured_log(:info, MESSAGE, entry)
        deliver(callable, entry, env) if callable
        entry
      end

      # @api private
      def self.entry(env, auth, target, outcome, duration)
        Otto::LoggingHelpers.request_context(env).merge(target).merge(
          outcome: outcome,
          duration: duration,
          subject: auth&.subject,
          client_id: auth&.client_id,
          tenant: auth&.tenant,
          issuer: auth&.issuer
        ).freeze
      end

      # A callable that raises does not change the response. Its message is
      # not logged, since it can contain whatever the callable was given.
      # @api private
      def self.deliver(callable, entry, env)
        callable.call(entry)
      rescue StandardError => e
        Otto.structured_log(:warn, 'MCP audit callable failed',
          Otto::LoggingHelpers.request_context(env).merge(error_class: e.class.name))
      end
      private_class_method :entry, :deliver
    end
  end
end
