# lib/otto/mcp/protocol.rb
#
# frozen_string_literal: true

require 'json'
require 'securerandom'

require_relative 'audit'
require_relative 'auth/bearer'
require_relative 'call'
require_relative 'error_response'
require_relative 'errors'
require_relative 'handler_refusal'
require_relative 'json_body'
require_relative 'registry'
require_relative 'settings'

class Otto
  module MCP
    # MCP protocol handler providing Model Context Protocol functionality.
    #
    # == JSON-RPC error code to HTTP status mapping
    #
    #   Code     Meaning                       HTTP
    #   -32700   Parse error                   400
    #   -32600   Invalid Request               400
    #   -32601   Method not found              400
    #   -32602   Invalid params, unknown tool  400
    #   -32002   Resource not found            404
    #   -32603   Internal error                500
    #   -32099..-32000  server errors          500
    #   429      Caller rate limit             429
    #
    # Protocol-level faults (a malformed or unsupported payload against a valid
    # endpoint) are 400, including method-not-found: 404 there would conflate a
    # bad payload with "no such route", which the MCP endpoint handler already
    # returns when MCP is disabled. 404 is reserved for a well-formed request
    # naming a resource that is not registered, and 500 for handler execution
    # faults. Handler exception messages are logged, never returned: -32603
    # responses carry a fixed message.
    #
    # The codes for an unknown resource and an unknown tool are the ones the
    # 2024-11-05 text gives. server/resources.mdx:337 lists "Resource not
    # found: `-32002`". server/tools.mdx:231-232 lists "Unknown tools" under
    # "**Protocol Errors**: Standard JSON-RPC errors for issues like:", and
    # the example protocol error at lines 241-252 has the code -32602 and the
    # message Unknown tool: invalid_tool_name.
    #
    # == Revisions
    #
    # The table above is the 2024-11-05 behavior, which this class implements
    # for an endpoint whose +protocol_versions+ name that revision. Requests
    # under 2026-07-28, the default, are handled by
    # {Otto::MCP::Protocol::Modern}. An endpoint that serves both picks per
    # request by {Otto::MCP.modern_request?}: a request that declares a
    # version in its +_meta+, or a version other than 2024-11-05 in the
    # MCP-Protocol-Version header, goes to Modern, and a request that
    # declares nothing is served as 2024-11-05.
    class Protocol
      # @see Protocol for the rationale behind this mapping.
      ERROR_STATUS_MAP = {
        -32_700 => 400, # Parse error
        -32_600 => 400, # Invalid Request
        -32_601 => 400, # Method not found
        -32_602 => 400, # Invalid params, unknown tool
        -32_002 => 404, # Resource not found
        -32_603 => 500, # Internal error
      }.freeze

      # Implementation-defined server error range; anything unmapped inside it
      # is an execution fault.
      SERVER_ERROR_RANGE = (-32_099..-32_000)

      VERSION_HEADER = Otto::MCP::VERSION_HEADER
      META_VERSION   = Otto::MCP::META_VERSION
      AUTH_ENV_KEY    = 'otto.mcp.auth'
      VOUCHER_ENV_KEY = 'otto.mcp.auth.voucher'
      CALL_ENV_KEY    = 'otto.mcp.call'

      attr_reader :registry, :settings

      def initialize(otto_instance, settings = Settings.default)
        @otto     = otto_instance
        @registry = Registry.new
        @settings = settings
      end

      # @param settings [Otto::MCP::Settings]
      # @api private
      def configure(settings)
        @settings = settings
      end

      def handle_request(env)
        # Only this endpoint's own authenticator names the caller. A context
        # that it did not vouch for on this request is discarded, whether an
        # outer application left it in env or the request reached this
        # handler without passing the authentication middleware.
        env.delete(AUTH_ENV_KEY) unless @settings.auth && env[VOUCHER_ENV_KEY].equal?(@settings.auth)

        request  = @otto.request_class.new(env)
        versions = @settings.protocol_versions

        # Neither error knows the request's id. The first is sent before the
        # body is read; the second has a body that is not JSON.
        unless request.post? && request.content_type&.include?('application/json')
          return ErrorResponse.before_id(env, versions, 400,
            { code: -32_600, message: 'Invalid Request', data: 'Only JSON-RPC POST requests supported' })
        end

        begin
          data = JSONBody.parse(request.body.read)
        rescue JSON::ParserError
          return ErrorResponse.after_read(env, nil, versions, 400, { code: -32_700, message: 'Parse error', data: 'Invalid JSON' })
        end

        # The request limits were charged before the body was read. Once the
        # body names tools/call, under either revision, so are the tool call
        # limits.
        limited = @settings.caller_limiter&.charge_tool_call(env, caller_in(env), data)
        return limited if limited

        return Modern.new(self).call(data, env) if Otto::MCP.modern_request?(env, versions, data)

        handle_legacy_request(data, env)
      end

      # The verified caller of this request, if the endpoint has an
      # authenticator and it accepted the request.
      #
      # @param env [Hash] Rack env
      # @return [Otto::MCP::Auth::Context, nil]
      # @api private
      def caller_in(env)
        auth = env[AUTH_ENV_KEY]
        auth if auth.is_a?(Otto::MCP::Auth::Context)
      end

      # HTTP 403 with an insufficient_scope challenge naming every scope the
      # tool or resource requires, so a client can ask for them in one step.
      #
      # @param id [String, Integer, nil] JSON-RPC id of the request
      # @param error [Otto::MCP::InsufficientScopeError]
      # @param env [Hash] Rack env
      # @param target [Hash] the tool or resource that was refused
      # @return [Array] Rack response
      # @api private
      def insufficient_scope_response(id, error, env, target)
        Otto.structured_log(:warn, 'MCP call refused: insufficient scope',
          Otto::LoggingHelpers.request_context(env).merge(target).merge(client_id: caller_in(env)&.client_id))

        scopes    = error.required_scopes
        challenge = if @settings.auth
                      @settings.auth.challenge(error: 'insufficient_scope', scopes: scopes)
                    else
                      Auth::Challenge.bearer(error: 'insufficient_scope', scopes: scopes)
                    end
        body      = { jsonrpc: '2.0', id: id, error: { code: FORBIDDEN, message: 'Forbidden', data: { requiredScopes: scopes } } }

        [403, { 'content-type' => 'application/json', 'www-authenticate' => challenge }, [JSON.generate(body.compact)]]
      end

      # The tool result for a tool handler that raised
      # Otto::ForbiddenError. See {Otto::MCP::HandlerRefusal}.
      #
      # @param error [Otto::ForbiddenError]
      # @param env [Hash] Rack env
      # @param name [String] the tool whose handler refused
      # @return [Hash] a tool result with +isError: true+
      # @api private
      def forbidden_tool_result(error, env, name)
        body, = HandlerRefusal.resolve(@otto, error, env, tool: name, client_id: caller_in(env)&.client_id)
        HandlerRefusal.tool_result(body)
      end

      # The answer to a resource handler that raised Otto::ForbiddenError.
      # See {Otto::MCP::HandlerRefusal}.
      #
      # @param id [String, Integer, nil] JSON-RPC id of the request
      # @param error [Otto::ForbiddenError]
      # @param env [Hash] Rack env
      # @param uri [String] the resource whose handler refused
      # @yieldreturn [Array] the revision's answer to a resource that is not
      #   registered, given when the application registered the error as 404
      # @return [Array] Rack response
      # @api private
      def forbidden_resource_response(id, error, env, uri)
        body, hidden = HandlerRefusal.resolve(@otto, error, env, resource: uri, client_id: caller_in(env)&.client_id)
        hidden ? yield : HandlerRefusal.resource_response(id, body)
      end

      # Log a handler failure without the exception's message, which can contain
      # anything the handler touched. The log entry and the backtrace share an
      # error_id, and the caller can be given the same id.
      #
      # @param event [String] log message
      # @param env [Hash] Rack env
      # @param error [StandardError]
      # @param details [Hash] code and the tool or resource involved
      # @return [String] the error_id
      # @api private
      def log_failure(event, env, error, details)
        error_id = SecureRandom.hex(8)
        details  = details.merge(violations: error.violations) if error.is_a?(OutputValidationError)
        context  = Otto::LoggingHelpers.request_context(env).merge(details)
                                       .merge(error_class: error.class.name, error_id: error_id)

        Otto.structured_log(:error, event, context)
        Otto::LoggingHelpers.log_backtrace(error, context)
        error_id
      end

      private

      def handle_legacy_request(data, env)
        # The id rule is the 2026-07-28 handler's: a String or an Integer.
        # Any other id, null included, makes the request invalid and is not
        # returned.
        unless valid_jsonrpc_request?(data)
          id = data['id'] if data.is_a?(Hash) && ErrorResponse.id?(data['id'])
          return error_response(id, -32_600, 'Invalid Request', 'A request is a JSON object with jsonrpc, method and id')
        end

        # The method handlers read params as an object. Only an omitted
        # member means no params, so a null one is refused like any other
        # value that is not an object.
        if data.key?('params') && !data['params'].is_a?(Hash)
          return error_response(data['id'], -32_602, 'Invalid params', 'params must be an object')
        end

        case data['method']
        when 'initialize'
          handle_initialize(data)
        when 'resources/list'
          handle_resources_list(data, env)
        when 'resources/read'
          audited(env, Audit.target(@registry, :resource, data.dig('params', 'uri'))) { handle_resources_read(data, env) }
        when 'tools/list'
          handle_tools_list(data, env)
        when 'tools/call'
          audited(env, Audit.target(@registry, :tool, data.dig('params', 'name'))) { handle_tools_call(data, env) }
        else
          error_response(data['id'], -32_601, 'Method not found', "Unknown method: #{data['method']}")
        end
      end

      def valid_jsonrpc_request?(data)
        data.is_a?(Hash) &&
          data['jsonrpc'] == '2.0' &&
          data['method'].is_a?(String) &&
          ErrorResponse.id?(data['id'])
      end

      def handle_initialize(data)
        capabilities = {
          resources: {
            subscribe: false,
            listChanged: false,
          },
          tools: {},
        }

        success_response(data['id'], {
                           protocolVersion: '2024-11-05',
          capabilities: capabilities,
          serverInfo: {
            name: @settings.server_info['name'],
            version: @settings.server_info['version'],
          },
                         })
      end

      def handle_resources_list(data, env)
        resources = @registry.list_resources(caller_in(env))
        success_response(data['id'], { resources: resources })
      end

      # Writes the audit line of one tools/call or resources/read. The block
      # returns the Rack response and the outcome.
      def audited(env, target, &)
        Audit.around(env, caller_in(env), target, @settings.audit, &)
      end

      def handle_resources_read(data, env)
        id  = data['id']
        uri = (data['params'] || {})['uri']
        return [error_response(id, -32_602, 'Invalid params', 'Missing uri parameter'), 'invalid_request'] unless uri

        begin
          env[CALL_ENV_KEY] = Call.new(auth: caller_in(env), protocol_version: '2024-11-05')
          resource          = @registry.read_resource(uri, env)
        rescue InsufficientScopeError => e
          return [insufficient_scope_response(id, e, env, resource: uri), 'refused_scope']
        rescue Otto::ForbiddenError => e
          return [forbidden_resource_response(id, e, env, uri) { resource_not_found(id, uri) }, 'forbidden']
        rescue StandardError => e
          log_failure('MCP resource read failed', env, e, code: 'resource_failed', resource: uri)
          return [error_response(id, -32_603, 'Internal error', 'Resource read failed'), 'failed']
        end

        return [success_response(id, resource), 'ok'] if resource

        [resource_not_found(id, uri), 'invalid_request']
      end

      def resource_not_found(id, uri)
        error_response(id, -32_002, 'Resource not found', "Resource not found: #{uri}")
      end

      def handle_tools_list(data, env)
        tools = @registry.list_tools(caller_in(env))
        success_response(data['id'], { tools: tools })
      end

      def handle_tools_call(data, env)
        id        = data['id']
        params    = data['params'] || {}
        name      = params['name']
        # Only an omitted member means no arguments. A null or false one is
        # refused like any other value that is not an object.
        arguments = params.fetch('arguments', {})
        return [error_response(id, -32_602, 'Invalid params', 'Missing name parameter'), 'invalid_request'] unless name
        return [error_response(id, -32_602, 'Invalid params', 'arguments must be an object'), 'invalid_request'] unless arguments.is_a?(Hash)

        env[CALL_ENV_KEY] = Call.new(auth: caller_in(env), protocol_version: '2024-11-05')
        result, outcome   = @registry.invoke_tool(name, arguments, env, protocol_error: true)
        result            = INPUT_REQUEST_UNSUPPORTED if result.is_a?(InputRequired)
        [success_response(id, result), outcome]
      rescue Otto::MCP::ToolNotFoundError => e
        [error_response(id, -32_602, 'Tool not found', e.message), 'invalid_request']
      rescue InvalidArgumentsError => e
        # 2024-11-05 lists invalid arguments among the protocol errors, as
        # the answer to an arguments member that is not an object is.
        [error_response(id, -32_602, 'Invalid params', e.violations), 'invalid_arguments']
      rescue InsufficientScopeError => e
        [insufficient_scope_response(id, e, env, tool: name), 'refused_scope']
      rescue Otto::ForbiddenError => e
        [success_response(id, forbidden_tool_result(e, env, name)), 'forbidden']
      rescue StandardError => e
        code = e.is_a?(OutputValidationError) ? 'tool_output_invalid' : 'tool_failed'
        log_failure('MCP tool call failed', env, e, code: code, tool: name)
        [error_response(id, -32_603, 'Internal error', 'Tool execution failed'), 'failed']
      end

      # 2024-11-05 has no way to ask the client for input in the middle of a
      # call, so a tool that needs it reports that it cannot run here.
      INPUT_REQUEST_UNSUPPORTED = {
        content: [{ type: 'text', text: 'This tool needs a client that supports MCP 2026-07-28.' }],
        isError: true,
      }.freeze
      private_constant :INPUT_REQUEST_UNSUPPORTED

      def success_response(id, result)
        body = JSON.generate({
                               jsonrpc: '2.0',
          id: id,
          result: result,
                             })

        [200, { 'content-type' => 'application/json' }, [body]]
      end

      # An error of the 2024-11-05 handler, whose requests are the only ones
      # that reach it. Their id is returned as the body gives it, null
      # included.
      def error_response(id, code, message, data = nil)
        error        = { code: code, message: message }
        error[:data] = data if data

        response = { jsonrpc: '2.0', id: id, error: error }

        # Map JSON-RPC error codes to HTTP status codes (see ERROR_STATUS_MAP).
        http_status = ERROR_STATUS_MAP[code] || (SERVER_ERROR_RANGE.cover?(code) ? 500 : 400)

        [http_status, { 'content-type' => 'application/json' }, [JSON.generate(response)]]
      end
    end
  end
end

require_relative 'protocol/modern'
