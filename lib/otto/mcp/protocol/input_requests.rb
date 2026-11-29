# lib/otto/mcp/protocol/input_requests.rb
#
# frozen_string_literal: true

require 'digest'
require 'json'

class Otto
  module MCP
    class Protocol
      class Modern
        # The part of {Modern} that builds a handler's view of a call and
        # answers a call with an input request: opening and sealing
        # requestState, and binding it to the caller and the call.
        module InputRequests
          private

          # The handler's view of this call. requestState is opened here, with
          # the caller and the call it must have been issued for, and a value
          # that does not open fails the request.
          def invocation(params, meta, env, binding)
            responses = params.fetch('inputResponses', {})
            halt!(-32_602, 'Invalid params', 'inputResponses must be an object') unless responses.is_a?(Hash)

            Call.new(
              auth: @protocol.caller_in(env),
              protocol_version: meta[Protocol::META_VERSION],
              client_capabilities: meta[META_CAPABILITIES],
              client_info: meta[META_CLIENT_INFO],
              input_responses: responses,
              state: open_state(params['requestState'], binding)
            )
          end

          def open_state(sealed, binding)
            return nil if sealed.nil?

            raise InvalidRequestStateError, 'unbound' if binding.nil? || @settings.request_state.nil?

            @settings.request_state.open(sealed, binding: binding)
          rescue InvalidRequestStateError
            halt!(-32_602, 'Invalid params', 'requestState was not issued for this request')
          end

          # Ties a requestState to who is calling, which endpoint they are
          # calling, and what they are calling there. Without a verified caller
          # there is nothing to tie it to. A caller with no client ID cannot be
          # told apart from the same person in another client, and the spec
          # says "Servers **MUST** bind elicitation requests to the client and
          # user identity", so that is not enough either.
          def binding_for(env, method, name, arguments)
            auth = @protocol.caller_in(env)
            return nil if auth.nil? || auth.client_id.to_s.strip.empty?

            digest = Digest::SHA256.hexdigest(JSON.generate(canonical(arguments)))
            JSON.generate([auth.principal_key, @settings.auth&.resource_uri, @settings.http_endpoint, method, name, digest])
          end

          def canonical(value)
            case value
            when Hash then value.sort_by { |key, _| key.to_s }.to_h { |key, item| [key.to_s, canonical(item)] }
            when Array then value.map { |item| canonical(item) }
            else value
            end
          end

          # Answer a call with the handler's request for input. The request
          # goes only to a verified caller whose client said it can open a
          # URL, and only with URLs this endpoint sends.
          def input_required(required, invocation, binding)
            raise InputRequestError, 'An input request needs a verified caller with a client ID' if binding.nil? || @settings.request_state.nil?

            reason = required.url_refusal(hosted: @settings.hosted, origins: @settings.input_request_origins)
            raise InputRequestURLError, reason if reason

            unless invocation.url_elicitation?
              halt!(MISSING_CAPABILITY, 'Server requires the elicitation capability with url mode for this request',
                { requiredCapabilities: required.required_capabilities })
            end

            state = @settings.request_state.seal(required.state, binding: binding, ttl: required.ttl)
            respond(200, result: with_server_info(resultType: 'input_required', inputRequests: required.requests,
                                                  requestState: state))
          end
        end
      end
    end
  end
end
