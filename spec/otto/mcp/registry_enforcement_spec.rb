# spec/otto/mcp/registry_enforcement_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# What the registry checks on every call, whichever protocol revision the
# request arrived under: what is passed in, what comes back.
RSpec.describe Otto::MCP::Registry do
  subject(:registry) { described_class.new }

  let(:invocations) { [] }

  def env_for
    mock_rack_env(method: 'POST', path: '/mcp')
  end

  def declare(name, output_schema: nil, input_schema: nil, &handler)
    handler ||= lambda { |arguments, _env|
      invocations << arguments
      { 'state' => 'queued' }
    }
    registry.add_tool(Otto::MCP::Tool.new(
                        name: name, handler: handler, description: "#{name} tool",
                        input_schema: input_schema || { type: 'object', properties: { operation_id: { type: 'string' } } },
                        output_schema: output_schema
                      ))
  end

  describe 'arguments of a declared tool' do
    before { declare('status', input_schema: { type: 'object', properties: { operation_id: { type: 'string' } }, required: ['operation_id'] }) }

    it 'returns a tool error naming each violation, without running the handler' do
      result = registry.call_tool('status', { 'secret' => 'hunter2' }, env_for)

      expect(result[:isError]).to be(true)
      expect(result[:content].first[:text]).to start_with('Invalid arguments for tool status: ')
      expect(result[:content].first[:text]).to include('operation_id', '/secret')
      expect(result[:content].first[:text]).not_to include('hunter2')
      expect(invocations).to be_empty
    end

    it 'refuses arguments that are not an object' do
      expect(registry.call_tool('status', 'op_1', env_for)[:isError]).to be(true)
      expect(invocations).to be_empty
    end

    it 'passes conforming arguments to the handler' do
      registry.call_tool('status', { 'operation_id' => 'op_1' }, env_for)

      expect(invocations).to eq([{ 'operation_id' => 'op_1' }])
    end
  end

  describe 'the return value of a declared tool' do
    let(:output_schema) do
      { type: 'object', properties: { state: { type: 'string' } }, required: ['state'], additionalProperties: false }
    end

    it 'becomes structured content and its JSON text when it conforms' do
      declare('status', output_schema: output_schema) { |_arguments, _env| { state: 'queued' } }

      expect(registry.call_tool('status', {}, env_for)).to eq(
        content: [{ type: 'text', text: '{"state":"queued"}' }],
        structuredContent: { 'state' => 'queued' }
      )
    end

    it 'is withheld when it does not conform' do
      declare('status', output_schema: output_schema) { |_arguments, _env| { state: 'queued', reveal_key: 'k3y' } }

      expect { registry.call_tool('status', {}, env_for) }.to raise_error(Otto::MCP::OutputValidationError) { |error|
        expect(error.violations).to eq([{ keyword: 'schema', schema_pointer: '/additionalProperties' }])
        expect(error.message).not_to include('k3y')
      }
    end

    it 'is returned as text when the tool has no output schema' do
      declare('status') { |_arguments, _env| 'queued' }

      expect(registry.call_tool('status', {}, env_for)).to eq(content: [{ type: 'text', text: 'queued' }])
    end
  end

  describe 'Otto::MCP::ToolError' do
    it 'becomes a tool error carrying the message, for a declared tool' do
      declare('status') { |_arguments, _env| raise Otto::MCP::ToolError, 'That handoff has expired.' }

      expect(registry.call_tool('status', {}, env_for))
        .to eq(content: [{ type: 'text', text: 'That handoff has expired.' }], isError: true)
    end

    it 'becomes a tool error for an undeclared tool too' do
      registry.register_tool('legacy', 'Legacy', {}, ->(_arguments, _env) { raise Otto::MCP::ToolError, 'Try later.' })

      expect(registry.call_tool('legacy', {}, env_for)[:isError]).to be(true)
    end

    it 'does not catch other errors' do
      declare('status') { |_arguments, _env| raise 'internal detail' }

      expect { registry.call_tool('status', {}, env_for) }.to raise_error(RuntimeError, 'internal detail')
    end
  end

  describe 'an undeclared tool' do
    it 'receives arguments unchecked, as it always has' do
      registry.register_tool('legacy', 'Legacy', { type: 'object', properties: {}, required: [] }, 'TestMCPTool.echo')

      result = registry.call_tool('legacy', { 'message' => 'hi', 'anything' => [1, 2] }, env_for)

      expect(result).to eq(content: [{ type: 'text', text: 'echo:hi' }])
      expect(TestMCPTool.last_arguments).to eq('message' => 'hi', 'anything' => [1, 2])
    end
  end

  describe '#add_tool' do
    it 'refuses a name that is already registered' do
      declare('status')

      expect { declare('status') }.to raise_error(ArgumentError, 'MCP tool status is already registered')
    end
  end

  describe 'an unknown tool' do
    it 'is reported as not found' do
      expect { registry.call_tool('nope', {}, env_for) }.to raise_error(Otto::MCP::ToolNotFoundError)
    end
  end

  # A later registration under the same name must not be able to drop the
  # schemas of an earlier one.
  describe 'replacing a guarded entry' do
    it 'refuses to replace a declared tool with an undeclared one' do
      declare('wipe')

      expect { registry.register_tool('wipe', 'Wipe', {}, 'TestMCPTool.echo') }
        .to raise_error(ArgumentError, 'MCP tool wipe is declared and cannot be replaced')
      expect(registry.call_tool('wipe', { 'operation_id' => 1 }, env_for)[:isError]).to be(true)
    end

    it 'still lets an undeclared tool or a resource be registered again, as before' do
      2.times { registry.register_tool('legacy', 'Legacy', {}, 'TestMCPTool.echo') }
      2.times { |n| registry.register_resource('docs/a', 'a', 'A', 'text/plain', -> { n.to_s }) }

      expect(registry.read_resource('docs/a').dig(:contents, 0, :text)).to eq('1')
    end
  end

  describe '#deep_freeze!' do
    before do
      declare('status')
      registry.register_resource('docs/a', 'a', 'A', 'text/plain', -> { 'a' })
      registry.deep_freeze!
    end

    it 'refuses a new or replacement tool or resource' do
      expect { declare('another') }.to raise_error(FrozenError)
      expect { registry.register_tool('another', 'Another', {}, ->(_a, _e) { 'x' }) }.to raise_error(FrozenError)
      expect { registry.register_resource('docs/b', 'b', 'B', 'text/plain', -> { 'b' }) }.to raise_error(FrozenError)
    end

    it 'still lists, calls and reads' do
      expect(registry.list_tools.size).to eq(1)
      expect(registry.call_tool('status', {}, env_for)).to include(:content)
      expect(registry.read_resource('docs/a')).to include(:contents)
    end
  end
end
