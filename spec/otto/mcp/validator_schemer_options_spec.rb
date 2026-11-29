# spec/otto/mcp/validator_schemer_options_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'
require 'json_schemer'

# json_schemer reads every option a caller does not pass from its global
# configuration (JSONSchemer.configure). Otto passes its own, so what an
# application sets there for its own schemas never reaches Otto's.
RSpec.describe Otto::MCP::Validator, '.schemer_options' do
  let(:asked) { [] }

  around do |example|
    saved = JSONSchemer.configuration.to_h
    recorder = asked
    # A resolver that answers every URI with a schema, as one that fetched
    # it would.
    JSONSchemer.configuration.ref_resolver = lambda { |uri|
      recorder << uri.to_s
      { 'type' => 'object' }
    }
    example.run
  ensure
    saved.each { |member, value| JSONSchemer.configuration[member] = value }
  end

  def tool(input_schema)
    Otto::MCP::Tool.new(name: 't', handler: ->(_arguments, _env) {}, description: 'd', input_schema: input_schema)
  end

  describe 'a global ref_resolver' do
    it 'is not asked for a $schema dialect json_schemer does not know, which fails registration' do
      expect { tool('$schema' => 'https://dialects.example/mine', 'type' => 'object') }
        .to raise_error(ArgumentError, /cannot be used: UnknownRef/)
      expect(asked).to be_empty
    end

    it 'is not asked for a reference outside the schema, which fails registration' do
      expect { tool('type' => 'object', 'properties' => { 'a' => { '$ref' => 'a.json' } }) }
        .to raise_error(ArgumentError, /cannot be used: UnknownRef/)
      expect(asked).to be_empty
    end

    it 'is not asked by validate_tool_arguments' do
      expect { described_class.new.validate_tool_arguments('t', {}, { '$ref' => 'https://schemas.example/a.json' }) }
        .to raise_error(JSONSchemer::UnknownRef)
      expect(asked).to be_empty
    end

    it 'is not asked by the request envelope check' do
      expect(described_class.new.validate_request('jsonrpc' => '2.0', 'method' => 'tools/list', 'id' => 1)).to be(true)
      expect(asked).to be_empty
    end
  end

  describe 'a global default dialect' do
    it 'does not apply when it is one json_schemer does not know' do
      JSONSchemer.configuration.meta_schema = 'https://dialects.example/default'

      expect(tool('type' => 'object').input_violations('a' => 1)).not_to be_empty
      expect(described_class.new.validate_request('jsonrpc' => '2.0', 'method' => 'tools/list', 'id' => 1)).to be(true)
      expect(asked).to be_empty
    end

    # Otto closes a composed root without $schema with
    # unevaluatedProperties, which draft 7 ignores.
    it 'does not apply when it is draft 7, so a composed root stays closed' do
      JSONSchemer.configuration.meta_schema = JSONSchemer::Draft7::BASE_URI.to_s
      composed = tool('type' => 'object', 'allOf' => [{ 'properties' => { 'a' => { 'type' => 'string' } } }])

      expect(composed.input_violations('a' => 'x')).to be_empty
      expect(composed.input_violations('a' => 'x', 'extra' => 1)).not_to be_empty
    end
  end

  describe 'other global settings' do
    it 'do not insert defaults into the arguments' do
      JSONSchemer.configuration.insert_property_defaults = true
      arguments = {}

      tool('type' => 'object', 'properties' => { 'a' => { 'type' => 'string', 'default' => 'x' } }).input_violations(arguments)

      expect(arguments).to eq({})
    end

    it 'do not change the shape of the violations' do
      JSONSchemer.configuration.output_format = 'basic'

      expect(tool('type' => 'object').input_violations('a' => 1))
        .to eq(['object property at `/a` is a disallowed additional property'])
    end

    it 'do not change the regular expression dialect' do
      JSONSchemer.configuration.regexp_resolver = 'ruby'
      anchored = tool('type' => 'object', 'properties' => { 'a' => { 'type' => 'string', 'pattern' => '^ok$' } })

      expect(anchored.input_violations('a' => "ok\nmore")).not_to be_empty
    end
  end

  # json_schemer builds each meta-schema once, from the global configuration
  # of that moment, so a setting such as insert_property_defaults can change
  # what the meta-schema check is given.
  it 'checks a copy of the schema against its meta-schema, so the schema Otto keeps is as given' do
    allow(JSONSchemer).to receive(:valid_schema?).and_wrap_original do |original, schema, **options|
      schema['minLength'] = 0
      original.call(schema, **options)
    end

    expect(tool('type' => 'object').input_schema).to eq('type' => 'object', 'additionalProperties' => false)
  end

  it 'is frozen and the same for every schema' do
    expect(described_class.schemer_options).to be_frozen
    expect(described_class.schemer_options).to equal(described_class.schemer_options)
  end
end
