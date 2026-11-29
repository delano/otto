# spec/otto/mcp/tool_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

RSpec.describe Otto::MCP::Tool do
  let(:input_schema) do
    { type: 'object', properties: { operation_id: { type: 'string', maxLength: 64 } }, required: ['operation_id'] }
  end
  let(:output_schema) do
    { type: 'object', properties: { state: { enum: %w[queued revealed] } }, required: ['state'], additionalProperties: false }
  end
  let(:definition) do
    { name: 'get_delivery_status', handler: ->(_arguments, _env) { { state: 'queued' } },
      description: 'Report where a handoff stands.', input_schema: input_schema }
  end

  def tool(**overrides)
    described_class.new(**definition, **overrides)
  end

  describe 'a declared tool' do
    it 'is frozen, with frozen String-keyed schemas' do
      built = tool(output_schema: output_schema, scopes: %w[handoff:read])

      expect(built).to be_frozen
      expect(built.input_schema).to be_frozen
      expect(built.input_schema['properties']).to be_frozen
      expect(built.input_schema.dig('properties', 'operation_id', 'type')).to eq('string')
      expect(built.scopes).to eq(%w[handoff:read]).and be_frozen
    end

    it 'does not share the schema it was given' do
      built = tool
      input_schema[:properties][:operation_id][:type] = 'integer'

      expect(built.input_schema.dig('properties', 'operation_id', 'type')).to eq('string')
    end

    it 'closes the root of the input schema when the schema does not say' do
      expect(tool.input_schema['additionalProperties']).to be(false)
      expect(tool.listing[:inputSchema]['additionalProperties']).to be(false)
    end

    it 'keeps an explicit additionalProperties' do
      open_schema = input_schema.merge(additionalProperties: true)

      expect(tool(input_schema: open_schema).input_schema['additionalProperties']).to be(true)
      expect(tool(input_schema: open_schema).input_violations('operation_id' => 'a', 'more' => 1)).to be_empty
    end

    it 'keeps an explicit unevaluatedProperties at the root of the input schema' do
      composed = { type: 'object', unevaluatedProperties: false, allOf: [{ properties: { operation_id: { type: 'string' } } }] }

      expect(tool(input_schema: composed).input_schema).not_to have_key('additionalProperties')
      expect(tool(input_schema: composed).input_violations('operation_id' => 'a')).to be_empty
      expect(tool(input_schema: composed).input_violations('operation_id' => 'a', 'more' => 1)).not_to be_empty
    end

    it 'lists what a client needs and nothing about the handler or scopes' do
      built = tool(output_schema: output_schema, scopes: %w[handoff:read], title: 'Delivery status',
                   annotations: { readOnlyHint: true })

      expect(built.listing.keys).to eq(%i[name title description inputSchema outputSchema annotations])
      expect(built.listing[:annotations]).to eq('readOnlyHint' => true)
    end

    it 'leaves optional members out of the listing' do
      expect(tool.listing.keys).to eq(%i[name description inputSchema])
    end
  end

  describe 'the output schema' do
    it 'closes an object root that does not say what it does with other properties' do
      built = tool(output_schema: { type: 'object', properties: { state: { type: 'string' } } })

      expect(built.output_schema['additionalProperties']).to be(false)
      expect(built.listing[:outputSchema]['additionalProperties']).to be(false)
      expect(built.output_violations('state' => 'queued', 'receipt_key' => 'r')).to eq([{ keyword: 'schema', schema_pointer: '/additionalProperties' }])
    end

    it 'closes a root whose type list includes object' do
      expect(tool(output_schema: { type: %w[object null] }).output_schema['additionalProperties']).to be(false)
    end

    it 'keeps a stated additionalProperties or unevaluatedProperties' do
      expect(tool(output_schema: { type: 'object', additionalProperties: true }).output_schema['additionalProperties']).to be(true)
      expect(tool(output_schema: { type: 'object', unevaluatedProperties: false }).output_schema).not_to have_key('additionalProperties')
    end

    it 'leaves a root that is not an object as it was given' do
      expect(tool(output_schema: { type: 'array', items: { type: 'string' } }).output_schema).not_to have_key('additionalProperties')
      expect(tool(output_schema: { anyOf: [{ type: 'string' }] }).output_schema).not_to have_key('additionalProperties')
    end

    # additionalProperties sees only the properties beside it, so it would
    # refuse every member such a root takes from elsewhere.
    {
      'oneOf' => [{ type: 'object', oneOf: [
        { properties: { state: { const: 'queued' }, id: { type: 'string' } }, required: ['state'] },
        { properties: { state: { const: 'failed' }, reason: { type: 'string' } }, required: ['state'] },
      ] }, { 'state' => 'queued', 'id' => 'op_1' }],
      'anyOf' => [{ type: 'object', anyOf: [{ properties: { id: { type: 'string' } } }] }, { 'id' => 'op_1' }],
      'allOf' => [{ type: 'object', allOf: [{ properties: { id: { type: 'string' } } }] }, { 'id' => 'op_1' }],
      '$ref' => [{ type: 'object', '$ref' => '#/$defs/out', '$defs' => { out: { properties: { id: { type: 'string' } } } } },
                 { 'id' => 'op_1' }],
      'if and then' => [{ type: 'object', if: true, then: { properties: { id: { type: 'string' } } } }, { 'id' => 'op_1' }],
      'dependentSchemas' => [{ type: 'object', properties: { id: { type: 'string' } },
                               dependentSchemas: { id: { properties: { note: { type: 'string' } } } } },
                             { 'id' => 'op_1', 'note' => 'n' }],
    }.each do |keyword, (schema, value)|
      it "closes a root that takes members through #{keyword} with unevaluatedProperties" do
        built = tool(output_schema: schema)

        expect(built.output_schema).to include('unevaluatedProperties' => false).and(satisfy { |s| !s.key?('additionalProperties') })
        expect(built.output_violations(value)).to be_empty
        expect(built.output_violations(value.merge('receipt' => { 'k' => 1 }))).not_to be_empty
      end
    end

    it 'closes a composed root with additionalProperties in a dialect that has no unevaluatedProperties' do
      draft7 = { '$schema' => 'http://json-schema.org/draft-07/schema#', type: 'object', allOf: [{ properties: { id: {} } }] }

      expect(tool(output_schema: draft7).output_schema['additionalProperties']).to be(false)
    end

    # Such a dialect ignores unevaluatedProperties, so stating it closes
    # nothing.
    it 'does not count a stated unevaluatedProperties as closing a root in a dialect that ignores it' do
      draft7 = { '$schema' => 'http://json-schema.org/draft-07/schema#', type: 'object',
                 properties: { a: { type: 'string' } }, unevaluatedProperties: false }

      expect(tool(input_schema: draft7).input_schema['additionalProperties']).to be(false)
      expect(tool(output_schema: draft7).output_schema['additionalProperties']).to be(false)
      expect(tool(input_schema: draft7).input_violations('a' => 'x', 'more' => 1)).not_to be_empty
      expect(tool(output_schema: draft7).output_violations('a' => 'x', 'more' => 1)).not_to be_empty
    end

    it 'counts a stated unevaluatedProperties in 2019-09, which has it' do
      draft2019 = { '$schema' => 'https://json-schema.org/draft/2019-09/schema', type: 'object', unevaluatedProperties: false }

      expect(tool(input_schema: draft2019).input_schema).not_to have_key('additionalProperties')
      expect(tool(output_schema: draft2019).output_schema).not_to have_key('additionalProperties')
    end

    it 'closes only the root' do
      nested = tool(output_schema: { type: 'object', properties: { meta: { type: 'object' } } }).output_schema

      expect(nested.dig('properties', 'meta')).to eq('type' => 'object')
    end
  end

  describe 'the input schema of a composed root' do
    it 'is closed with unevaluatedProperties, as the output schema is' do
      composed = { type: 'object', oneOf: [{ properties: { operation_id: { type: 'string' } }, required: ['operation_id'] },
                                           { properties: { recipient: { type: 'string' } }, required: ['recipient'] }] }
      built    = tool(input_schema: composed)

      expect(built.input_schema['unevaluatedProperties']).to be(false)
      expect(built.input_schema).not_to have_key('additionalProperties')
      expect(built.input_violations('operation_id' => 'op_1')).to be_empty
      expect(built.input_violations('operation_id' => 'op_1', 'more' => 1)).not_to be_empty
    end
  end

  describe 'annotations' do
    it 'accepts title and the four hints, with Symbol or String keys' do
      built = tool(annotations: { title: 'Status', readOnlyHint: true, 'destructiveHint' => false, idempotentHint: true,
                                  openWorldHint: false })

      expect(built.annotations).to eq('title' => 'Status', 'readOnlyHint' => true, 'destructiveHint' => false,
        'idempotentHint' => true, 'openWorldHint' => false)
      expect(built.annotations).to be_frozen
    end

    {
      'a misspelled hint' => [{ readonlyHint: true }, 'readonlyHint'],
      'a hint that is not true or false' => [{ readOnlyHint: 'yes' }, 'readOnlyHint'],
      'a title that is not a String' => [{ title: 7 }, 'title'],
      'a key MCP does not define' => [{ priority: 1, readOnlyHint: true }, 'priority'],
    }.each do |label, (annotations, named)|
      it "refuses #{label}, naming the key" do
        expect { tool(annotations: annotations) }
          .to raise_error(ArgumentError, /annotations are title \(a String\) and readOnlyHint, .* got #{named}\z/)
      end
    end

    it 'refuses a Symbol and a String spelling of one annotation' do
      expect { tool(annotations: { destructiveHint: true, 'destructiveHint' => false }) }
        .to raise_error(ArgumentError, 'MCP tool get_delivery_status annotations name destructiveHint more than once')
    end

    it 'refuses annotations that are not a Hash' do
      expect { tool(annotations: [:readOnlyHint]) }.to raise_error(ArgumentError, /annotations must be a Hash, got Array/)
    end
  end

  describe '#input_violations' do
    it 'is empty for conforming arguments' do
      expect(tool.input_violations('operation_id' => 'op_1')).to be_empty
    end

    it 'names the location and the rule, never the value' do
      violations = tool.input_violations('operation_id' => 's3cr3t-value-' * 10, 'password' => 'hunter2')

      expect(violations).to contain_exactly(a_string_including('/operation_id'), a_string_including('/password'))
      expect(violations.join).not_to include('s3cr3t-value', 'hunter2')
    end

    it 'reports arguments that are not an object' do
      expect(tool.input_violations(['op_1'])).to eq(['value at root is not an object'])
    end

    it 'reports at most MAX_REPORTED_VIOLATIONS' do
      surplus = (1..50).to_h { |n| ["extra#{n}", n] }

      expect(tool.input_violations(surplus).size).to eq(described_class::MAX_REPORTED_VIOLATIONS)
    end
  end

  # A Ruby $ matches before a newline, so a pattern read as Ruby would admit
  # a reveal URL on the line after a valid value.
  describe 'a pattern anchored with ^ and $' do
    let(:anchored) { { type: 'object', properties: { id: { type: 'string', pattern: '^op_[a-z0-9]{3}$' } } } }

    it 'matches the whole string in the output schema' do
      built = tool(output_schema: anchored)

      expect(built.output_violations('id' => 'op_abc')).to be_empty
      expect(built.output_violations('id' => "op_abc\nhttps://onetime.example/secret/abc")).not_to be_empty
    end

    it 'matches the whole string in the input schema' do
      built = tool(input_schema: anchored)

      expect(built.input_violations('id' => 'op_abc')).to be_empty
      expect(built.input_violations('id' => "op_abc\nhttps://onetime.example/secret/abc")).not_to be_empty
    end
  end

  describe '#output_violations' do
    it 'is empty without an output schema' do
      expect(tool.output_violations('anything' => 1)).to be_empty
    end

    it 'gives the keyword and schema location, never the value' do
      violations = tool(output_schema: output_schema).output_violations('state' => 'queued', 'reveal_key' => 'k3y')

      expect(violations).to eq([{ keyword: 'schema', schema_pointer: '/additionalProperties' }])
      expect(violations.inspect).not_to include('k3y', 'reveal_key')
    end
  end

  describe '#permits?' do
    let(:reader) { Otto::MCP::Auth::Context.new(subject: 'cust_1', scopes: %w[handoff:read]) }

    it 'admits anyone to a tool with no scopes' do
      expect(tool.permits?(nil)).to be(true)
      expect(tool(scopes: []).permits?(nil)).to be(true)
    end

    it 'admits only a caller who has every scope' do
      expect(tool(scopes: %w[handoff:read]).permits?(reader)).to be(true)
      expect(tool(scopes: %w[handoff:read handoff:write]).permits?(reader)).to be(false)
      expect(tool(scopes: %w[handoff:read]).permits?(nil)).to be(false)
    end
  end

  describe '#scopes_stated?' do
    it 'is false when scopes: was omitted or nil, which leaves the scopes empty' do
      expect([tool, tool(scopes: nil)].map(&:scopes_stated?)).to eq([false, false])
      expect(tool.scopes).to eq([])
    end

    it 'is true for scopes: [] and for a list of scopes' do
      expect([tool(scopes: []), tool(scopes: %w[handoff:read])].map(&:scopes_stated?)).to eq([true, true])
    end

    it 'is false for an undeclared tool' do
      expect(described_class.undeclared('t', 'd', { type: 'object' }, 'TestMCPTool.echo').scopes_stated?).to be(false)
    end
  end

  describe '#invoke' do
    it 'calls a callable with the arguments and the env' do
      built = tool(handler: ->(arguments, env) { [arguments, env] })

      expect(built.invoke({ 'a' => 1 }, { 'e' => 2 })).to eq([{ 'a' => 1 }, { 'e' => 2 }])
    end

    it 'resolves a "Class.method" handler when called' do
      expect(tool(handler: 'TestMCPTool.echo').invoke({ 'message' => 'hi' }, {})).to eq('echo:hi')
      expect(tool(handler: 'TestMCP::NestedTool.ping').invoke({ 'n' => 1 }, {})).to eq('pong:1')
    end
  end

  describe 'refused definitions' do
    {
      'a name with a space' => [{ name: 'get status' }, /must match/],
      'a name with a slash' => [{ name: 'tools/get' }, /must match/],
      'a name over 128 characters' => [{ name: 'a' * 129 }, /must match/],
      'a non-String name' => [{ name: :get_status }, /must match/],
      'a blank description' => [{ description: '  ' }, /description must be a non-blank String/],
      'no handler' => [{ handler: nil }, /handler must respond to #call/],
      'a handler that names no method' => [{ handler: 'JustAClass' }, /handler must respond to #call/],
      'an input schema that is not a Hash' => [{ input_schema: 'object' }, /input_schema must be a Hash/],
      'an input schema whose root is not an object' => [{ input_schema: { type: 'array' } }, /type "object" at its root/],
      'an input schema that is not valid JSON Schema' => [{ input_schema: { type: 'object', properties: 5 } },
                                                          /not a valid JSON Schema/],
      'an input schema in an unknown dialect' => [{ input_schema: { '$schema' => 'https://example.com/dialect', type: 'object' } },
                                                  /cannot be used: UnknownRef/],
      'an output schema that is not valid JSON Schema' => [{ output_schema: { type: 'no-such-type' } },
                                                           /output_schema is not a valid JSON Schema/],
      'a $ref to a network address' => [
        { input_schema: { type: 'object', properties: { a: { '$ref' => 'https://example.com/schema.json' } } } },
        /\$ref to a network address/,
      ],
      'an x-mcp-header annotation' => [
        { input_schema: { type: 'object', properties: { region: { type: 'string', 'x-mcp-header' => 'Region' } } } },
        /x-mcp-header, which Otto does not support/,
      ],
      'a scope with a space' => [{ scopes: ['handoff read'] }, /scopes must be OAuth scope tokens/],
      'a scope with a quote' => [{ scopes: ['hand"off'] }, /scopes must be OAuth scope tokens/],
      'a non-String scope' => [{ scopes: [:admin] }, /scopes must be OAuth scope tokens/],
      'scopes of false' => [{ scopes: false }, /scopes must be a String or an Array of OAuth scope tokens, got FalseClass/],
      'an input schema of false' => [{ input_schema: false }, /input_schema must be a Hash/],
      'an output schema of false, which would skip every check' => [{ output_schema: false }, /output_schema must be a Hash/],
      'an output schema of true' => [{ output_schema: true }, /output_schema must be a Hash/],
    }.each do |label, (overrides, message)|
      it "refuses #{label}" do
        expect { tool(**overrides) }.to raise_error(ArgumentError, message)
      end
    end

    {
      'a $ref to a definition that does not exist' => { '$ref' => '#/$defs/missing' },
      'a $ref to a relative document' => { '$ref' => 'other.json' },
      'a $ref to an anchor that does not exist' => { '$ref' => '#nowhere' },
    }.each do |label, reference|
      it "refuses #{label}, though no call has reached it yet" do
        schema = { type: 'object', properties: { deep: { type: 'object', properties: { id: reference } } } }

        expect { tool(input_schema: schema) }.to raise_error(ArgumentError, /input_schema cannot be used/)
        expect { tool(output_schema: schema) }.to raise_error(ArgumentError, /output_schema cannot be used/)
      end
    end

    # json_schemer's error quotes the reference, and full_message includes
    # the cause.
    it 'does not print a reference it cannot resolve, in the message or a cause' do
      schema = { type: 'object', properties: { a: { '$ref' => '//admin:pa55word@schemas.example.com/a.json' } } }

      expect { tool(input_schema: schema) }.to raise_error(ArgumentError) { |error|
        expect(error.message).to eq('MCP tool get_delivery_status input_schema cannot be used: UnknownRef')
        expect(error.cause).to be_nil
        expect(error.full_message(highlight: false)).not_to include('pa55word')
      }
    end

    it 'accepts a local $ref' do
      schema = { type: 'object', properties: { id: { '$ref' => '#/$defs/id' } }, '$defs' => { id: { type: 'string' } } }

      expect(tool(input_schema: schema).input_violations('id' => 7)).to eq(['value at `/id` is not a string'])
    end

    it 'accepts a draft-07 schema' do
      schema = { '$schema' => 'http://json-schema.org/draft-07/schema#', type: 'object' }

      expect(tool(input_schema: schema).input_violations({})).to be_empty
    end
  end

  # An $id below the root begins a schema resource, and a $ref in it is
  # resolved against that resource, not against the document root.
  describe 'a $ref inside an embedded schema resource' do
    let(:date) { { type: 'string', pattern: '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' } }
    let(:embedded) do
      { type: 'object', required: ['day'], properties: {
        day: { '$id' => 'https://schemas.example/day.json', '$defs' => { date: date }, '$ref' => '#/$defs/date' },
      } }
    end
    let(:sibling) do
      { type: 'object', required: ['day'],
        properties: { day: { '$id' => 'https://schemas.example/v1/day.json', '$ref' => 'date.json' } },
        '$defs' => { date: date.merge('$id' => 'https://schemas.example/v1/date.json') } }
    end

    it 'is resolved in that resource, as json_schemer resolves it' do
      expect(JSONSchemer.schema(embedded).valid?({ 'day' => '2026-11-29' })).to be(true)

      expect(tool(input_schema: embedded).input_violations({ 'day' => '2026-11-29' })).to be_empty
      expect(tool(input_schema: embedded).input_violations({ 'day' => 'soon' }))
        .to eq(['string at `/day` does not match pattern: ^[0-9]{4}-[0-9]{2}-[0-9]{2}$'])
      expect(tool(output_schema: embedded).output_violations({ 'day' => '2026-11-29' })).to be_empty
    end

    it 'is resolved against the base URI of that resource when it names another document' do
      expect(JSONSchemer.schema(sibling).valid?({ 'day' => '2026-11-29' })).to be(true)

      expect(tool(input_schema: sibling).input_violations({ 'day' => '2026-11-29' })).to be_empty
      expect(tool(input_schema: sibling).input_violations({ 'day' => 'soon' })).not_to be_empty
    end

    it 'is refused when that resource cannot resolve it, even where the root could' do
      schema = { type: 'object', '$defs' => { date: date },
                 properties: { day: { '$id' => 'https://schemas.example/day.json', '$ref' => '#/$defs/date' } } }

      expect { JSONSchemer.schema(schema).valid?({ 'day' => '2026-11-29' }) }.to raise_error(JSONSchemer::InvalidRefPointer)
      expect { tool(input_schema: schema) }.to raise_error(ArgumentError, /input_schema cannot be used: InvalidRefPointer/)
    end

    # The embedded resource's base is an https URL, so the reference
    # resolves to one, and a resolver configured globally would fetch it.
    it 'is never fetched, whatever resolver json_schemer is configured with' do
      asked    = []
      previous = JSONSchemer.configuration.ref_resolver
      JSONSchemer.configuration.ref_resolver = lambda { |uri|
        asked << uri.to_s
        { 'type' => 'string' }
      }
      schema = { type: 'object', properties: { day: { '$id' => 'https://schemas.example/day.json', '$ref' => 'date.json' } } }

      expect { tool(input_schema: schema) }.to raise_error(ArgumentError, /input_schema cannot be used: UnknownRef/)
      expect(asked).to be_empty
    ensure
      JSONSchemer.configuration.ref_resolver = previous
    end
  end

  # The values of const, enum, default, examples and an unknown keyword are
  # data, not subschemas. A $ref, $id, $anchor or x-mcp-header key in one
  # means nothing.
  describe 'schema keywords inside values' do
    let(:value) do
      { '$ref' => 'daily.json', '$id' => 'https://elsewhere.example/x', '$anchor' => 'here',
        'next' => { '$ref' => 'https://schemas.example/daily.json', 'x-mcp-header' => 'Region' } }
    end

    { 'const' => ->(value) { { const: value } }, 'enum' => ->(value) { { enum: [value] } } }.each do |keyword, report|
      it "are not read under #{keyword}, which still fixes the value" do
        schema = { type: 'object', properties: { report: report.call(value) } }

        expect(tool(input_schema: schema).input_violations({ 'report' => value })).to be_empty
        expect(tool(input_schema: schema).input_violations({ 'report' => {} })).not_to be_empty
        expect(tool(output_schema: schema).output_violations({ 'report' => value })).to be_empty
      end
    end

    {
      'default' => ->(value) { { type: 'object', default: value } },
      'examples' => ->(value) { { type: 'object', examples: [value] } },
      'an unknown keyword' => ->(value) { { type: 'object', 'x-sample' => value } },
    }.each do |keyword, report|
      it "are not read under #{keyword}" do
        schema = { type: 'object', properties: { report: report.call(value) } }

        expect(tool(input_schema: schema).input_schema.dig('properties', 'report'))
          .to eq(JSON.parse(JSON.generate(report.call(value))))
        expect(tool(output_schema: schema).output_violations({ 'report' => {} })).to be_empty
      end
    end

    it 'are still read in a subschema beside such a value' do
      schema = { type: 'object', properties: { report: { const: value, 'x-mcp-header' => 'Report' } } }

      expect { tool(input_schema: schema) }.to raise_error(ArgumentError, /x-mcp-header, which Otto does not support/)
    end

    draft7 = 'http://json-schema.org/draft-07/schema#'
    {
      'items' => ->(inner) { { type: 'object', properties: { a: { type: 'array', items: inner } } } },
      'prefixItems' => ->(inner) { { type: 'object', properties: { a: { prefixItems: [inner] } } } },
      'additionalItems' => ->(inner) { { '$schema' => draft7, type: 'object', properties: { a: { items: [true], additionalItems: inner } } } },
      'dependencies' => ->(inner) { { type: 'object', dependencies: { a: inner } } },
      'contentSchema' => ->(inner) { { type: 'object', properties: { a: { contentSchema: inner } } } },
      'not' => ->(inner) { { type: 'object', properties: { a: { not: inner } } } },
    }.each do |keyword, holder|
      it "are read under #{keyword}, which has a subschema" do
        expect { tool(input_schema: holder.call({ '$ref' => '#/definitions/missing' })) }
          .to raise_error(ArgumentError, /input_schema cannot be used: InvalidRefPointer/)
        expect { tool(input_schema: holder.call({ '$ref' => 'https://schemas.example/a.json' })) }
          .to raise_error(ArgumentError, /\$ref to a network address/)
        expect { tool(input_schema: holder.call({ type: 'string', 'x-mcp-header' => 'A' })) }
          .to raise_error(ArgumentError, /x-mcp-header, which Otto does not support/)
      end
    end
  end

  # json_schemer reads the target of a reference as a schema wherever it is,
  # and so does a client that follows the reference.
  describe 'a value that a reference points into' do
    def undeclared(schema)
      described_class.undeclared('positional', 'd', schema, 'TestMCPTool.echo')
    end

    def annotated_under(reference)
      { type: 'object', properties: { region: { '$ref' => reference } },
        'x-shared' => { 'r' => { type: 'string', 'x-mcp-header' => 'Region' }, 'a/b' => { 'x-mcp-header' => 'Slash' } } }
    end

    ['#/x-shared/r', '#/x-shared/a~1b'].each do |reference|
      it "is checked for x-mcp-header when a $ref to #{reference} reaches it, in a declared and a positional tool" do
        expect { tool(input_schema: annotated_under(reference)) }
          .to raise_error(ArgumentError, /input_schema uses x-mcp-header, which Otto does not support/)
        expect { undeclared(annotated_under(reference)) }
          .to raise_error(ArgumentError, /input_schema uses x-mcp-header, which Otto does not support/)
      end
    end

    it 'is checked at the end of a chain of references' do
      schema = { type: 'object', properties: { region: { '$ref' => '#/x-a' } },
                 'x-a' => { '$ref' => '#/x-b' }, 'x-b' => { type: 'string', 'x-mcp-header' => 'Region' } }

      expect { tool(input_schema: schema) }.to raise_error(ArgumentError, /x-mcp-header/)
      expect { undeclared(schema) }.to raise_error(ArgumentError, /x-mcp-header/)
    end

    # The pointer inside the embedded resource names that resource's own
    # x-shared, as json_schemer resolves it.
    it 'is found in the schema resource the reference is in' do
      inner_annotated = { 'r' => { type: 'string', 'x-mcp-header' => 'Region' } }
      inner_plain     = { 'r' => { type: 'string' } }
      build = lambda do |root_shared, inner_shared|
        { type: 'object', 'x-shared' => root_shared,
          properties: { item: { '$id' => 'https://schemas.example/item.json', type: 'object',
                                properties: { region: { '$ref' => '#/x-shared/r' } }, 'x-shared' => inner_shared } } }
      end

      expect { tool(input_schema: build.call(inner_plain, inner_annotated)) }.to raise_error(ArgumentError, /x-mcp-header/)
      expect { undeclared(build.call(inner_plain, inner_annotated)) }.to raise_error(ArgumentError, /x-mcp-header/)
      expect { tool(input_schema: build.call(inner_annotated, inner_plain)) }.not_to raise_error
      expect { undeclared(build.call(inner_annotated, inner_plain)) }.not_to raise_error
    end

    it 'is left alone when no reference reaches it' do
      schema = { type: 'object', properties: { region: { type: 'string' } }, 'x-shared' => { 'r' => { 'x-mcp-header' => 'Region' } } }

      expect { tool(input_schema: schema) }.not_to raise_error
      expect { undeclared(schema) }.not_to raise_error
    end
  end

  describe 'a $dynamicRef' do
    def holding(reference)
      { type: 'object', properties: { a: { '$dynamicRef' => reference } }, '$defs' => { 'd' => { type: 'string' } } }
    end

    it 'is resolved at registration, so one to nothing fails it' do
      expect { tool(input_schema: holding('#/$defs/missing')) }
        .to raise_error(ArgumentError, /input_schema cannot be used: InvalidRefPointer/)
    end

    it 'fails the registration when it names a network address, which is never fetched' do
      expect { tool(input_schema: holding('https://schemas.example/a.json')) }
        .to raise_error(ArgumentError, /input_schema has a \$dynamicRef to a network address, which Otto does not fetch/)
    end

    it 'checks arguments against the schema it names' do
      dynamic = tool(input_schema: holding('#/$defs/d'))

      expect(dynamic.input_violations({ 'a' => 'x' })).to be_empty
      expect(dynamic.input_violations({ 'a' => 1 })).not_to be_empty
    end

    it 'is resolved as the $recursiveRef of 2019-09 is' do
      draft201909 = 'https://json-schema.org/draft/2019-09/schema'
      recursive   = lambda do |reference|
        { '$schema' => draft201909, type: 'object', properties: { a: { '$recursiveRef' => reference } } }
      end

      expect { tool(input_schema: recursive.call('#/missing')) }
        .to raise_error(ArgumentError, /input_schema cannot be used: InvalidRefPointer/)
      expect { tool(input_schema: recursive.call('https://schemas.example/a.json')) }
        .to raise_error(ArgumentError, /input_schema has a \$recursiveRef to a network address/)
      expect(tool(input_schema: recursive.call('#')).input_violations({ 'a' => { 'a' => {} } })).to be_empty
    end
  end

  describe 'a $ref at the root in a dialect before 2019-09' do
    let(:draft7) { 'http://json-schema.org/draft-07/schema#' }
    let(:shared) { { 'a' => { type: 'object', properties: { x: { type: 'string' } } } } }

    it 'fails the registration of an input or an output schema, since the keywords beside it are ignored' do
      schema = { '$schema' => draft7, type: 'object', '$ref' => '#/definitions/a', definitions: shared }

      expect { tool(input_schema: schema) }.to raise_error(
        ArgumentError, 'MCP tool get_delivery_status input_schema has $ref at its root, and its $schema ignores ' \
                       'the keywords beside a $ref there. Move the $ref into allOf, or use 2020-12'
      )
      expect { tool(output_schema: schema) }.to raise_error(ArgumentError, /output_schema has \$ref at its root/)
    end

    it 'is accepted inside allOf, where the root is closed' do
      schema = { '$schema' => draft7, type: 'object', allOf: [{ '$ref' => '#/definitions/a' }],
                 properties: { x: {} }, definitions: shared }

      expect(tool(input_schema: schema).input_violations({ 'x' => 'a' })).to be_empty
      expect(tool(input_schema: schema).input_violations({ 'x' => 'a', 'extra' => 1 })).not_to be_empty
    end

    it 'is still accepted in 2020-12, where the keywords beside it apply' do
      schema = { type: 'object', '$ref' => '#/$defs/a', '$defs' => shared }

      expect(tool(input_schema: schema).input_violations({ 'x' => 'a' })).to be_empty
      expect(tool(input_schema: schema).input_violations({ 'x' => 'a', 'extra' => 1 })).not_to be_empty
    end
  end

  describe '.undeclared' do
    subject(:legacy) { described_class.undeclared('anything goes/here', 'Tool: x', schema, 'TestMCPTool.echo') }

    let(:schema) { { type: 'object', properties: {}, required: [] } }

    it 'keeps exactly what it was given' do
      expect(legacy.listing).to eq(name: 'anything goes/here', description: 'Tool: x', inputSchema: schema)
      expect(legacy.listing[:inputSchema]).to be(schema)
    end

    it 'is not declared, has no scopes and admits anyone' do
      expect(legacy).not_to be_declared
      expect(legacy.scopes).to be_empty
      expect(legacy.permits?(nil)).to be(true)
    end

    it 'does not need json_schemer' do
      allow(Otto::MCP::Validator).to receive(:ensure_available!).and_raise(Otto::OptionalDependencyError, 'missing')

      expect { described_class.undeclared('t', 'd', schema, 'TestMCPTool.echo') }.not_to raise_error
      expect { tool }.to raise_error(Otto::OptionalDependencyError)
    end

    # It would be advertised, and a client would send the argument in a
    # header that Otto does not check.
    {
      'a String key' => { type: 'object', properties: { region: { type: 'string', 'x-mcp-header' => 'Region' } } },
      'a Symbol key' => { type: 'object', properties: { region: { type: 'string', 'x-mcp-header': 'Region' } } },
      'a nested property' => { 'type' => 'object',
                               'properties' => { 'where' => { 'type' => 'object',
                                                              'properties' => { 'region' => { 'x-mcp-header' => 'Region' } } } } },
    }.each do |label, annotated|
      it "refuses an input schema with x-mcp-header under #{label}, as a declared tool does" do
        expect { described_class.undeclared('regional', 'd', annotated, 'TestMCPTool.echo') }
          .to raise_error(ArgumentError, 'MCP tool regional input_schema uses x-mcp-header, which Otto does not support')
        expect { tool(input_schema: annotated) }.to raise_error(ArgumentError, /x-mcp-header, which Otto does not support/)
      end
    end

    it 'accepts x-mcp-header inside a value, and a schema that is not a Hash' do
      literal = { type: 'object', properties: { region: { const: { 'x-mcp-header' => 'Region' } } } }

      expect(described_class.undeclared('t', 'd', literal, 'TestMCPTool.echo').listing[:inputSchema]).to be(literal)
      expect(described_class.undeclared('t', 'd', nil, 'TestMCPTool.echo').listing[:inputSchema]).to be_nil
    end
  end
end
