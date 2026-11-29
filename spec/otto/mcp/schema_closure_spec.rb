# spec/otto/mcp/schema_closure_spec.rb
#
# frozen_string_literal: true

require 'spec_helper'

# The places in an output schema where a conforming result could have members
# the schema does not describe. A hosted endpoint refuses a tool whose output
# schema has any; spec/otto/mcp/hosted_endpoint_spec.rb covers that refusal.
RSpec.describe Otto::MCP::SchemaClosure do
  def open_places(schema)
    described_class.open_places(JSON.parse(JSON.generate(schema)))
  end

  def closed_object(properties = {}, others = {})
    { type: 'object', additionalProperties: false, properties: properties }.merge(others)
  end

  let(:open_object) { '%s can match an object and states neither additionalProperties nor unevaluatedProperties' }
  let(:open_array)  { '%s can match an array and states neither items nor unevaluatedItems' }

  it 'finds nothing in a schema whose every place is closed' do
    schema = closed_object(state: { enum: %w[queued revealed] }, operation_id: { type: 'string', pattern: '^op_' },
                           tags: { type: 'array', items: { type: 'string' } })

    expect(open_places(schema)).to be_empty
  end

  it 'finds an object nested in a closed root' do
    expect(open_places(closed_object(meta: { type: 'object', properties: { id: { type: 'string' } } })))
      .to eq([format(open_object, '#/properties/meta')])
  end

  it 'finds an array whose items are not described' do
    expect(open_places(closed_object(tags: { type: 'array' }))).to eq([format(open_array, '#/properties/tags')])
  end

  it 'finds an empty subschema, which can match an object or an array' do
    expect(open_places(closed_object(extra: {})))
      .to eq([format(open_object, '#/properties/extra'), format(open_array, '#/properties/extra')])
  end

  it 'finds a subschema of true' do
    expect(open_places(closed_object(extra: true))).to eq(['#/properties/extra is true, which matches any value'])
  end

  # Without a type, a format or a pattern applies to strings only, and an
  # object passes it untouched.
  it 'finds a subschema with no type that constrains strings only' do
    expect(open_places(closed_object(expires_at: { format: 'date-time' })))
      .to include(format(open_object, '#/properties/expires_at'))
  end

  it 'accepts a stated true for additionalProperties, unevaluatedProperties, items or unevaluatedItems' do
    expect(open_places({ type: 'object', additionalProperties: true })).to be_empty
    expect(open_places({ type: 'object', unevaluatedProperties: true })).to be_empty
    expect(open_places({ type: 'array', items: true })).to be_empty
    expect(open_places({ type: 'array', unevaluatedItems: true })).to be_empty
  end

  it 'treats enum and const as closed and does not read their values' do
    expect(open_places(closed_object(a: { enum: [{}, { 'type' => 'object' }] }, b: { const: { any: 'thing' } },
                                     c: { type: 'string', default: {}, examples: [{}] }))).to be_empty
  end

  {
    'patternProperties' => [{ type: 'object', additionalProperties: false, patternProperties: { '^x' => {} } }, '#/patternProperties/^x'],
    'additionalProperties' => [{ type: 'object', additionalProperties: { type: 'object' } }, '#/additionalProperties'],
    'unevaluatedProperties' => [{ type: 'object', unevaluatedProperties: { type: 'object' } }, '#/unevaluatedProperties'],
    'items' => [{ type: 'array', items: { type: 'object' } }, '#/items'],
    'prefixItems' => [{ type: 'array', prefixItems: [{ type: 'string' }, { type: 'object' }], items: false }, '#/prefixItems/1'],
    'unevaluatedItems' => [{ type: 'array', unevaluatedItems: { type: 'object' } }, '#/unevaluatedItems'],
    'contains' => [{ type: 'array', items: { type: 'string' }, contains: { type: 'object' } }, '#/contains'],
    '$defs' => [{ type: 'object', additionalProperties: false, '$defs' => { meta: { type: 'object' } } }, '#/$defs/meta'],
    'definitions' => [{ type: 'object', additionalProperties: false, definitions: { meta: { type: 'object' } } }, '#/definitions/meta'],
  }.each do |keyword, (schema, pointer)|
    it "walks #{keyword}" do
      expect(open_places(schema)).to include(format(open_object, pointer))
    end
  end

  describe 'subschemas that apply to the same value' do
    it 'need not close what their parent closes' do
      composed = { type: 'object', unevaluatedProperties: false, allOf: [{ properties: { a: { type: 'string' } } }],
                   if: { required: ['a'] }, then: { required: ['a'] }, else: true,
                   dependentSchemas: { a: { required: ['a'] } } }

      expect(open_places(composed)).to be_empty
    end

    # unevaluatedProperties and unevaluatedItems count what these describe as
    # evaluated, so an open member in them is admitted.
    {
      'if' => [{ type: 'object', properties: { state: { enum: %w[queued] } }, unevaluatedProperties: false,
                 if: { properties: { receipt: { type: 'object' } } } }, '#/if/properties/receipt'],
      'if, through patternProperties' => [{ type: 'object', unevaluatedProperties: false,
                                            if: { patternProperties: { '^x_' => { type: 'object' } } } }, '#/if/patternProperties/^x_'],
      'then' => [{ type: 'object', unevaluatedProperties: false, if: true, then: { properties: { receipt: { type: 'object' } } } },
                 '#/then/properties/receipt'],
      'dependentSchemas' => [{ type: 'object', unevaluatedProperties: false,
                               dependentSchemas: { a: { properties: { receipt: { type: 'object' } } } } },
                             '#/dependentSchemas/a/properties/receipt'],
    }.each do |label, (schema, pointer)|
      it "describe members that are checked, under #{label}" do
        expect(open_places(schema)).to eq([format(open_object, pointer)])
      end
    end

    it 'describe items that are checked, under contains' do
      schema = closed_object(items: { type: 'array', contains: { type: 'object' }, unevaluatedItems: false })

      expect(open_places(schema)).to eq([format(open_object, '#/properties/items/contains')])
      expect(open_places(closed_object(items: { type: 'array', contains: true, unevaluatedItems: false })))
        .to eq(['#/properties/items/contains is true, which matches any value'])
    end

    it 'close a parent that leaves the closing to them' do
      expect(open_places({ anyOf: [{ type: 'string' }, closed_object] })).to be_empty
      expect(open_places({ oneOf: [{ type: 'string' }, { type: 'object' }] })).to eq([format(open_object, '#/oneOf/1')])
      expect(open_places({ allOf: [true] })).to eq(['#/allOf/0 is true, which matches any value'])
    end

    it 'still describe members, which are checked as places of their own' do
      composed = { type: 'object', unevaluatedProperties: false, allOf: [{ properties: { meta: { type: 'object' } } }] }

      expect(open_places(composed)).to eq([format(open_object, '#/allOf/0/properties/meta')])
    end
  end

  describe 'references' do
    it 'leaves the closing to a target in $defs or definitions, which is checked on its own' do
      schema = closed_object({ meta: { '$ref' => '#/$defs/meta' }, tag: { '$ref' => '#/definitions/tag' } },
                             '$defs' => { meta: closed_object }, definitions: { tag: { type: 'string' } })

      expect(open_places(schema)).to be_empty
      expect(open_places(closed_object(meta: { '$ref' => '#/$defs/meta' }).merge('$defs' => { meta: { type: 'object' } })))
        .to eq([format(open_object, '#/$defs/meta')])
    end

    it 'accepts a reference to the root, which is checked on its own' do
      expect(open_places(closed_object(child: { '$ref' => '#' }))).to be_empty
    end

    # The target of any other reference could be a place that is checked
    # only with its parent's closing, or not at all.
    closed = ->(properties, others = {}) { { type: 'object', additionalProperties: false, properties: properties }.merge(others) }
    {
      'an allOf entry' => closed.call({ receipt: { '$ref' => '#/allOf/0' } }, allOf: [{}]),
      'an anyOf entry of true' => closed.call({ receipt: { '$ref' => '#/anyOf/0' } }, anyOf: [true, { type: 'object' }]),
      'then' => closed.call({ receipt: { '$ref' => '#/then' } }, if: true, then: {}),
      'a dependentSchemas entry' => closed.call({ receipt: { '$ref' => '#/dependentSchemas/x' } }, dependentSchemas: { x: {} }),
      'not' => closed.call({ receipt: { '$ref' => '#/not/not' } }, not: { not: {} }),
      'if' => closed.call({ receipt: { '$ref' => '#/if' } }, if: { type: 'object' }),
      'propertyNames' => closed.call({ receipt: { '$ref' => '#/$defs/n/propertyNames' } },
                                       '$defs' => { n: { type: 'string', propertyNames: { maxLength: 64 } } }),
      'an unknown keyword' => closed.call({ receipt: { '$ref' => '#/x-parts/open' } }, 'x-parts' => { open: { type: 'object' } }),
      'a percent-encoded path below $defs' => closed.call({ receipt: { '$ref' => '#/$defs/n%2Fnot' } },
                                                           '$defs' => { n: { type: 'string', not: {} } }),
    }.each do |label, schema|
      it "reports a $ref into #{label}, naming its pointer" do
        expect(open_places(schema)).to include(
          "#/properties/receipt has $ref #{schema.dig(:properties, :receipt, '$ref')}, and only #, #/$defs/<name> and " \
          '#/definitions/<name> can be checked'
        )
      end
    end

    it 'reports an anchor reference and the anchor' do
      schema = closed_object({ receipt: { '$ref' => '#open' } }, allOf: [{ '$anchor' => 'open' }])

      expect(open_places(schema)).to include(a_string_starting_with('#/properties/receipt has $ref #open'),
        '#/allOf/0 uses $anchor, which cannot be checked')
    end

    %w[$anchor $dynamicAnchor $dynamicRef $recursiveRef $recursiveAnchor].each do |keyword|
      it "reports #{keyword} with its pointer" do
        expect(open_places(closed_object(a: { type: 'string', keyword => 'x' })))
          .to eq(["#/properties/a uses #{keyword}, which cannot be checked"])
      end
    end

    it 'reports an $id below the root, and accepts one at the root' do
      expect(open_places(closed_object(a: { type: 'string', '$id' => 'a.json' })))
        .to eq(['#/properties/a has $id, which only the root may have'])
      expect(open_places(closed_object({}, '$id' => 'https://example.com/out.json'))).to be_empty
    end

    it 'checks the subschemas of not and propertyNames for references only' do
      schema = closed_object({}, not: { type: 'object', properties: { a: {} } }, propertyNames: { pattern: '^[a-z]+$' })

      expect(open_places(schema)).to be_empty
      expect(open_places(closed_object({}, not: { '$anchor' => 'x' }))).to eq(['#/not uses $anchor, which cannot be checked'])
    end
  end

  it 'escapes ~ and / in a member name, as a JSON pointer does' do
    expect(open_places(closed_object('a/b~c' => { type: 'object' }))).to eq([format(open_object, '#/properties/a~1b~0c')])
  end

  it 'reports a dialect other than JSON Schema 2020-12, whose keywords it cannot read' do
    draft7 = closed_object({}, '$schema' => 'http://json-schema.org/draft-07/schema#')

    expect(open_places(draft7)).to eq(['# declares $schema http://json-schema.org/draft-07/schema#, and only JSON Schema 2020-12 can be checked'])
    expect(open_places(closed_object({}, '$schema' => 'https://json-schema.org/draft/2020-12/schema'))).to be_empty
  end
end
