# lib/otto/mcp/schema_closure.rb
#
# frozen_string_literal: true

class Otto
  module MCP
    # Finds the places in a JSON Schema where a conforming value could have
    # members the schema does not describe: a subschema that can match an
    # object and states neither +additionalProperties+ nor
    # +unevaluatedProperties+, one that can match an array and states neither
    # +items+ nor +unevaluatedItems+, and a subschema of +true+. A stated
    # +true+ for one of those four keywords is the schema's own choice and is
    # not reported.
    #
    # Subschemas that describe a member or an item are checked on their own:
    # those under +properties+, +patternProperties+, +additionalProperties+,
    # +unevaluatedProperties+, +prefixItems+, +items+, +contains+ and
    # +unevaluatedItems+. So are the entries of +$defs+ and +definitions+.
    #
    # Subschemas under +allOf+, +anyOf+, +oneOf+, +if+, +then+, +else+ and
    # +dependentSchemas+ describe the same value as their parent, so they need
    # not close what the parent closes. The members they describe count as
    # evaluated for an +unevaluatedProperties+ or +unevaluatedItems+ beside
    # them, and are checked like any other. A parent with +allOf+, +anyOf+,
    # +oneOf+ or +$ref+ leaves its own closing to those subschemas.
    #
    # +not+ and +propertyNames+ describe no member's value and mark no member
    # as evaluated. Their subschemas are checked for references only.
    #
    # A +$ref+ is followed only as +#+, +#/$defs/<name>+ or
    # +#/definitions/<name>+, each of which is checked on its own. Any other
    # reference, an anchor, a dynamic or recursive reference, and an +$id+
    # below the root are reported: the target of such a reference could be
    # a place that is checked only together with its parent, or not at all.
    #
    # The keywords are those of JSON Schema 2020-12, the dialect MCP assumes
    # when +$schema+ is absent. A subschema that declares another dialect is
    # reported, since its keywords may mean something else. The members of
    # +enum+, +const+, +default+ and +examples+ are values, not subschemas,
    # and are never read.
    #
    # @api private
    module SchemaClosure
      DIALECTS = %w[
        https://json-schema.org/draft/2020-12/schema
        https://json-schema.org/draft/2020-12/schema#
      ].freeze

      # The keywords that close each kind of value.
      CLOSERS = {
        'object' => %w[additionalProperties unevaluatedProperties].freeze,
        'array' => %w[items unevaluatedItems].freeze,
      }.freeze

      # Keywords whose subschemas describe a member or an item.
      MEMBER_MAPS    = %w[properties patternProperties].freeze
      MEMBER_LISTS   = %w[prefixItems].freeze
      MEMBER_CLOSERS = CLOSERS.values.flatten.freeze
      MEMBER_SCHEMAS = %w[contains].freeze

      # Keywords whose subschemas describe the same value as their parent.
      IN_PLACE_MAPS    = %w[dependentSchemas].freeze
      IN_PLACE_LISTS   = %w[allOf anyOf oneOf].freeze
      IN_PLACE_SCHEMAS = %w[if then else].freeze

      # Keywords whose subschemas are checked for references only.
      REFERENCES_ONLY = %w[not propertyNames].freeze

      DEFINITIONS = %w[$defs definitions].freeze

      # A schema with one of these leaves its closing to other subschemas.
      DELEGATING = %w[$ref $dynamicRef allOf anyOf oneOf].freeze

      # The references whose target is checked on its own.
      REFERENCE = %r{\A#(?:/(?:\$defs|definitions)/[^/%]+)?\z}

      UNFOLLOWED = %w[$anchor $dynamicAnchor $dynamicRef $recursiveRef $recursiveAnchor].freeze

      # @param schema [Hash] a String-keyed JSON Schema
      # @return [Array<String>] one message per open place, each naming its
      #   JSON pointer; empty when every place is closed
      def self.open_places(schema)
        Walk.new.call(schema)
      end

      # One pass over a schema.
      # @api private
      class Walk
        def initialize
          @found = []
        end

        # @return [Array<String>]
        def call(schema)
          visit(schema, '#', [], references_only: false)
          @found
        end

        private

        # @param closed [Array<String>] the kinds of value an enclosing
        #   schema that applies to this same value already closes or excludes
        def visit(node, pointer, closed, references_only:)
          case node
          when true
            open = !references_only && !(CLOSERS.keys - closed).empty?
            @found << "#{pointer} is true, which matches any value" if open
          when Hash
            check_references(node, pointer)
            check_closing(node, pointer, closed) unless references_only
            descend(node, pointer, closed | shut(node), references_only)
          end
        end

        def check_references(node, pointer)
          dialect = node['$schema']
          @found << "#{pointer} declares $schema #{dialect}, and only JSON Schema 2020-12 can be checked" if dialect && !DIALECTS.include?(dialect)

          reference = node['$ref']
          followed  = reference.is_a?(String) && reference.match?(REFERENCE)
          @found << "#{pointer} has $ref #{reference}, and only #, #/$defs/<name> and #/definitions/<name> can be checked" if node.key?('$ref') && !followed
          UNFOLLOWED.each { |keyword| @found << "#{pointer} uses #{keyword}, which cannot be checked" if node.key?(keyword) }
          @found << "#{pointer} has $id, which only the root may have" if node.key?('$id') && pointer != '#'
        end

        def check_closing(node, pointer, closed)
          return if DELEGATING.any? { |keyword| node.key?(keyword) }

          (CLOSERS.keys - closed - shut(node)).each do |kind|
            @found << "#{pointer} can match an #{kind} and states neither #{CLOSERS[kind].join(' nor ')}"
          end
        end

        # The kinds of value this schema closes, or excludes by its type. An
        # enum or a const fixes the value, so nothing is left open.
        def shut(node)
          return CLOSERS.keys if node.key?('enum') || node.key?('const')

          CLOSERS.filter_map do |kind, keywords|
            kind if keywords.any? { |keyword| node.key?(keyword) } || (node.key?('type') && !Array(node['type']).include?(kind))
          end
        end

        # A member subschema starts with nothing closed. An in-place one
        # starts with what its parent closes. A stated true for a closing
        # keyword is a choice, not a place.
        def descend(node, pointer, closed, references_only)
          node.each do |keyword, value|
            here  = "#{pointer}/#{escape(keyword)}"
            place = ->(entry, at, inherited = []) { visit(entry, at, inherited, references_only: references_only) }
            case keyword
            when *REFERENCES_ONLY then visit(value, here, [], references_only: true)
            when *MEMBER_MAPS, *DEFINITIONS then each_entry(value, here) { |entry, at| place.call(entry, at) }
            when *MEMBER_LISTS then each_item(value, here) { |entry, at| place.call(entry, at) }
            when *MEMBER_CLOSERS then place.call(value, here) if value.is_a?(Hash)
            when *MEMBER_SCHEMAS then place.call(value, here)
            when *IN_PLACE_MAPS then each_entry(value, here) { |entry, at| place.call(entry, at, closed) }
            when *IN_PLACE_LISTS then each_item(value, here) { |entry, at| place.call(entry, at, closed) }
            when *IN_PLACE_SCHEMAS then place.call(value, here, closed)
            end
          end
        end

        def each_entry(value, pointer)
          value.each { |name, entry| yield entry, "#{pointer}/#{escape(name)}" } if value.is_a?(Hash)
        end

        def each_item(value, pointer)
          value.each_with_index { |entry, index| yield entry, "#{pointer}/#{index}" } if value.is_a?(Array)
        end

        # RFC 6901: ~ and / in a member name are written ~0 and ~1.
        def escape(name)
          name.to_s.gsub('~', '~0').gsub('/', '~1')
        end
      end
      private_constant :Walk
    end
  end
end
