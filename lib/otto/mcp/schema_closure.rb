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
    # A subschema is checked together with the subschemas that apply to the
    # same value: +allOf+, +anyOf+, +oneOf+, +then+, +else+ and
    # +dependentSchemas+ entries need not close what their parent already
    # closes, and a parent with +allOf+, +anyOf+, +oneOf+ or +$ref+ leaves the
    # closing to them. +if+, +not+, +contains+ and +propertyNames+ only narrow
    # what a value may be, so they are not checked. Entries of +$defs+ (and
    # +definitions+) are checked on their own. The members of +enum+,
    # +const+, +default+ and +examples+ are values, not subschemas, and are
    # never read.
    #
    # The keywords are those of JSON Schema 2020-12, the dialect MCP assumes
    # when +$schema+ is absent. A subschema that declares another dialect is
    # reported, since its keywords may mean something else.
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
      MEMBER_MAPS   = %w[properties patternProperties].freeze
      MEMBER_LISTS  = %w[prefixItems].freeze
      MEMBER_SCHEMA = %w[additionalProperties unevaluatedProperties items unevaluatedItems].freeze

      # Keywords whose subschemas describe the same value as their parent.
      IN_PLACE_MAPS   = %w[dependentSchemas].freeze
      IN_PLACE_LISTS  = %w[allOf anyOf oneOf].freeze
      IN_PLACE_SCHEMA = %w[then else].freeze

      DEFINITIONS = %w[$defs definitions].freeze

      # @param schema [Hash] a String-keyed JSON Schema
      # @return [Array<String>] one message per open place, each naming its
      #   JSON pointer; empty when every place is closed
      def self.open_places(schema)
        [].tap { |found| visit(schema, '#', [], found) }
      end

      # @param closed [Array<String>] the kinds of value an enclosing schema
      #   that applies to this same value already closes or excludes
      def self.visit(node, pointer, closed, found)
        case node
        when true
          found << "#{pointer} is true, which matches any value" unless (CLOSERS.keys - closed).empty?
        when Hash
          report(node, pointer, closed, found)
          descend(node, pointer, closed | shut(node), found)
        end
      end
      private_class_method :visit

      def self.report(node, pointer, closed, found)
        dialect = node['$schema']
        found << "#{pointer} declares $schema #{dialect}, and only JSON Schema 2020-12 can be checked" if dialect && !DIALECTS.include?(dialect)
        return if delegates?(node)

        (CLOSERS.keys - closed - shut(node)).each do |kind|
          found << "#{pointer} can match an #{kind} and states neither #{CLOSERS[kind].join(' nor ')}"
        end
      end
      private_class_method :report

      # The kinds of value this schema closes, or excludes by its type. An
      # enum or a const fixes the value, so nothing is left open.
      def self.shut(node)
        return CLOSERS.keys if node.key?('enum') || node.key?('const')

        CLOSERS.filter_map do |kind, keywords|
          kind if keywords.any? { |keyword| node.key?(keyword) } || (node.key?('type') && !Array(node['type']).include?(kind))
        end
      end
      private_class_method :shut

      def self.delegates?(node)
        node.key?('$ref') || node.key?('$dynamicRef') || IN_PLACE_LISTS.any? { |keyword| node.key?(keyword) }
      end
      private_class_method :delegates?

      def self.descend(node, pointer, closed, found)
        node.each do |keyword, value|
          here = "#{pointer}/#{escape(keyword)}"
          case keyword
          when *MEMBER_MAPS, *DEFINITIONS then each_entry(value, here) { |entry, at| visit(entry, at, [], found) }
          when *MEMBER_LISTS then each_item(value, here) { |entry, at| visit(entry, at, [], found) }
          when *MEMBER_SCHEMA then visit(value, here, [], found) if value.is_a?(Hash)
          when *IN_PLACE_MAPS then each_entry(value, here) { |entry, at| visit(entry, at, closed, found) }
          when *IN_PLACE_LISTS then each_item(value, here) { |entry, at| visit(entry, at, closed, found) }
          when *IN_PLACE_SCHEMA then visit(value, here, closed, found)
          end
        end
      end
      private_class_method :descend

      def self.each_entry(value, pointer)
        value.each { |name, entry| yield entry, "#{pointer}/#{escape(name)}" } if value.is_a?(Hash)
      end
      private_class_method :each_entry

      def self.each_item(value, pointer)
        value.each_with_index { |entry, index| yield entry, "#{pointer}/#{index}" } if value.is_a?(Array)
      end
      private_class_method :each_item

      # RFC 6901: ~ and / in a member name are written ~0 and ~1.
      def self.escape(name)
        name.to_s.gsub('~', '~0').gsub('/', '~1')
      end
      private_class_method :escape
    end
  end
end
