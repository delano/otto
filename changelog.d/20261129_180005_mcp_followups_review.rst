Changed
-------

- A ``$ref`` at the root of an MCP tool's input or output schema raises
  ``ArgumentError`` when the ``$schema`` is a dialect older than 2019-09.
  Such a dialect ignores the keywords beside the ``$ref``, so the
  ``additionalProperties: false`` Otto adds had no effect and the root
  accepted members it does not name. Put the ``$ref`` in ``allOf``.

Fixed
-----

- An ``x-mcp-header`` in a value that a reference points into, such as one
  under an unknown keyword named by ``'$ref' => '#/x-shared/region'``, was
  registered and advertised, though json_schemer reads that target as a
  subschema. It raises ``ArgumentError`` for a declared tool and for one
  registered positionally.

- ``$dynamicRef``, and the ``$recursiveRef`` of 2019-09, are resolved at
  registration as ``$ref`` is. One that named nothing in the schema, or a
  network address, registered, and every call that reached it got ``500``
  and ``-32603``.

Documentation
-------------

- ``docs/migrating/v2.14.0.md`` items 47 and 48 record these, item 32 names
  the reference case, and item 46 quotes the specification for the String or
  Integer id rule.

AI Assistance
-------------

- A review of these follow-ups was made with AI assistance. Each finding was
  confirmed with a probe before it was fixed, and each fix with a spec that
  fails without it.
