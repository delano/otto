Added
-----

- ``Otto#register_mcp_tool`` registers an MCP tool together with the JSON
  Schemas Otto enforces for it. Arguments are checked against
  ``input_schema`` before the handler runs. Under ``2026-07-28`` a call that
  fails the check returns a tool result with ``isError: true``; under
  ``2024-11-05`` it gets ``400`` and ``-32602``. Both name each location and
  rule without the value. When ``output_schema`` is given, the handler's
  return value is checked before it is sent and is returned as
  ``structuredContent``; a value that does not conform is withheld and the
  call fails with a JSON-RPC internal error. Otto closes the root of both
  schemas to members they do not name, unless the schema states otherwise. A
  handler raises ``Otto::MCP::ToolError`` to return a failure
  the model can read. ``Otto#register_mcp_resource`` registers a resource
  from Ruby. Both need ``json_schemer`` and must be called before the first
  request.

- A declared tool cannot be replaced: a ``TOOL`` route line that names one
  raises ``Otto::RouteDefinitionError``.

Changed
-------

- When an MCP tool or resource handler raises, Otto no longer logs the
  exception's message. It logs the exception class, a code (``tool_failed``,
  ``tool_output_invalid`` or ``resource_failed``), an ``error_id`` and a
  sanitized backtrace. The response is unchanged under ``2024-11-05``.

- MCP tools and resources freeze with the rest of the configuration at the
  first request. Registering or replacing one afterwards raises
  ``FrozenError``. Before this, ``Otto::MCP::Registry`` accepted
  registrations at any time.

Documentation
-------------

- ``docs/guides/mcp.md`` covers declared tools.

AI Assistance
-------------

- MCP declared tools were designed and implemented with AI assistance from
  Delano's design note of 2026-11-26.
