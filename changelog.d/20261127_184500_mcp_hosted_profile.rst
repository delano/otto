Added
-----

- The ``hosted: true`` MCP option (``mcp_hosted:`` on ``Otto.new``) makes the
  application refuse to boot unless the endpoint has an authenticator, a
  ``resource_uri:`` and ``authorization_servers:``, serves ``2026-07-28``
  only, and takes every tool and resource from ``register_mcp_tool`` and
  ``register_mcp_resource`` with ``scopes:`` stated and, for tools,
  ``output_schema:`` stated. ``MCP`` and ``TOOL`` route lines raise
  ``Otto::RouteDefinitionError`` on such an endpoint, and enabling it raises
  if a tool or resource was registered first. As with the other options
  added in this release, a bare ``hosted:`` in the hash given to
  ``Otto.new`` raises ``ArgumentError`` while it enables MCP.

Documentation
-------------

- ``docs/guides/mcp.md`` covers hosted endpoints and lists what remains the
  application's work on one.

AI Assistance
-------------

- The hosted profile was designed and implemented with AI assistance from
  Delano's design note of 2026-11-26.
