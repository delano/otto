Security
--------

- ``http_endpoint`` (``mcp_endpoint``) must be a literal path: ``/``, or
  ``/``-separated segments of letters, digits, ``-``, ``.``, ``_`` and ``~``,
  with an optional trailing ``/``. Any other path raises ``ArgumentError``
  when MCP is enabled. Otto routed a path with a ``:name`` segment, a ``*``,
  or a character such as ``?``, ``[`` or ``|`` as a pattern, while the MCP
  authentication, validation and rate-limit guards compare the request path
  with the configured path exactly. A request for ``/acme/mcp`` therefore
  reached an endpoint configured as ``/:tenant/mcp`` without a token, and a
  request for ``/mcp`` one configured as ``/mcp/?``, and could list and call
  its tools. An application that used a pattern there should mount one
  literal endpoint and take the tenant from the authenticated caller.
