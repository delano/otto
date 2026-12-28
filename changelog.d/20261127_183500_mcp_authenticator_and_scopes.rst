Added
-----

- The ``authenticator:`` MCP option (``mcp_authenticator:`` on ``Otto.new``)
  takes an object that responds to ``call(token, env)``. Otto reads the token
  from ``Authorization: Bearer`` and from no other header or query parameter,
  and the authenticator returns an ``Otto::MCP::Auth::Context`` (subject,
  client ID, tenant, scopes, audience and optionally issuer) for a token it
  accepts. The context is stored in ``env['otto.mcp.auth']``. A refused
  request gets ``401`` with a ``WWW-Authenticate: Bearer`` challenge.
  ``authenticator:`` and ``auth_tokens:`` cannot be combined. When the
  authenticator raises, Otto raises ``Otto::MCP::AuthenticatorError`` in its
  place, with the original's class and backtrace and without its message,
  which could quote the token.

- ``scopes:`` on a declared tool or resource lists the OAuth scopes a caller
  needs. ``tools/list`` and ``resources/list`` return only what the caller's
  scopes cover, and ``tools/call`` and ``resources/read`` check the scopes
  again whatever the lists returned. A caller who lacks a scope gets ``403``
  with an ``insufficient_scope`` challenge that names the scopes. Registering
  a tool or resource with scopes on an endpoint that has no authenticator
  raises ``ArgumentError``. A resource that requires scopes cannot be
  replaced: an ``MCP`` route line that names one raises
  ``Otto::RouteDefinitionError``.

- ``Otto.new`` reads the options added in this release only under their
  ``mcp_`` spelling (``mcp_authenticator:``, ``mcp_resource_uri:`` and so
  on). ``enable_mcp!`` accepts both spellings. When ``Otto.new`` enables
  MCP, a bare ``authenticator:`` or other name of these options in its hash
  raises ``ArgumentError``. Dropping it would leave the endpoint without the
  authentication it asked for. With MCP off, such a key stays the
  application's own.

- With ``resource_uri:`` set, Otto refuses a token whose context does not
  list that URI in its audience, and serves the OAuth protected resource
  metadata document (RFC 9728) at ``/.well-known/oauth-protected-resource``
  followed by the path of ``resource_uri:``, the URL the
  ``WWW-Authenticate`` challenge names. ``Otto::MCP::Server#protected_resource_metadata``
  returns the document for an application that serves it elsewhere.
  ``scopes_supported:`` sets the scopes named in the document and in the
  ``401`` challenge.

Changed
-------

- ``Otto::MCP::Registry#list_tools`` and ``#list_resources`` take the caller
  as an optional argument and leave out what that caller's scopes do not
  cover. Without the argument they leave out everything that requires a
  scope.

Security
--------

- A value under ``env['otto.mcp.auth']`` that the endpoint's own
  authenticator did not put there on this request is never used. The
  authentication middleware removes the key before it authenticates and
  records which authenticator produced the context, the protocol handler
  discards a context its own authenticator did not produce, and an endpoint
  with no authenticator discards the key.

Documentation
-------------

- ``docs/guides/mcp.md`` covers authenticators and scopes. Its statements
  about what MCP requires quote the specification at a pinned commit.

AI Assistance
-------------

- The MCP authenticator and scopes were designed and implemented with AI
  assistance from Delano's design note of 2026-11-26, against the
  specification text at commit ``bd5bc16`` of
  modelcontextprotocol/modelcontextprotocol.
