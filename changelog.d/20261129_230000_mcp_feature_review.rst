Added
-----

- ``implied_scopes:`` maps a scope to the narrower scopes it implies,
  followed through every step. A token with the broader scope is granted the
  narrower ones in the lists, in the check on every call and in the
  ``Otto::MCP::Auth::Context`` a handler reads. The 2026-07-28 text says
  "Servers **MUST** account for scope hierarchies, where a broader scope
  implies narrower ones, when deciding whether a token is sufficient for an
  operation." (``basic/authorization/index.mdx`` lines 424 and 425).

Changed
-------

- An MCP endpoint with an authenticator, whose ``caller_rate_limits`` is not
  ``false``, defaults to ``requests_per_minute: 600`` and
  ``tools_per_minute: false`` per IP address. Every caller of a hosted
  client that reaches the endpoint from one address shared the limits of
  ``60`` requests and ``20`` tool calls a minute, so one tenant could use up
  another's. Tool calls are counted per caller and tenant.
  ``tools_per_minute: false`` is accepted on any endpoint.

- A tool or resource handler that raises ``Otto::ForbiddenError``, such as
  ``Otto::Security::AuthorizationError``, gets ``403`` and the JSON-RPC error
  ``403`` with the error's message in ``data``, under both revisions, and the
  audit outcome ``forbidden``. It got ``500`` and ``-32603``.

- A refused MCP token is logged: a request with no token at info, and a
  token or credential the endpoint refuses as a warning. The token is not
  logged.

Fixed
-----

- The protected resource metadata is served at the path the
  ``WWW-Authenticate`` challenge names: the well-known path followed by the
  path of ``resource_uri``. It was served after the endpoint path, so an
  endpoint whose path differs from that of ``resource_uri`` named a URL that
  answered ``404``. The path is matched exactly, never as a route pattern.

- On an endpoint that serves both revisions, the ``-32022`` to a request
  whose header and ``_meta`` both name ``2024-11-05`` lists only
  ``2026-07-28``. It listed ``2024-11-05`` too, so a client that chose from
  the list sent the same request again.

Documentation
-------------

- ``docs/guides/mcp.md`` says which refusals are logged, that
  ``enable_validation`` answers ``-32600`` before the protocol version is
  read, and how the limits per IP address meet the limits per caller.
  ``docs/migrating/v2.14.0.md`` lists the changes as items 49 to 54.

AI Assistance
-------------

- These fixes follow a review of the whole MCP 2.14 branch made with AI
  assistance. Each finding was reproduced with a probe before it was fixed,
  and each fix has a spec that fails without it.
