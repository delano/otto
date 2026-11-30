Added
-----

- ``implied_scopes:`` maps a scope to the narrower scopes it implies,
  followed through every step. A token with the broader scope is granted the
  narrower ones in the lists, in the check on every call and in the
  ``Otto::MCP::Auth::Context`` a handler reads, which is built again in the
  authenticator's class from the members of ``Context``, or copied with its
  instance variables when that class needs keywords of its own. The 2026-07-28
  text says "Servers **MUST** account for scope hierarchies, where a broader
  scope implies narrower ones, when deciding whether a token is sufficient
  for an operation." (``basic/authorization/index.mdx`` lines 424 and 425).

Changed
-------

- An MCP endpoint that counts each verified caller defaults to
  ``requests_per_minute: 600`` and ``tools_per_minute: false`` per IP
  address. Every caller of a hosted client that reaches the endpoint from one
  address shared the limits of ``60`` requests and ``20`` tool calls a
  minute, so one tenant could use up another's. Tool calls are counted per
  caller and tenant. An endpoint that cannot count callers, for want of a
  counter, keeps ``60`` and ``20``. ``tools_per_minute: false`` is accepted
  on any endpoint, and ``Otto::MCP::Options.normalize`` leaves both out
  unless they are given.

- A ``POST`` with ``Content-Type: application/json`` to the path of an MCP
  endpoint configured in the process is left out of Otto's general throttle
  of ``100`` requests a minute per IP address, which counted an endpoint
  whose path does not start with ``/_`` and applied whenever it was lower
  than the MCP limit. ``Otto::MCP::RateLimiter.general_exempt?`` decides it
  from the registered endpoints; there is no registry of exemptions.

- A tool or resource handler that raises ``Otto::ForbiddenError``, such as
  ``Otto::Security::AuthorizationError``, is answered with the body a route
  gives the error, under both revisions, and the audit outcome
  ``forbidden``. A tool gets ``200`` and a tool result with
  ``isError: true``. A resource gets ``403`` with the code ``403``, or the answer to an
  unregistered resource if the application registered the error as ``404``.
  The registered status is not copied to the response. It got ``500`` and
  ``-32603``.

- A refused MCP token is logged: a request with no ``Authorization`` header
  at info, and a header of another scheme, a malformed one or a refused token
  as a warning. Neither the token nor the header is logged.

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
