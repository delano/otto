Added
-----

- An MCP endpoint with an authenticator limits each verified caller, after
  authentication: ``caller_rate_limits:`` (``mcp_caller_rate_limits:`` on
  ``Otto.new``) sets ``requests_per_minute`` (default ``120``) and
  ``tool_calls_per_minute`` (default ``20``), and optionally
  ``tenant_requests_per_minute`` and ``tenant_tool_calls_per_minute``. A
  request over a limit gets ``429`` with ``Retry-After`` and the JSON-RPC code
  ``429`` (``Otto::MCP::TOO_MANY_REQUESTS``). A caller is the issuer, subject
  and tenant of its context: the client ID is left out, since a client can
  choose its own. The request limits are charged after authentication and
  before the body is read, parsed or validated; the tool call limits once
  the body names ``tools/call``. The count is kept by
  ``rate_limit_counter:``, an object that responds to
  ``call(key, period_seconds)`` and returns the new count, or by the
  ``increment`` of ``Rack::Attack.cache.store`` when it has a store. Keys end
  with an HMAC of the caller or tenant under a key derived from
  ``request_state_secret:``, or with a plain SHA-256 without it. Outside the
  hosted profile an endpoint with no counter logs a warning at boot and does
  not limit callers; ``caller_rate_limits: false`` turns the limits off.

- A counter that raises, or returns anything but an Integer, refuses the
  request with ``503``, ``Retry-After`` and the JSON-RPC code ``503``
  (``Otto::MCP::SERVICE_UNAVAILABLE``), and Otto logs the exception class.
  The default counter does not call ``Rack::Attack.cache.count``, which
  counts ``1`` when the store's ``increment`` answers ``nil``, as
  rack-attack's Redis and Dalli proxies do when the store cannot be reached.

- ``max_body_bytes:`` (default ``1048576``) is the largest request body the
  MCP endpoint reads. A longer body gets ``413`` and the JSON-RPC code ``413``
  (``Otto::MCP::CONTENT_TOO_LARGE``) before authentication, whether or not
  the request has a ``Content-Length``. ``false`` turns the limit off. The
  body limit and the Origin check run before any middleware the application
  adds, whenever it adds it. The body is read once and replaced in
  ``rack.input`` by a rewindable buffer, so nothing after it depends on the
  input being able to rewind.

- Otto logs one ``MCP call`` line at ``info`` level for each ``tools/call``
  and ``resources/read``, with the tool or resource, an outcome, the
  duration in microseconds and the verified caller's subject, client ID,
  tenant and issuer. A tool name or resource URI that the endpoint did not
  register is written as ``[unregistered]``. The line never contains
  arguments, results, ``requestState``, input request URLs or messages, or
  the token itself. ``audit:`` takes an object that responds to
  ``call(entry)`` and is given the same entry as a frozen Hash; when it
  raises, the response is unchanged and only the exception class is logged.

- ``input_request_origins:`` lists the origins an input request URL may point
  to: ``http://`` or ``https://``, a DNS name or an IP address, and an
  optional port. A URL outside the list fails the call with ``500`` and the
  log code ``input_request_url_refused``.

Changed
-------

- ``hosted: true`` also refuses to boot without a counter for the caller rate
  limits, with ``caller_rate_limits: false``, with ``max_body_bytes: false``,
  or with an ``input_request_origins:`` entry that is not https. On a hosted
  endpoint an input request URL that is not https, or any input request while
  ``input_request_origins:`` is not set, fails the call.

- ``Otto::MCP::InputRequired.url`` raises ``ArgumentError`` for a URL with a
  user name or password in it.

- Each argument violation in an invalid-arguments result is cut to 256
  characters.

- With ``enable_rate_limiting`` on, Otto logs a warning the first time a
  request reaches the MCP endpoint without passing through ``Rack::Attack``.
  The ``tools/call`` throttle no longer reads more than one byte past
  ``max_body_bytes``, and does not parse or count a longer body.

Documentation
-------------

- ``docs/guides/mcp.md`` covers the limits per caller, the body limit, the
  audit log and the checks on input request URLs.

AI Assistance
-------------

- The request guards were designed and implemented with AI assistance from a
  review of the MCP security gap analysis, against the specification text at
  commit ``bd5bc16`` of modelcontextprotocol/modelcontextprotocol.
