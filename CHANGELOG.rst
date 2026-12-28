CHANGELOG.rst
=============

The format is based on `Keep a Changelog <https://keepachangelog.com/en/1.1.0/>`__, and this project adheres to `Semantic Versioning <https://semver.org/spec/v2.0.0.html>`__.

.. raw:: html

   <!--scriv-insert-here-->

.. _changelog-2.13.1:

2.13.1 — 2026-12-28
===================

Changed
-------

- Otto now installs on Ruby 4.1: ``required_ruby_version`` is ``>= 3.2, < 4.2``.
  Like Ruby 3.5 and 4.0, Ruby 4.1 is a provisional target that CI tests without
  blocking a release. Otto's code is unchanged from 2.13.0.

.. _changelog-2.13.0:

2.13.0 — 2026-11-01
===================

Added
-----

- A resource handler declared on an ``MCP`` line can take one argument, the
  Rack env of the MCP request, so it can check permissions per request the
  way a tool handler can. A zero-argument handler is still called with no
  arguments. ``Otto::MCP::Registry#read_resource`` takes the env as an
  optional second argument and passes it to a registered handler that takes
  one argument. A handler that requires more than one argument, or a keyword
  argument, raises ``ArgumentError`` on read, which the endpoint reports as a
  JSON-RPC internal error. Before this, any handler that took an argument
  failed that way. (#296)

- ``Otto::Security::Config#existing_session_id(request)`` returns the CSRF
  binding the request already has, from the same sources as
  ``get_or_create_session_id``, or ``nil``. It never mints a binding, writes
  to the session or sets ``env['otto.csrf_binding']``. (#308)

Changed
-------

- The generated-secret warning and ``CSRF_SECRET_REQUIRED_MESSAGE`` no longer
  say that a generated secret is not valid across workers in general. Workers
  forked after the secret was generated, as in a preloaded app, share it.
  Workers that load the app themselves (cluster mode without preload),
  processes started separately, other hosts and restarts each generate their
  own secret and reject each other's tokens, and the messages now say so. The
  warning text is in
  ``Otto::Security::Config::CSRF_GENERATED_SECRET_WARNING``. (#297)

- Behind a session middleware, a strategy's ``result.session`` no longer
  replaces ``env['rack.session']``. The same holds without one when a plain
  Hash is already there, for example because upstream Rack middleware or an
  Otto handler wrapper called ``Rack::Request#session`` before the route auth
  wrapper ran. A custom strategy that returned its own session, or wrote into
  the default one, is then visible only as
  ``env['otto.strategy_result'].session``. Migration: write to
  ``env['rack.session']``, pass ``session: env['rack.session']`` to
  ``success``, or read the session through ``Otto::Request`` (whose stand-in
  the wrapper replaces) instead of ``Rack::Request`` before authentication.
  (#298)

- ``Otto::Request#session`` installs an ``Otto::Request::DefaultSession`` (an
  empty ``Hash`` subclass) instead of a plain ``{}`` when env has no session,
  and app code can see it: ``instance_of?(Hash)`` is false,
  ``YAML.safe_load`` of its YAML dump raises ``Psych::DisallowedClass``, and
  ``Marshal.dump`` records the class name, so loading the dump needs Otto.
  ``to_h`` returns a plain ``Hash``. (#298)

- Any other ``key=value`` option on an ``MCP`` or ``TOOL`` line, such as
  ``response=json``, now logs a ``MCP/tool route option not applied`` warning
  when the routes file loads with MCP enabled. The option still loads, but the
  MCP server reads only the resource URI or tool name and the handler, so it
  has no effect. (#296)

- On HTTPS requests Otto no longer reads the ``_otto_session``, ``session_id``
  or ``_session_id`` cookies as a CSRF binding. Accepting them as a fallback
  would keep the planting vector, so there is no transition period. After the
  upgrade, a token bound to one of those cookies is rejected once over HTTPS;
  the next token the client fetches is bound to ``__Host-otto_session``. Plain
  HTTP requests keep using ``_otto_session`` as before. The name follows Rack's
  ``request.scheme``: behind a TLS-terminating proxy, Otto must see the request
  as HTTPS (for example ``HTTPS=on``, ``rack.url_scheme``, or a forwarded
  header Rack honors, such as ``X-Forwarded-Proto``) for the hardening to
  apply; once proxy trust is configured, ``IPPrivacyMiddleware`` drops a
  forwarded scheme sent by a peer that fails it. If Otto sees HTTPS while the
  browser uses HTTP, the browser rejects the cookie and CSRF-protected requests
  get ``403``. (#302)

- A form rendered over HTTP that posts to HTTPS now gets ``403`` on every
  attempt when its binding lives in the cookie: the HTTP page sets
  ``_otto_session``, which the HTTPS request does not read. Migration: serve
  pages with forms over HTTPS, for example by redirecting HTTP to HTTPS and
  enabling HSTS (``Otto::Security::Config#enable_hsts!``). (#302)

- ``CSRFMiddleware`` now also sets the binding cookie on responses that are
  not HTML, when the request used a safe method (``GET``, ``HEAD``,
  ``OPTIONS``, ``TRACE``) and resolved a binding the client does not already
  send. A JSON client that fetches a token from an endpoint calling
  ``Config#get_or_create_session_id`` receives the cookie with the token and
  passes on its next POST. Two such fetches made in parallel before the client
  holds the cookie get different bindings, and only the token whose cookie the
  client kept is accepted. An unsafe request never sets the cookie this way,
  so a cross-site POST, which arrives without the ``SameSite=Lax`` cookie,
  cannot replace the victim's binding with one minted for its ``403``. The
  binding is recorded in ``env['otto.csrf_binding']`` only when it was minted
  or read from ``csrf_session_key``. The session store's own id
  (``session.id``, or ``session['session_id']``), which the store's cookie
  carries when the store sets one, and a binding read from a cookie, which the
  client sends again, are not copied into the binding cookie on these
  responses. (#302)

- An HTML response to an unsafe request that has no binding, such as a
  ``csrf=exempt`` callback that another site posts to, now carries no CSRF
  token, and ``CSRFHelpers#csrf_token`` returns ``nil`` there instead of
  minting a binding; ``csrf_meta_tag`` and ``csrf_form_tag`` then render an
  empty ``content`` or ``value``, which the next request's CSRF check rejects
  with ``403``. Behind a session middleware, a handler that writes to the
  session first still gets a token bound to the new session, and the store
  sets its session cookie on that response. Migration: answer the POST with a
  redirect and render the form on the page it redirects to. (#308)

- HTML responses no longer set ``_otto_session`` or ``__Host-otto_session``
  to the session's id, ``session['session_id']``, or a binding read from the
  app's ``session_id`` or ``_session_id`` cookie. Behind a session middleware
  the store's cookie carries the binding. A store whose cookie does not come
  back, such as rack-session with ``secure: true`` while Rack sees the request
  as HTTP, kept no session between requests, but the copy kept CSRF tokens
  valid; CSRF-protected requests now get ``403`` too. Fix the store's
  configuration so its cookie is set: make Rack see the forwarded scheme, or
  pass rack-session's ``assume_ssl: true`` (see the authentication guide).
  (#308)

- Without a session middleware, a token bound to an auth strategy's session
  that responds to ``id`` or holds a ``'session_id'`` key is now rejected with
  ``403`` on the next request, unless that request also sends the same value
  in a cookie the CSRF check reads (on plain HTTP, the app's ``session_id``
  or ``_session_id`` cookie). The check runs before authentication, so it
  read the copy of that id in the binding cookie, which HTML responses no
  longer set. Migration: run a session middleware, or return a strategy
  session without an id, in which Otto stores its own binding under
  ``csrf_session_key``. (#308)

- With CSRF protection enabled, responses on which ``CSRFMiddleware`` sets the
  binding cookie, HTML or not, and HTML pages into which it injects a token
  now carry ``Cache-Control: private, stale-if-error=0`` when the application
  sets neither ``Cache-Control`` nor ``Expires``. An HTML file served from
  ``public:`` or ``mount_static`` gets no token, so it carries the header only
  on a response that sets the binding cookie. A shared cache that honors
  ``private`` no longer stores these responses, including one that stored
  them before under a default TTL. ``Rack::ETag`` mounted outside Otto adds
  its default ``Cache-Control``, ``max-age=0, private, must-revalidate``,
  only when the response has none, so these responses no longer get it. (#309)

Fixed
-----

- An MCP endpoint with ``auth_tokens`` (``mcp_auth_tokens``), or with MCP rate
  limiting, raised ``FrozenError`` on every request outside RSpec. The first
  request runs the lazy configuration freeze in ``Otto#call``. Freezing the
  middleware stack reached the already frozen security config a second time,
  through the arguments of ``Otto::MCP::Auth::TokenMiddleware`` and
  ``Otto::MCP::RateLimitMiddleware``, and
  ``Otto::Security::Config#deep_freeze!`` then reran its freeze-time
  validators and raised ``FrozenError: Cannot modify frozen configuration``.
  Because the freeze never completed, every later request retried it and
  raised again; an explicit ``freeze_configuration!`` at boot raised the same
  error. ``Config#deep_freeze!`` now returns ``self`` when ``deep_freeze!``
  already froze the config. On a config frozen with ``Object#freeze``, whose
  nested settings are still mutable, it raises ``FrozenError`` with
  ``Otto::Security::Config::SHALLOW_FREEZE_MESSAGE``, as main raised a
  ``FrozenError`` there too. The test suite did not catch this because
  ``Otto#call`` skips the lazy freeze when RSpec is loaded. (#293)

- HEAD requests no longer return 500 once the configuration is frozen. When
  any ``HEAD`` route was declared, the router merged the GET tables into the
  registered HEAD tables (``routes_literal[:HEAD]`` and ``routes[:HEAD]``) on
  every HEAD request. After the first request outside the test suite those
  tables are frozen, so every HEAD request raised ``FrozenError``. The router
  now looks up the HEAD route first and falls back to the GET route without
  changing either table. (#294)

- A declared ``HEAD`` literal route now handles HEAD requests for its path.
  The merge let the ``GET`` route for the same path replace it, and it grew
  ``routes[:HEAD]`` on every HEAD request while the configuration was not yet
  frozen. Dynamic HEAD routes are still tried before dynamic GET routes. A
  declared ``HEAD`` route uses its own options and does not inherit ``auth=``
  or ``role=`` from the ``GET`` route for the same path. A HEAD request for a
  path with only a ``GET`` route falls back to that route, including its
  ``auth=``. (#294)

- Responses to HEAD requests now have an empty body. A HEAD request that fell
  back to a ``GET`` route returned the GET body, which ``Rack::Lint`` rejects
  with "Response body was given for HEAD request, but should be empty".
  ``Otto#call`` now replaces the body after dispatch and error handling and
  keeps the status and headers, including a ``content-length`` the handler
  set. When the handler's body is a plain Array and the response has no
  ``content-length``, no ``transfer-encoding`` and a status that allows
  content, ``Otto#call`` sets ``content-length`` from that Array, so the HEAD
  response advertises the length a GET would send; Puma and
  ``Rack::ContentLength`` would otherwise compute 0 from the empty body. The
  replacement body has no ``#to_ary`` and closes the original when the server
  closes it, as it would for GET, so an error raised by that close surfaces
  there, not from ``Otto#call`` or from middleware such as ``Rack::ETag``.
  This covers handler, ``/404``, not-found and error responses. Request
  completion hooks receive a plain empty Array as the body. The Caddy TLS
  permission endpoint now writes its body for HEAD as well, so its HEAD
  responses advertise the GET length instead of 0. (#294)

- Static mounts and the public directory now answer HEAD requests. They
  answered only GET, so a HEAD request for an asset fell through to the
  dynamic routes and, when none matched, to not found. A HEAD response
  carries the headers a GET would get, including ``content-length``, and an
  empty body. Requests with other methods still skip the static stages.
  (#294)

- Apps that enable CSRF protection without ``OTTO_CSRF_SECRET`` or
  ``csrf_secret=`` no longer return 500 for every HTML response outside
  production. ``Otto#call`` freezes the configuration on the first request,
  and the first CSRF token generation then recorded on the frozen
  ``Otto::Security::Config`` that the generated-secret warning had been
  logged, which raised ``FrozenError``. The once-only state now lives in an
  object that stays writable after the freeze. With CSRF enabled, the warning
  is logged when the configuration is frozen. A frozen config with CSRF
  protection disabled logs it the first time ``CSRFHelpers#csrf_token`` or
  ``generate_csrf_token`` signs a token (it raised ``FrozenError`` before).
  The warning is logged once per config, also when several threads generate
  the first tokens at the same time. Specs under RSpec did not hit the error
  because Otto skips the lazy freeze when RSpec is loaded. (#297)

- ``RouteAuthWrapper`` no longer replaces an existing ``env['rack.session']``
  with the strategy result's session. ``NoAuthStrategy``, ``RoleStrategy``,
  ``PermissionStrategy``, and ``APIKeyStrategy`` return the empty Hash that
  ``StrategyResult.anonymous`` and ``AuthStrategy#success`` use as a default,
  and that Hash used to overwrite the session installed by the session
  middleware. On ``auth=noauth`` routes, an ``auth=session,noauth``
  fall-through, and role, permission, and API key routes the handler received
  a bare Hash. rack-session then raised ``NoMethodError`` (undefined method
  ``options`` for Hash) while committing the session, and the handler's
  session writes were lost. The handler now receives the session object the
  middleware installed. (#298)

- When env has no session, or holds only the stand-in Hash that
  ``Otto::Request#session`` installs when no session middleware ran, the
  wrapper sets ``env['rack.session']`` to the strategy's session (anything
  but ``nil`` or ``false``), as before. Otto's CSRF check reads the session
  that way before authentication, so strategy-owned sessions keep their
  writes on CSRF-checked requests. (#298)

- A new visitor's first form POST no longer fails CSRF validation with 403
  when the session store loads lazily, as rack-session does. On the page that
  issued the token the session id was still nil, so Otto bound the token to a
  random value it stored under ``csrf_session_key``. That write made the store
  mint a session id, and on the POST Otto read that id first, so the token was
  checked against a different value.
  ``Otto::Security::Config#get_or_create_session_id`` now reads back the id
  the store minted during the write and binds the token to it. Pages that
  wrote to the session before the token was issued were not affected. (#295)

- Session ids are converted with ``to_s`` before they are used as the CSRF
  binding, and ``get_or_create_session_id`` always returns a String.
  rack-session returns a ``Rack::Session::SessionId`` object, which never
  compared equal to the ``_otto_session`` cookie, so ``CSRFMiddleware`` set
  that cookie again on every HTML response it added a token to. (#295)

- The binding still follows the session id. A store that renews the id, for
  example rack-session's ``renew`` option at login, invalidates the tokens
  issued before the renewal. (#295)

- ``CSRFMiddleware`` now URL-encodes the value of the CSRF binding cookie,
  because Rack URL-decodes cookie values when it reads them. Before, a binding
  that was not a hex token was written as is, and the browser could store a
  different value: an app-set ``session_id`` cookie sent as ``a%3Bb`` (the
  binding ``a;b``) on plain HTTP came back as ``_otto_session=a``, and the
  next CSRF-protected request got ``403``. Hex bindings, including the ones
  Otto generates, are written unchanged. (#302)

- A CSRF-protected request now gets ``403`` instead of ``500`` when its token
  is a parameter that Rack parses into an Array or a Hash (``_csrf_token[]=``
  or ``_csrf_token[k]=``), a token with invalid UTF-8 bytes, a signature with
  as many characters as a valid one but more bytes (such as 64 ``é``), or an
  ``ASCII-8BIT`` header token with non-ASCII bytes when the binding has
  non-ASCII characters. The CSRF check raised for each of these, and Otto
  logged an unhandled error. The request was refused either way; only the
  status was wrong. A body that Rack cannot parse, such as
  ``_csrf_token=%ZZ``, still gets ``500``, with or without CSRF
  protection. (#307)

- ``Otto::Security::Config#verify_csrf_token`` now returns ``false`` for a
  token that is not a ``String`` or that holds non-ASCII bytes, since a valid
  token is hex. Signatures are compared with ``Rack::Utils.secure_compare``,
  which compares lengths in bytes, in place of a loop that compared lengths in
  characters. ``CSRFEnforcementWrapper`` rejects such a token before it
  resolves the CSRF binding, as it already did for a blank one, so the check
  does not create a session or a binding for it. (#307)

- A request that fails the CSRF check no longer creates a binding. Validation
  called ``get_or_create_session_id``, so a request without one had a binding
  minted and written to the session, though no token can verify against a new
  binding. Behind rack-session the rejected POST then committed a new session
  and set its cookie on the ``403``. Validation now reads the binding with
  ``existing_session_id``. (#308)

- ``CSRFMiddleware`` no longer changes the application's headers on HTML
  responses; it works on a copy, as it already did on other responses. Before,
  frozen headers raised ``FrozenError``, and an application that returned the
  same headers object for every response had the injected page's
  ``Content-Length`` and each client's binding cookie carried into the
  responses for later clients. (#309)

- ``CSRFMiddleware`` no longer adds the binding cookie to a response that
  already sets a cookie of that name, as one does when the middleware runs
  more than once for a request: added again around an Otto with CSRF
  protection, or in nested CSRF-enabled Ottos (for example an Otto whose
  ``not_found=`` is another Otto). The first, innermost, middleware's cookie
  is kept. A shared ``csrf_session_key`` gave identical cookies. Without
  session middleware, Ottos with different ``csrf_session_key`` values mint
  different bindings; the browser kept the outer Otto's, and the inner Otto,
  which checks the requests its routes receive, rejected the tokens it issued
  on that page with ``403``. Those tokens now pass. The outer Otto still
  injects its own ``csrf-token`` meta tag, ahead of the inner Otto's, and its
  token now fails on the page that set the cookie in that case; it passes
  only when the two Ottos share ``csrf_secret`` and resolve the same binding,
  as they do once the client sends the cookie back. (#309)

- ``CSRFMiddleware`` now reads an HTML body through ``#to_ary``. The Rack
  specification says "middleware can only process the Body directly if it
  responds to +to_ary+", and that "If the Body responds to both +to_ary+ and
  +close+, its implementation of +to_ary+ must call +close+." Before, the
  middleware read the body with ``join``, or with ``to_s`` when it lacked
  ``join``: a body wrapped by ``Rack::Lint`` got no token, and a
  ``Rack::BodyProxy`` was replaced without being closed, so its close callback
  never ran. A String body, or one that responds to ``join`` but not
  ``to_ary``, now gets no token. Otto's route handlers wrap a String body in
  an Array, so a String page they return still gets one. Other bodies, such as
  files and streams, are still returned unread. (#309)

- An HTML page with an invalid byte for its encoding, such as a Latin-1 file
  read as UTF-8, or with body parts in incompatible encodings, no longer gets
  ``500`` when CSRF protection is enabled. ``CSRFMiddleware`` now searches the
  body for ``<head>`` as bytes, injects the token, and leaves the other bytes
  unchanged. The page keeps the encoding its parts have when joined as text,
  and stays binary only when their encodings are incompatible. (#309)

Security
--------

- With ``trusted_proxies`` configured, client IP resolution now reads
  ``X-Forwarded-For`` from the right: it skips entries that match a trusted
  proxy and uses the first entry that does not. It previously used the
  leftmost such entry, which the client controls when the proxy appends to
  the header, so a client could choose ``env['otto.client_ip']``, the address
  ``env['otto.ip_match']`` checks, and the ``Otto::Request#client_ipaddress``
  fallback. ``X-Real-IP`` and ``X-Client-IP`` are read only when
  ``X-Forwarded-For`` is absent or blank and are no longer added to its
  chain. ``trusted_proxy_depth`` already counted from the right.
  **Behavior change**: every proxy between the client and the application
  must now be in ``trusted_proxies``, together with any address a proxy
  appends about itself. Google Cloud's external Application Load Balancer,
  for example, appends the client's address and then its forwarding rule's
  address. If one is missing, the unlisted address nearest the application
  becomes the client IP for every request through it: rate-limit keys and
  ``otto.privacy.hashed_ip`` collapse onto it, ``ip_match`` tests it, and a
  private or loopback one exempts the request from masking. 2.12.0 took the
  leftmost untrusted entry, so a missing inner hop went unnoticed. A request
  whose ``X-Forwarded-For`` holds only trusted proxies now resolves to
  ``REMOTE_ADDR`` even when ``X-Real-IP`` names the client.
  **Migration:** list every proxy address, CDN edge ranges and load balancer
  addresses included, in ``trusted_proxies``, and configure each proxy to
  append the address it received the request from to ``X-Forwarded-For``
  (nginx: ``proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;``)
  or to replace a client-supplied value. A proxy that sets only ``X-Real-IP``
  must also append to or replace ``X-Forwarded-For``. See `How enumerated
  proxy trust resolves the client IP
  <docs/guides/forwarded-authority.md#how-enumerated-proxy-trust-resolves-the-client-ip>`__. (#292)

- A forwarded entry that is not a valid IP address (such as ``unknown``, or
  an empty entry, including the one a trailing comma leaves) no longer falls
  back to ``REMOTE_ADDR``. In ``trusted_proxies`` mode the walk ends there;
  in ``trusted_proxy_depth`` mode it applies when that entry is the selected
  hop. The request then has no client IP: ``env['otto.ip_match']`` denies
  every range, ``env['otto.client_ip']`` and
  ``Otto::Request#client_ipaddress`` are nil, and with IP privacy enabled
  ``X-Forwarded-For``, ``X-Real-IP`` and ``X-Client-IP`` are deleted and
  ``Forwarded`` loses its ``for=`` pairs but keeps ``proto=``, ``host=`` and
  ``by=`` (it is deleted only if nothing else is left). A request with no
  ``REMOTE_ADDR`` takes the same path; its ``Forwarded`` header used to be
  deleted outright. ``Otto::Request#ip`` and a plain ``Rack::Request#ip``
  still return ``REMOTE_ADDR``, the proxy, on purpose: rate limiters key on
  the request IP, and rack-attack skips a throttle whose discriminator is
  nil. Use ``ip_match``,
  not ``req.ip``, for access decisions. Falling back to the proxy's own
  address made a private or loopback peer the client, which skipped masking,
  left the client's address in ``X-Forwarded-For``, and let ``ip_match``
  test the proxy. **Behavior change** for ``trusted_proxy_depth``, whose
  invalid-target fallback to ``REMOTE_ADDR`` was documented. Depth mode's
  short-chain fallback to ``REMOTE_ADDR`` is unchanged. **Migration:** a
  trusted proxy that writes ``unknown`` where the client address belongs
  now leaves every request through it without a client IP; configure it to
  append the address it received the request from. (#292)

- With IP privacy enabled, a request exempt from masking because its resolved
  client IP is private or loopback now has its ``X-Forwarded-For``,
  ``X-Real-IP`` and ``X-Client-IP`` headers and the ``for=`` values in
  ``Forwarded`` rewritten to that client IP. They were left as received, so
  a public address in them stayed in the Rack env: an entry left of an
  unlisted private proxy hop, or a header sent by an untrusted private peer
  or by any client behind a loopback peer with no proxy trust configured.
  ``Rack::Request#ip``, whose default filter trusts private and loopback
  addresses, returned that public address. **Behavior change**: code behind
  a private or loopback peer that read these headers, or called a plain
  ``Rack::Request#ip``, now sees the resolved client IP. Behind a local
  reverse proxy with no trusted proxy configured, that is ``127.0.0.1`` for
  every client, so a rate limiter keyed on ``Rack::Request#ip`` after
  ``IPPrivacyMiddleware`` (rack-attack's request is a ``Rack::Request``) puts
  every client in the loopback bucket. It used to read each client's own,
  unverified ``X-Forwarded-For`` value. **Migration:** to get the client's
  address from a local reverse proxy, list that proxy in ``trusted_proxies``
  so Otto resolves the client (and masks a public one). (#292)

- The ``Forwarded`` ``for=`` rewrite (masking, the exemption above, and the
  no-client-IP removal) now finds ``for=`` after every separator Rack 3.2.7
  accepts: whitespace, including a leading tab, and a closing quote, as in
  ``by="x" for=198.51.100.7``. It used to find it only at the start or after
  a comma or semicolon, so a client-chosen ``for=`` could survive and be
  returned by ``Rack::Request#ip``. The result is re-read with
  ``Rack::Utils.forwarded_values``; if another ``for=`` value survives, or
  Rack cannot parse the header (Rack rejects parameters other than ``by``,
  ``for``, ``host`` and ``proto``, so an RFC 7239 extension parameter is
  enough), the header is deleted. The first deletion in a process is logged
  at warn and later ones at debug, since a header like that arrives on every
  request and any client can send one. (#292)

- ``Otto::Utils.normalize_ip`` returns nil for a value written as a range,
  such as ``203.0.113.9/0`` or ``10.0.0.0/8``, so a forwarded entry written
  that way is now invalid and the request has no client IP. 2.12.0 took it
  for an address. With ``trusted_proxies: ['10.0.0.0/8']``: a public range
  was returned as the client IP and masked to its network address
  (``203.0.113.9/0`` became ``0.0.0.0``, ``203.0.113.9/32`` became
  ``203.0.113.0``); a loopback or private range outside the trusted list was
  exempted from masking and written to ``REMOTE_ADDR`` and
  ``otto.client_ip`` as the literal string (``127.0.0.1/8``, which
  ``ip_match(['127.0.0.0/8'])`` accepted); and a range inside the trusted
  list (``10.0.0.0/8``) was skipped as a trusted hop.
  ``Otto::Utils.ip_in_cidrs?`` returns false when the client address it is
  given is a range, as a string or as an ``IPAddr`` whose prefix is shorter
  than a host address (``IPAddr.new('203.0.113.0/24')`` used to match
  ``203.0.0.0/16``). (#292)

- With IP privacy enabled, vendor headers that carry the client address are
  now masked along with ``REMOTE_ADDR``: ``CF-Connecting-IP``,
  ``CF-Connecting-IPv6``,
  ``True-Client-IP``, ``Fastly-Client-IP``, ``Fly-Client-IP``,
  ``X-Azure-ClientIP``, ``X-Azure-SocketIP``, ``CloudFront-Viewer-Address``,
  ``X-Vercel-Forwarded-For``, ``X-Original-Forwarded-For``,
  ``X-Cluster-Client-IP`` and ``X-AppEngine-User-IP``
  (``Otto::Utils::VENDOR_CLIENT_ADDRESS_HEADERS``). They were left raw while
  ``REMOTE_ADDR`` was masked, so the public client address stayed in the Rack
  env. They are rewritten to the resolved client IP on the private/loopback
  exemption, deleted when no client IP resolves, and masked in the env a
  custom geo resolver sees. Otto still never reads the client IP from them.
  **Behavior change**: code that read one of these headers to get the
  client address now sees the masked (or exempt) address. **Migration:**
  configure ``trusted_proxies`` for the CDN so Otto resolves the client from
  ``X-Forwarded-For``, and read ``req.ip`` or ``env['otto.ip_match']``; use
  the ``:audit`` profile if the raw address is required. (#292)

- ``Otto::Security::Config#csrf_secret=`` no longer uses ``nil`` or a blank
  string as the CSRF signing key. Previously ``config.csrf_secret = ''`` (for
  example from ``ENV.fetch('OTTO_CSRF_SECRET', '')``) stored the empty string
  as the HMAC key and marked the secret as configured, so the production guard
  did not fire and a token signed with an empty key verified. ``nil`` was
  stored as well, and every token signing then raised ``TypeError``. For
  ``nil`` and blank strings the setter now uses ``OTTO_CSRF_SECRET`` when that
  is set and not blank, so an assignment from an unset setting no longer
  replaces a secret from the environment. Otherwise it generates a fresh
  random per-process secret marked as generated, the same fallback as an unset
  ``OTTO_CSRF_SECRET``. With CSRF protection enabled and
  ``RACK_ENV=production``, generating a token then raises ``ArgumentError``
  asking for a configured secret, as it does when ``OTTO_CSRF_SECRET`` is
  unset. (#299)

- A secret is blank when it holds only Unicode whitespace (``[[:space:]]``),
  characters with the Unicode ``Default_Ignorable_Code_Point`` property (such
  as zero-width spaces and joiners, the soft hyphen U+00AD, the word joiner
  U+2060, the byte order mark U+FEFF, bidirectional marks and the Hangul
  filler U+3164) and NUL. The pattern is
  ``Otto::Security::Config::BLANK_CSRF_SECRET``, matched in UTF-8: the
  string converted from its own encoding, or else its bytes read as UTF-8,
  which is how a non-ASCII ``OTTO_CSRF_SECRET`` arrives under ``LANG=C``
  (tagged ``ASCII-8BIT``). A string that fits neither is blank only if it
  holds nothing but ASCII whitespace and NUL. (#299)

- A blank ``OTTO_CSRF_SECRET`` is now treated as unset, like an empty one.
  (#299)

- ``csrf_secret=`` raises ``ArgumentError`` for a value that is neither a
  ``String`` nor ``nil``. (#299)

- ``csrf_secret=`` logs a warning when the configured secret, from the setter
  or from ``OTTO_CSRF_SECRET``, is shorter than 32 bytes
  (``Otto::Security::Config::CSRF_SECRET_MIN_BYTES``). The warning gives the
  length, not the secret. The secret is still used, and nothing raises, so an
  app that already runs with a short secret keeps booting. (#299)

- When ``csrf_secret=`` generates a new secret, the generated-secret warning
  (``Otto::Security::Config::CSRF_GENERATED_SECRET_WARNING``) is logged for
  that secret too, even if it was already logged for an earlier generated
  secret, for example by ``generate_csrf_token`` on a config that was not yet
  frozen. (#299)

- ``auth=``, ``role=``, and ``csrf=`` on an ``MCP`` or ``TOOL`` line are now
  rejected. Otto parsed these options but never applied them: the MCP server
  registered the resource or tool without an authentication, role, or CSRF
  check, so any request the MCP endpoint accepted could read the resource or
  call the tool. **Behavior change**: when MCP is enabled as the routes file
  loads (``Otto.new(path, mcp_enabled: true)``, or ``enable_mcp!`` before
  ``load``), a routes file that sets any of these options on an ``MCP`` or
  ``TOOL`` line raises ``Otto::RouteDefinitionError`` and the application
  fails to boot. Remove the options and require a token for the endpoint with
  ``mcp_auth_tokens``. When MCP is not enabled as the file loads, Otto logs
  and skips every ``MCP`` and ``TOOL`` line, as before, without checking its
  options. See the `MCP guide <docs/guides/mcp.md>`__. (#296)

- ``#inspect`` no longer prints secrets held by Otto objects. Ruby's
  ``FrozenError`` message embeds the receiver's ``#inspect``, and Otto's error
  handler logs ``error.message``, so a write to a frozen
  ``Otto::Security::Config`` (for example ``config.max_request_size = 1``
  after the configuration froze) logged the CSRF signing key. These values
  now print as ``[REDACTED]``, or ``[REDACTED] (N)`` for a collection of N,
  in ``#inspect`` and in ``pp``:

  - ``@csrf_secret`` in ``Otto::Security::Config``
  - ``@correlation_secret`` in ``Otto::Privacy::Config`` (``nil`` stays
    ``nil``)
  - ``@tokens`` in ``Otto::MCP::Auth::TokenAuth``
  - ``@auth_tokens`` in ``Otto::MCP::Server``
  - the ``auth_tokens`` and ``mcp_auth_tokens`` entries of ``Otto#option``

  The output otherwise keeps the ``Object#inspect`` shape. The shared
  implementation is ``Otto::Core::RedactedInspect``. (#300)

- ``Otto#option`` is now an ``Otto::Core::OptionHash``, a ``Hash`` subclass.
  It stores MCP bearer tokens as ``Otto::Core::RedactedInspect::SecretList``
  (an ``Array`` subclass) or ``SecretSet`` (a ``Set`` subclass) of frozen
  ``SecretString`` copies (a ``String`` subclass), or as one frozen
  ``SecretString`` for a single token, including tokens stored after
  construction with ``[]=``, ``store``, ``merge!``, ``update``, ``replace``,
  ``transform_values!`` or ``transform_keys!``. The MCP server builds its own
  ``SecretList``, and ``TokenAuth`` a frozen ``SecretSet`` holding the same
  frozen ``SecretString`` objects as the server; ``Otto#option`` holds
  separate copies. Writing to the frozen option Hash, to its token list or
  Set, or to one token (``otto.option[:x] = 1``,
  ``otto.option[:mcp_auth_tokens] << 'y'``) raises a ``FrozenError`` whose
  message shows ``[REDACTED]`` instead of the tokens. The values are still a
  ``Hash``, an ``Array`` or ``Set``, and ``String``\ s: ``==``, ``include?``
  and iteration behave as before. ``to_s`` of the option Hash, of a token
  list and of a token Set now returns the redacted text, for example
  ``[REDACTED] (1)``; ``to_s`` of one token still returns the token.
  ``otto.option[:mcp_auth_tokens]`` is a copy, so the Array or Set passed to
  ``Otto.new`` is no longer frozen with the configuration. (#300)

- With ``Otto.debug`` on, ``Otto.new`` logged its raw options, including
  ``mcp_auth_tokens``. It now logs the redacted ``Otto#option``. (#300)

- ``Otto::Privacy::Config#correlation_secret`` returns a frozen
  ``SecretString`` copy of the configured value, and
  ``Otto::Security::Config#deep_freeze!`` replaces the CSRF signing key with
  a frozen ``SecretString`` copy before it freezes the config. Neither freezes
  the String the application passed in, so a later write to that String no
  longer raises a ``FrozenError`` that prints it, and a write through
  ``correlation_secret`` raises one that shows ``[REDACTED]``. (#300)

- On HTTPS requests, Otto's own CSRF binding cookie is now
  ``__Host-otto_session``, set with ``Secure``, ``Path=/`` and no ``Domain``.
  Browsers that enforce cookie name prefixes accept such a cookie only from a
  secure origin with those attributes, so in those browsers a sibling subdomain
  or a network attacker can no longer plant it. Before, when the session
  provided no binding, a planted ``_otto_session`` (or ``session_id`` or
  ``_session_id``) cookie became the binding, and an attacker holding a token
  for it could forge a login. This covers only Otto's fallback cookie. Behind a
  session middleware the binding is the session's id, so the session cookie can
  still be planted unless it is protected the same way: over HTTPS, configure
  rack-session with a ``__Host-`` key and ``secure: true`` (for example ``use
  Rack::Session::Cookie, key: '__Host-rack.session', secure: true, secrets:
  [...]``). Renewing the session id at login
  (``env['rack.session.options'][:renew] = true``) also keeps a session that
  existed before login from carrying over, though it does not stop a forged
  login. See ``docs/guides/authentication.md``. (#302)

- A cross-site POST to a ``csrf=exempt`` route that returns HTML no longer
  replaces the victim's CSRF binding. Such a POST arrives without the
  ``SameSite=Lax`` binding cookie, but the browser keeps a cookie set on the
  response to it. ``CSRFMiddleware`` minted a binding for it, set it as the
  binding cookie and injected a token, so the forms the victim had open got
  ``403``. Behind rack-session, when the browser did not send the session
  cookie either, a new session was committed over the victim's. On an unsafe
  request ``CSRFMiddleware`` now neither creates a binding nor sets the
  binding cookie, and injects a token only when the request already has a
  binding. (#308)

- ``CSRFMiddleware`` no longer copies the session's id into the binding
  cookie on HTML responses. It copied ``session.id``,
  ``session['session_id']`` or a binding read from a cookie into the binding
  cookie. A victim whose browser held a planted copy of the attacker's
  session cookie then kept the attacker's session id in the binding cookie,
  which Otto sets without ``Expires``. Once the session cookie was gone, for
  example at the end of its ``expire_after`` lifetime, that id was the
  binding again and a token the attacker held for it was accepted. HTML and
  other responses now share one rule and one code path: the binding cookie is
  set only on responses to safe requests, and only to a binding Otto minted
  or read from ``csrf_session_key``. When
  ``CSRFMiddleware`` mints a binding behind a session store added with
  ``otto.use`` before CSRF protection is enabled, the id that store creates
  is the binding: the store runs inside the middleware, has already
  committed, and never sends that id, so the binding cookie carries it.
  (#308)

- ``CSRFMiddleware`` now adds ``Cache-Control: private, stale-if-error=0`` to
  a response on which it sets the CSRF binding cookie or injects a token,
  unless the application set ``Cache-Control`` or ``Expires`` on it. Both are
  meant for one client, and RFC 9111, section 7.3, notes that "the Set-Cookie
  response header field [COOKIE] does not inhibit caching". A shared cache
  that stored such a response could hand one client's binding cookie, with the
  token bound to it, to other clients, or serve a page with a token bound to
  one user's session to everyone. Section 5.2.2.7 says of ``private`` that "a
  shared cache MUST NOT store the response". The browser's own cache may still
  store it. ``stale-if-error=0`` (RFC 5861) is for CloudFront, which stores
  such a response when the cache policy's minimum TTL is above 0, as in the
  managed CachingOptimized policy. For that case the CloudFront developer
  guide says: "If the origin is unreachable and the minimum or maximum TTL
  value is greater than 0, CloudFront will serve the object that it got from
  the origin previously. To avoid this behavior, include the Cache-Control:
  stale-if-error=0 directive with the object returned from the origin." An
  application value, including one that lets shared caches store the response
  such as ``public, max-age=60``, is kept as is. A token the application
  writes into a response itself, which Otto does not change, needs its own
  ``Cache-Control``. Otto does not read fields that some caches give
  precedence over ``Cache-Control``, such as ``CDN-Cache-Control``,
  ``Surrogate-Control`` or ``X-Accel-Expires``. See
  ``docs/guides/authentication.md``. (#309)

Documentation
-------------

- The authentication guide and reference describe when the route auth wrapper
  sets ``env['rack.session']`` from ``result.session``. The guide adds that
  Logic classes get no env, so behind a session middleware on ``auth=noauth``,
  role, permission, and API key routes, and on any route without ``auth=``,
  ``@context.session`` is a separate Hash whose writes are not persisted, and
  says what to use instead. (#298)

- The authentication reference no longer says the route auth wrapper sets
  ``env['otto.user']`` (nothing sets it; the user is
  ``env['otto.strategy_result'].user``), that ``enable_authentication!`` is a
  no-op (it was removed and raises ``NoMethodError``), or that the
  ``auth=role:admin`` syntax was removed (it resolves to the ``role`` strategy,
  and ``RoleStrategy`` checks the session's roles). A ``LoggingHelpers``
  example comment that read ``env['otto.user']`` now reads the strategy
  result. (#298)

- The authentication guide has a section on renewing the session id at login
  with rack-session's ``:renew`` option, as protection against session
  fixation. Otto never changes the session id itself. With CSRF protection
  enabled, tokens issued before the renewal stop validating. (#298)

- The authentication reference's multi-strategy flow no longer says the first
  success wins and that 401 is returned only when every strategy fails. It now
  describes the held anonymous fallback, terminal failures, and the 403, 401
  and 302 outcomes. Its role extraction order now includes object-backed users
  (``#roles``, then ``#role``). (#298)

- The session-renewal section of the authentication guide says fixation lets
  the attacker in with a server-side store such as ``Rack::Session::Pool``
  but not with ``Rack::Session::Cookie``, recommends redirecting after login
  because a form rendered in the login response carries a token bound to the
  old id, and notes that its CSRF text assumes #295. The reference's
  ``auth=noauth,apikey`` example gives the 302 for non-JSON requests, and the
  multi-strategy notes in ``AGENTS.md`` match the code. (#298)

- The MCP guide's multi-step example now calls ``enable_mcp!`` before it
  loads the routes file. It called ``Otto.new('routes')`` first, so Otto
  logged and skipped every ``MCP`` and ``TOOL`` line and the endpoint served
  no resources or tools. (#296)

- ``examples/mcp_demo`` now registers its resource and tool. Its routes file
  put ``MCP`` and ``TOOL`` in the verb position, so the route loader
  registered them as ordinary routes for HTTP methods named ``MCP`` and
  ``TOOL`` instead of as a resource and a tool. The lines now use the
  ``VERB /path MCP uri Handler`` and ``VERB /path TOOL name Handler`` forms.
  Its ``config.ru`` also sets a ``Rack::Attack`` cache store, without which
  every request raised ``Rack::Attack::MissingStoreError``. (#296)

- The authentication guide now describes a limitation: behind
  ``Rack::Session::Pool``, Otto reads ``session.id`` without loading the
  session, so the CSRF binding is the id the session cookie names even when
  the store holds no session for it, and a planted session cookie does not
  have to name a real session. Otto does not load the session to
  check, since rack-session commits a session that was loaded. The guide
  recommends protecting the session cookie itself (a ``__Host-`` key with
  ``secure: true``), as it already did, and quotes the rack-session 2.1.2
  code it relies on. (#308)

- The lambda handlers example no longer says ``csrf=exempt`` is recorded but
  not enforced. It has been enforced at the handler layer since 2.6.0 (#186).
  (#308)

.. _changelog-2.12.0:

2.12.0 — 2026-09-26
===================

Added
-----

- ``referrer_policy`` sets the Referrer-Policy header on routed responses,
  static files, built-in 404 and 500 responses, and authentication failures.
  Pass one W3C policy token to ``Otto.new`` or assign it before the first
  request. A value a route handler sets on its own response is kept. See
  ``docs/guides/testing-guide.md``. (#281)

- Logic classes can declare a ``route_params:`` keyword on ``initialize`` to
  receive the router's path captures separately from caller-supplied
  parameters. (#285)

- ``Otto::Utils.routing_path(env)`` returns the normalized path the router
  matches, so middleware can judge a request by the same path the router
  dispatches. ``include_mount: true`` includes ``SCRIPT_NAME``. See
  ``docs/guides/routing.md``. (#288)

- ``require 'otto/testing'`` adds test support for any test framework.
  ``Otto::Testing.reset!`` clears Otto's process-global forwarding state
  between tests. ``Otto::Testing.env_for`` and ``resolve_client_ip!`` build a
  Rack env whose ``otto.client_ip`` and ``otto.ip_match`` are resolved by
  ``IPPrivacyMiddleware``. See ``docs/guides/testing-guide.md``. (#287)

- ``Otto::Security::Config#trusted_proxy_mode`` returns ``:filter``,
  ``:depth``, ``:none``, or nil. (#148)

Changed
-------

- A ``referrer-policy`` value set through ``security_headers`` is now
  validated like ``referrer_policy``. An unknown token or a comma-separated
  fallback list raises ``ArgumentError`` at configuration time, and the header
  can no longer be removed from ``security_headers``. (#281)

- Trusted-proxy state moved into a private
  ``Otto::Security::TrustedProxyConfig``, and
  ``Security::Configurator#configure`` now takes ``**options``. Public
  methods, accepted keys, and behavior are unchanged. (#148)

- The forwarding-family conflict error and the warning for a hand-set
  ``otto.client_ip`` now name the ``Otto::Testing`` helper that addresses
  each. ``Otto::Security::Config.reset_rack_forwarding_family_for_testing!``
  remains for existing RSpec callers. (#287)

Fixed
-----

- Requests whose ``PATH_INFO`` contains a malformed percent-escape (``%zz``)
  or a raw invalid byte are now routed instead of answering 500. (#288)

- The general rate-limit throttle now skips internal paths by the path the
  router dispatches, so ``/%5Fmcp`` is skipped like ``/_mcp``. (#288)

- ``Otto::Privacy::Config#profile=`` now sets both ``disabled`` and
  ``mask_private_ips`` for every profile. Switching to ``:audit`` previously
  left ``mask_private_ips`` unchanged, so a later ``enable!`` could restore
  ``:anonymous`` instead of ``:masked``. (#286)

- CSP violation reports now reach the receiver when Otto is mounted under a
  sub-path. The receiver matches ``csp_report_uri`` against ``SCRIPT_NAME`` +
  ``PATH_INFO``, so configure the site-absolute path including the mount
  prefix, such as ``/api/csp-report`` under ``map '/api'``. A mount-relative
  value no longer matches. Trailing-slash and percent-encoded spellings of
  the report path are also matched. (#289)

Security
--------

- JSON request bodies can no longer override path captures, query
  parameters, or form fields in Logic class parameters; JSON keys now merge
  below them. JSON bodies are no longer parsed for ``GET`` or ``HEAD``
  requests. Before upgrading, check Logic classes that read a JSON body on
  ``GET`` or expect a JSON key to replace a query or path value. (#285)

Documentation
-------------

- ``docs/guides/routing.md`` covers matching request paths in middleware,
  including apps mounted under a sub-path. ``docs/guides/testing-guide.md``
  covers ``Otto::Testing`` and Referrer-Policy configuration. (#281, #287,
  #288)

AI Assistance
-------------

- The ``TrustedProxyConfig`` refactor was implemented with AI assistance and
  checked against the previous release by a differential run of 1,620
  trusted-proxy operation sequences and 29 ``configure`` calls, with no
  difference in outcome. (#148)

- ``Otto::Testing`` helpers, specs, and guide updates were written with AI
  assistance. The reset was also exercised without RSpec, under Tryouts and
  Minitest. (#287)

.. _changelog-2.11.0:

2.11.0 — 2026-09-12
===================

Added
-----

- ``Otto#mount_static(prefix, root:)`` serves an explicit directory at a URL
  prefix. See ``docs/guides/routing.md`` for configuration, dispatch
  precedence, and migration from ``add_static_path``. (#267)

- ``Otto#not_found=`` and ``Otto#server_error=`` now accept callables for
  per-request fallback responses. A server-error callable can receive the
  exception; see ``docs/guides/routing.md`` for the callback contract. (#272)

Security
--------

- Static Rack triples configured with ``Otto#not_found=`` or
  ``Otto#server_error=`` are now copied for each request, preventing in-place
  header changes, including ``Set-Cookie``, from being shared between fallback
  responses. (#272)

Documentation
-------------

- Documented static-file dispatch precedence and migration from the removed
  ``add_static_path`` API in ``docs/guides/routing.md``. Corrected stale
  ``routes_static`` cache guidance in ``docs/guides/configuration_freezing.md``.
  (#267)

.. _changelog-2.10.0:

2.10.0 — 2026-09-04
===================

Added
-----

- ``APIKeyStrategy`` now accepts a block or ``resolver:`` callable instead of a
  static ``api_keys:`` list, enabling database-, repository-, or cache-backed
  key lookup. The resolved account becomes the authenticated user.

- ``APIKeyStrategy.digest(key)`` returns a full SHA-256 hex digest for stores
  that look up generated API keys by digest. See
  ``docs/guides/authentication.md`` for the resolver contract and credential
  storage guidance.

- Directly exposed applications can now set ``trusted_proxies: :none`` or call
  ``trust_no_proxies!`` to distrust every peer. Otto then ignores forwarded
  client IPs and strips forwarded host, scheme, and port metadata. Leaving proxy
  trust unconfigured continues to preserve forwarded metadata. Applications
  behind a reverse proxy, including one on loopback, must explicitly trust it.
  The sentinel is only valid as the whole option; a list containing it, such
  as ``['none']``, is rejected at configuration time. See
  ``docs/guides/forwarded-authority.md`` for configuration guidance. (#259)

Changed
-------

- MCP options now accept String or Symbol keys consistently and fail at boot
  for unknown, conflicting, or invalid values. Constructor gating options must
  be exactly ``true`` or ``false``; nil or blank token values are rejected.
  Before upgrading, check option names against the `MCP guide
  <docs/guides/mcp.md>`__. (#258)

- ``enable_mcp!`` now rejects constructor-only gating options and repeated
  enablement. Pass all MCP settings in one ``Otto.new`` or ``enable_mcp!`` call.
  (#258)

- MCP ``Rack::Attack`` throttle names are now endpoint-qualified, such as
  ``mcp_requests:/_mcp`` and ``mcp_tool_calls:/_mcp``. Update integrations that
  inspect throttle names directly. (#258)

- Otto applications in one process that resolve proxied requests must now use
  the same forwarded-header family; incompatible configurations fail during
  configuration. CIDR-based proxy trust supports only ``X-Forwarded-*`` headers; use
  depth-based trust for ``Forwarded`` or both families. See
  ``docs/guides/forwarded-authority.md`` for configuration guidance. (#252)

- Literal routes now consistently take precedence over static files at the same
  path, regardless of which static files were requested earlier. Static files
  continue to take precedence over dynamic routes. (#260)

- MaxMind-backed database paths now require ``maxmind-db ~> 1.2``. Before
  upgrading, declare that range or provide a compatible reader object. See the
  `geo-country <docs/guides/geo-country.md>`__ and
  `enrichment <docs/guides/enrichment.md>`__ guides. (#255)

Removed
-------

- Removed ``add_static_path`` and the ``routes_static`` cache interface. Static
  files are discovered directly from the configured ``public`` directory and
  no longer need registration. (#260)

- Removed the unused ``rack-parser`` and ``rexml`` runtime dependencies.
  Applications using either gem directly must now declare it themselves.
  (#255)

Fixed
-----

- MCP middleware now executes rate limiting, authentication, and schema
  validation in that order. Configured endpoints with a trailing slash are also
  routable. (#258)

- Repeated MCP rate-limit configuration no longer produces duplicate throttle
  log entries. (#258)

- MCP JSON-RPC errors now consistently use HTTP 400 for protocol errors, 404
  for unknown resources or tools, and 500 for handler or server failures.
  Unknown tools no longer return 500, failing resource handlers no longer
  appear missing, and handler exception details are logged instead of returned
  to clients. (#257)

- ``StrategyResult#has_role?`` and ``#has_permission?`` now derive their answer
  from ``#roles`` and ``#permissions``, so the predicates agree with the
  accessors for object-backed users exposing ``#roles`` and for ``Set`` or
  other non-Array collections. A user model defining its own ``#has_role?`` or
  ``#has_permission?`` is still consulted first.

- MCP rate-limited requests now emit one ``rack.attack`` log entry instead of
  two. (#255)

Security
--------

- ``APIKeyStrategy`` now requires exactly one key source and rejects empty
  static key lists at construction. Invalid presented credentials terminate a
  multi-strategy authentication chain. Static keys are compared in constant
  time as fixed-width SHA-256 digests, so configured key lengths are not
  observable through timing. Blank credentials, empty or whitespace-only, are
  rejected before any key source is consulted. (#256)

- Successful authentication results no longer expose the raw API key in
  strategy-generated fields. Static-list callers should replace
  ``user[:api_key]`` with ``user[:api_key_fingerprint]``. (#256)

- ``APIKeyStrategy`` now reads only the configured header by default. Applications
  that still accept query or form parameters must opt in with ``param_name:``;
  see ``docs/guides/authentication.md`` for configuration guidance. (#256)

- Fixed MCP bearer-token authentication being silently omitted when configured
  through ``Otto.new`` or with String-keyed options. Deployments exposing MCP
  beyond a trusted local environment should upgrade and verify their
  ``auth_tokens`` configuration. Intentionally open endpoints now warn unless
  acknowledged with ``allow_unauthenticated: true``. See the `MCP guide
  <docs/guides/mcp.md>`__. (#258)

- MCP authentication now fails closed when its authenticator is unavailable.
  Authentication, validation, and rate limiting also apply only to the exact
  routed MCP endpoint. (#258)

- MCP rate limiting now honors configured limits and protects custom endpoints,
  Rack-mounted applications, and distinct MCP endpoints in the same process.
  Mount ``Rack::Attack`` inside the same ``map`` block as Otto, and use distinct
  endpoint paths when applications require isolated counters. (#258)

- Static-file serving now rejects symlinks that resolve outside the configured
  public directory, preventing files outside that root from being served on
  first access or after another file has populated the directory cache.
  Symlinks that resolve within the public directory, including a symlinked
  public root, remain supported. (#257)

- When proxy trust is configured, forwarded host, scheme, and port metadata
  from untrusted peers is now stripped before it can affect Rack's request
  authority. Requests from trusted peers retain this metadata; see
  ``docs/guides/forwarded-authority.md`` for deployment guidance. (#252)

- ``IPPrivacyMiddleware`` enforces its own proxy trust posture even when an
  outer instance already resolved ``otto.client_ip``. ``trusted_proxies: :none``
  always strips forwarded authority; a CIDR configuration that can no longer
  match the connecting peer treats it as untrusted and logs a warning. (#259)

- ``env['otto.peer_relayed']`` records whether a request carried any relay
  marker header, evaluated before forwarded carriers may be deleted, so
  ``Otto::CaddyTLS::LocalhostGuard`` still refuses a relayed loopback call once
  the carriers are stripped. The relay markers cover every carrier the scrub
  deletes, including ``X-Forwarded-Host`` and the other authority headers, not
  only the client-IP carriers. (#259)

- MCP now stops configuration with ``Otto::OptionalDependencyError`` rather
  than starting without enabled schema validation or rate limiting. Before
  upgrading, add ``json_schemer ~> 2.0`` and ``rack-attack ~> 6.7`` for the
  default protections, or explicitly set ``enable_validation: false`` or
  ``enable_rate_limiting: false`` only when that protection is not required.
  See the `MCP guide <docs/guides/mcp.md>`__. (#255)

Documentation
-------------

- Added the `MCP guide <docs/guides/mcp.md>`__ covering secure enablement,
  supported options, authentication, validation, rate limiting, mounted
  applications, and error behavior. (#258)

.. _changelog-2.9.0:

2.9.0 — 2026-08-18
==================

Added
-----

- Add opt-in request-scoped CSP directive extras for sources that are known
  only while handling a request. Enable the feature at boot with
  ``security_config.enable_csp_request_extras!``, then add approved source
  origins by directive through ``env['otto.csp.extra_directives']``. This
  supports cases such as adding a tenant's SSO provider to ``form-action``.
  Disabled by default. (#243)

Fixed
-----

- Prevent request-scoped CSP extras from invalidating valueless directives,
  including ``upgrade-insecure-requests`` and ``block-all-mixed-content``.
  Unsupported extras are ignored and logged; valid extras for other
  directives continue to apply. (#243)

Security
--------

- Validate request-scoped CSP extras before adding them to a response policy.
  Extras can only add valid HTTP(S) origins to compatible directives already
  present in the configured policy; script and default source directives are
  excluded. Invalid or unsupported entries are ignored and logged without
  affecting the remaining policy. (#243)

- Reject request-scoped CSP extras for valueless directives during input
  validation, with equivalent protection for direct CSP policy generation.
  (#243)

.. _changelog-2.8.1:

2.8.1 — 2026-08-16
==================

Added
-----

- Opt-in ASN resolution: ``req.asn`` / ``env['otto.privacy.asn']`` resolves
  the client's network operator (``'AS15169'``) from a local MaxMind-format
  database configured via ``configure_ip_privacy(asn: true, asn_db_path:
  ...)`` (or a bring-your-own ``asn_db_reader``). Database-only — no header
  tier exists, so the ``geo_header``/``trusted_proxy_depth`` conflict
  machinery does not apply — and the lookup uses the already-masked IP, which
  is safe because IPv4 BGP routes are not announced longer than /24. Off by
  default: ``nil`` when disabled, ``'**'`` when enabled but unresolved.

- Opt-in anonymizer classification: ``req.anonymizer`` /
  ``env['otto.privacy.anonymizer']`` labels the client address as ``'tor'``,
  ``'proxy'``, ``'vpn'``, ``'residential_proxy'``, ``'hosting'``,
  ``'anonymous'``, ``'none'`` (consulted, not listed), or ``'**'`` (no
  answer), from a local anonymous-IP database
  (``configure_ip_privacy(anonymizer: true, anonymizer_db_path: ...)``).
  This is the one database lookup performed on the UNMASKED address:
  anonymizer data lists individual egress nodes at or near /32, so a masked
  lookup would answer for the node's neighbours — flagging innocent
  addresses and missing actual exit nodes. Only the label ever leaves the
  resolver, the same containment contract as ``hash_ip`` and
  ``env['otto.ip_match']``. Off by default.

Documentation
-------------

- New ``docs/enrichment.md`` covering both signals, including the corrected
  dataset guidance: ``geo-whois-asn-country`` is a country database (the
  ``asn`` in its name describes its data *sources*, not its record
  contents); deployments wanting ASN data need a separate ASN file, e.g.
  sapics ``origin-asn`` (PDDL, rebuilt daily) — verified against the
  published file, whose records carry a flat ``autonomous_system_number``.

.. _changelog-2.8.0:

2.8.0 — 2026-08-07
==================

Changed
-------

- ``env['otto.via_trusted_proxy']`` is now tri-state: written only when proxy
  trust is configured (CIDR matchers or ``trusted_proxy_depth``). A present
  key is authoritative in both directions; an absent key means
  "unconfigured". Consumers reading the raw env key should presence-check
  (``env.key?``) rather than compare ``== true``. (#228)

- Configuring an ip-privacy ``geo_header`` together with
  ``trusted_proxy_depth`` now raises ``ArgumentError`` at configuration time:
  geo headers are only honored for CIDR-verified proxies, so under depth mode
  the header could never be consulted. Database-backed geo (``geo_db_path`` /
  ``geo_db_reader``) remains fully supported under depth. (#228)

Fixed
-----

- Depth mode now records a peer-trust verdict in
  ``env['otto.via_trusted_proxy']`` (previously always ``false``, leaving
  downstream middleware with no trust signal);
  ``Otto::Request#forwarded_by_trusted_proxy?`` mirrors the grant on its
  no-middleware fallback path. (#226)

Documentation
-------------

- Corrected the v2.3.0 migration guide's depth-porting guidance: map depth
  values directly, not ``+1`` — otto's chain index already accounts for the
  appended ``REMOTE_ADDR``. (#227, #228)

.. _changelog-2.7.0:

2.7.0 — 2026-08-03
==================

Added
-----

- Configurable geo-country resolution. ``configure_ip_privacy`` now accepts
  ``geo_header:`` — a trusted, app-configured request header checked *before*
  the built-in CDN headers (e.g. ``geo_header: 'X-Client-Country'``);
  ``geo_db_path:`` — a MaxMind-format ``.mmdb`` country database giving an
  offline IP->country fallback (needs the optional ``maxmind-db`` gem); and
  ``geo_db_reader:`` — bring your own reader (any object responding to
  ``#get``). A bad ``geo_db_path`` fails at boot, not per-request. (#206)

- ``X-Vercel-IP-Country`` is now recognized among the built-in CDN/provider
  geo headers. (#206)

- Named privacy profiles: ``configure_ip_privacy(profile: :anonymous | :masked
  | :audit)`` (also accepted by ``Otto::Privacy::Config.new``) — a validated
  preset over the existing knobs. ``:masked`` is the default posture (public
  IPs masked, private exempt), ``:anonymous`` masks every IP including
  private/localhost, and ``:audit`` disables IP privacy for
  private/compliance environments (retention responsibility transfers to the
  operator). ``Config#profile`` derives the label from live knob state, so it
  cannot go stale. Unknown names raise ``ArgumentError``. (#218)

- ``env['otto.ip_match']``: a verdict-only CIDR membership check over the
  resolved, UNMASKED client IP, installed by ``IPPrivacyMiddleware`` under
  every profile. Call it with an array of CIDR strings (or ``IPAddr``
  objects) and get ``true``/``false`` back, so downstream access control
  (e.g. a per-tenant allowlist) can match at full /32–/128 precision while
  ``otto.client_ip``, ``REMOTE_ADDR``, logs, and fingerprints stay masked —
  only the closure lands in env, never the address. Returns ``false`` when no
  client IP resolves (fail-closed); invalid CIDR entries raise
  ``IPAddr::InvalidAddressError``. (#218)

- ``Otto::Utils.ip_in_cidrs?(ip, cidrs)``: the general-purpose CIDR-set
  matcher behind ``otto.ip_match``, sharing the trusted-proxy matcher's
  semantics (port stripping, ``IPAddr#native`` folding, family-aware
  skipping). Runtime ``ip`` fails closed; invalid ``cidrs`` entries raise.
  Accepts pre-parsed ``IPAddr`` entries for hot paths. (#218)

- ``MiddlewareStack#execution_order`` returns middleware classes in the order
  they actually run (outermost first), resolving pin tiers — unlike
  ``#middleware_list``, which reports registration order. (#219)

- ``add_with_position`` accepts ``position: :innermost`` as a clearer synonym
  for ``:first``, and a new ``position: :entrypoint`` tier that pins middleware
  outside even ``:outermost`` entries. (#219)

- ``AuthFailure`` now carries a ``terminal`` flag (``terminal?`` predicate),
  and ``AuthStrategy#failure`` accepts ``terminal: true`` — meaning "credentials
  were presented, examined, and rejected; do not consult further strategies."
  ``RouteAuthWrapper`` halts the chain and renders that failure's 401
  regardless of strategy order, so mixed chains (``auth=basicauth,noauth``)
  fail closed on invalid credentials instead of proceeding as anonymous. Plain
  failures keep the existing OR fallthrough. (#220)

Changed
-------

- Geo resolution now runs against a privacy-masked view — the masked IP and an
  env with the IP-bearing headers masked — so the unmasked address never
  reaches a custom resolver or the database. Country networks are >= /24, so
  /24-masked results are identical at the default masking level. A custom
  resolver invoked through the middleware now receives the masked IP and env;
  direct ``GeoResolver.resolve`` callers are unchanged. (#206)

- Middleware pins are now recorded per *entry* rather than per class. An
  ``:outermost`` pin previously reordered every registration of that class,
  including ones registered separately with different arguments. (#219)

- ``Otto::LoggingHelpers.request_context`` masks its ``:ip`` field when the
  request never passed through ``IPPrivacyMiddleware`` (previously it fell back
  to the raw ``REMOTE_ADDR``). New ``LoggingHelpers.privacy_safe_ip`` exposes
  that behavior for callers outside Otto's stack. (#219)

- ``Otto::CaddyTLS::LocalhostGuard`` reads the new leak-free boolean
  ``env['otto.peer_loopback']`` — the loopback verdict ``IPPrivacyMiddleware``
  records on the untouched socket peer before masking — falling back to
  ``REMOTE_ADDR`` when absent. The guard still authenticates the raw peer,
  which it can no longer read directly now that IP masking runs first. (#219)

- ``RouteAuthWrapper`` multi-strategy chains now treat an anonymous success
  (a ``StrategyResult`` with no user, e.g. from ``noauth``) as a held fallback
  rather than an immediate win: the rest of the chain still runs so a later
  credentialed strategy can reject presented credentials terminally. The
  fallback wins once the chain completes without an authenticated success or
  terminal failure, preserving OR semantics for credential-less requests.
  Consequently, in ``auth=noauth,apikey`` a later authenticated success now
  wins over an earlier anonymous one. (#220)

Removed
-------

- The built-in ``KNOWN_RANGES`` IP-range guess table (and ``detect_by_range``).
  When no header, custom resolver, or database resolves a country, the result
  is now ``'**'`` (unknown) rather than a guess from a hardcoded ~14-entry
  table that mislabeled whole cloud regions. Callers that relied on the table
  (e.g. ``8.8.8.8`` -> ``US``) now get ``'**'``; configure a database or an
  edge header for real geo-location. (#206)

Fixed
-----

- IP privacy now redacts the RFC 7239 ``Forwarded`` header
  (``HTTP_FORWARDED``), which Otto reads as an authoritative client-IP source
  in count-based depth mode. Previously it was left intact while
  ``X-Forwarded-For`` and friends were masked, so downstream code could read
  the real client IP from its ``for=`` token. Only the ``for=`` value is
  replaced; ``proto=``/``host=``/``by=`` and the header structure are
  preserved. When no client IP resolves, the forwarded headers are dropped
  rather than left to leak a raw address. (#206)

- IPv4-mapped IPv6 CIDR *ranges* are now folded through ``IPAddr#native``, so
  the fold is symmetric with the client address. Previously only the client
  was folded, so a mapped range (``::ffff:10.0.0.0/104``) failed the
  address-family check and was silently skipped — a wrong verdict rather than
  an error. Affects ``Otto::Utils.ip_in_cidrs?`` / ``otto.ip_match`` and
  trusted-proxy entries, where an unmatched proxy silently withheld
  ``otto.via_trusted_proxy`` and with it ``Request#secure?`` and geo-header
  trust. **Behavior change** for anyone who configured a mapped-IPv6 range: it
  now matches the IPv4 clients it names — including ``::ffff:0:0/96``, the
  whole mapped space, which matches every IPv4 address. The prefix must cover
  the mapped marker (``/96`` or longer); ``::ffff:10.0.0.0/64`` masks the
  marker away and still matches neither form. Plain IPv4/IPv6 ranges are
  unaffected, and pre-parsed ``IPAddr`` entries are not mutated. (#218)

- ``IPPrivacyMiddleware`` reads the privacy setting per request instead of
  caching it at construction. Otto builds its middleware stack at the end of
  ``Otto.new`` while ``configure_ip_privacy`` stays legal until the first
  request, so a post-construction ``configure_ip_privacy(profile: :audit)``
  was silently ignored and the middleware kept masking. (#218)

- ``IPPrivacyMiddleware`` no longer interpolates the unmasked client IP into
  its debug log. Under ``Otto.debug``, the pre-mask resolution line
  (``:masked``, ``:anonymous``) and the private/localhost exemption line
  (``:masked``) logged the raw address — handing back through the log exactly
  what the profile withholds from env. The resolution line is gone; the
  masking path logs the masked IP, and the exemption line now records only
  that the exemption fired. ``:audit`` is unaffected. (#218)

- ``configure_ip_privacy`` is now all-or-nothing: assignments are dry-run
  against a copy and validated there before the live config is touched, so a
  rejected value (e.g. ``octet_precision: 7`` alongside a ``profile:`` preset)
  can no longer leave the preset half-applied. (#218)

- ``configure_ip_privacy`` fails loudly on falsy knobs. ``octet_precision``,
  ``hash_rotation`` and ``redis`` were truthiness-guarded, so an explicit
  ``false`` was silently dropped instead of assigned or rejected; every kwarg
  now follows the same nil guard — ``nil`` means "leave unchanged", anything
  else must take effect or raise. A non-Numeric ``hash_rotation`` raises
  ``ArgumentError`` naming the value rather than ``NoMethodError``. (#218)

- ``Otto::Privacy::Config#profile=`` raises ``ArgumentError`` for a value that
  cannot name a profile; ``config.profile = 123`` and ``config.profile = nil``
  previously raised ``NoMethodError`` on ``#to_sym``. The ``profile:`` option
  form still treats ``nil`` as "leave unchanged", but a non-nameable value now
  raises before any other option in the same call is applied. (#218)

- ``IPPrivacyMiddleware``'s idempotency guard installs a fail-closed
  ``otto.ip_match`` when ``otto.client_ip`` was set outside the middleware
  (out of contract, but previously left the advertised capability ``nil`` and
  raised ``NoMethodError`` downstream). It deliberately does not rebuild the
  check from ``otto.client_ip``, which may be masked — matching a masked
  address against a narrow CIDR yields false allows. The deny is logged.
  (#218)

- ``Otto::Request#secure?`` now honors ``env['rack.url_scheme']`` — the
  canonical Rack scheme key that ``Rack::Request#scheme``/``#ssl?`` (and
  therefore the session Secure-cookie gate, ``Rack::Protection``, and Otto's
  own CSRF middleware) read. An upstream middleware that normalizes the scheme
  the idiomatic Rack way is now visible to ``secure?`` instead of producing a
  second, divergent scheme-truth. The trusted-proxy gate on the raw
  ``X-Forwarded-Proto`` / ``X-Scheme`` headers is unchanged. (#214)

Security
--------

- Geo headers (``CF-IPCountry`` and friends, plus any configured
  ``geo_header``) are now trusted ONLY for a request that demonstrably arrived
  via a configured CIDR trusted proxy. Previously any client could pick its own
  country by sending ``CF-IPCountry``/``X-Client-Country``. An unverifiable
  origin is no longer trusted: count-based depth mode, and — a behavior change
  — deployments with **no** trusted-proxy configuration. **Migration:** to keep
  header-based geo, configure ``trusted_proxies`` (CIDR matchers) so Otto can
  verify the proxy origin. Count-based ``trusted_proxy_depth`` does NOT enable
  header trust, so depth-mode and header-only setups should set ``geo_db_path``
  for a local database instead. Otherwise resolution returns ``'**'``. (#206)

- IP masking now applies to the whole middleware stack, not just the
  application. ``IPPrivacyMiddleware`` was registered ``position: :first``,
  which is first-in-*array* and therefore **innermost**, so every other
  middleware Otto mounts — plus anything added via ``Otto#use`` — received the
  raw ``REMOTE_ADDR``, an un-anonymized User-Agent, and a nil
  ``env['otto.client_ip']``. It is now pinned outermost. (#219)

- Rate-limit logging no longer writes raw client IPs. The ``rack.attack``
  subscribers in ``Otto::Security::RateLimiting`` and ``Otto::MCP::RateLimiter``
  interpolated ``req.ip`` into a ``warn``-level line on every blocked request,
  so deployments on the default masked profile leaked public IPs to their logs.
  Both now log a masked address. (#219)

AI Assistance
-------------

- Geo-header source and local IP->country database fallback designed and
  implemented with AI assistance, including adversarial review and coverage
  for header precedence, spoofing, depth-mode trust, IPv6, custom-resolver
  sealing, boot-time validation, and the real ``maxmind-db`` reader against a
  generated fixture. (#206)

- IP precision capability, privacy profiles, middleware ordering audit, and
  terminal auth failures: design, implementation, adversarial review, and
  regression coverage developed with AI assistance. (#214, #218, #219, #220)

.. _changelog-2.6.0:

2.6.0 — 2026-07-10
==================

Added
-----

- ``Otto::Privacy::UserAgentPrivacy.anonymize(ua, max_length:)`` — public
  User-Agent anonymization, mirroring ``Otto::Privacy::IPPrivacy``. Strips
  build/version identifiers while preserving browser/OS family; idempotent.
  (delano/otto#194)

- Stable-keyed IP correlation hash: ``req.ip_correlation_hash`` /
  ``env['otto.privacy.correlation_hash']``, keyed via
  ``configure_ip_privacy(correlation_secret:)`` so the same host correlates
  across days without exposing the raw IP. (#192)

- CSP nonce policies can now be customized per-directive via
  ``enable_csp_with_nonce!(directives:)`` and ``#csp_directive_overrides=`` /
  ``#merge_csp_directives``, not just ``report-uri``/``report-to``. (#201)

Changed
-------

- ``RedactedFingerprint#anonymize_user_agent`` now delegates to
  ``UserAgentPrivacy.anonymize``; behavior is unchanged. (delano/otto#194)

- Default CSP ``worker-src`` now emits ``'self' blob:`` instead of
  ``'self' data:``. Restore the old value with
  ``directives: { worker_src: "'self' data: blob:" }``. (#201)

Fixed
-----

- ``Otto#uri`` no longer corrupts when the same handler is mounted at
  multiple paths — all routes per definition are kept, and ``uri()`` matches
  on the params given. (#190)

- ``Route#call`` no longer builds a duplicate, discarded request/response
  pair when a route handler factory is present. (#189)

- Dynamic static-file serving no longer raises ``FrozenError`` in production
  on the first request for an uncached asset. (delano/otto#185)

Security
--------

- Route loading now fails closed on malformed input: unparseable options
  warn, and malformed or mismatched-case ``auth``/``role``/``csrf`` tokens
  raise ``Otto::RouteDefinitionError`` at load instead of silently serving
  an unprotected route. (#191)

- ``klass.otto`` is no longer a shared mutable class accessor — it's now
  fiber-local, preventing concurrent requests across ``Otto`` instances from
  racing and observing the wrong security config. (#188)

- Dynamic-route and static-file dispatch now normalize request paths the
  same way literal routing does, closing a trailing-slash and
  invalid-UTF-8 divergence. (#187)

- ``csrf=exempt`` is now actually enforced at the handler layer; previously
  it was a silent no-op. **Behavior change**: ``CSRFMiddleware`` used
  standalone no longer blocks unsafe requests on its own. (#186)

.. _changelog-2.5.0:

2.5.0 — 2026-07-02
==================

Added
-----

- ``Otto::Security::CSP::Writer.apply(headers, nonce, config:, mode:,
  development_mode:)`` — the single structural apply core for nonce-based CSP
  emission. Writes are in-place and key-scoped (case-variant keys are corrected
  to Rack 3's lowercase in the caller's hash; a frozen headers hash fails loud).
  Returns a ``Result`` (``applied?``, ``policy``, ``skip_reason`` of
  ``:disabled`` / ``:blank_nonce`` / ``:non_html`` / ``:existing_csp``). Named
  modes ``:override`` (deliberate, replaces) and ``:backstop`` (passive,
  defers). (delano/otto#180)

- Framework-owned lazy nonce: ``Otto::Request#csp_nonce`` /
  ``Otto::Security::CSP.nonce(env)`` generate on first access and memoize into
  ``env['otto.nonce']`` (registered as ``Otto::EnvKeys::NONCE``), so views and
  the header read one value. Configurable env key via
  ``Otto::Security::Config#csp_nonce_key`` for apps with an existing convention.

- ``Otto::Security::CSP::EmitMiddleware`` and ``Otto#enable_csp_emission!`` — a
  passive backstop that emits a nonce CSP for HTML responses whose request
  consumed a nonce (emit-if-consumed default), never clobbering an existing
  policy. Optional ``eager:`` mode and a per-request ``development_mode:``
  callable.

- ``Otto::Response#apply_csp(nonce, mode: :override)`` — the one emission helper,
  routed through the apply core.

- ``Otto::Security::CSP::Policy`` — CSP policy building (directive sets,
  report-uri/report-to assembly) extracted from ``Otto::Security::Config`` into
  its own home beside the parser and middlewares; ``Config`` delegates with
  byte-identical output.

Deprecated
----------

- ``Otto::Response#send_csp_headers`` — use ``#apply_csp`` or
  ``#enable_csp_emission!``. Retained as a thin shim over the apply core (logs a
  one-time ``Otto.logger`` deprecation notice).

Fixed
-----

- ``#send_csp_headers`` no longer emits a broken ``script-src 'nonce-'`` for a
  blank/nil nonce (it skips) and no longer emits a CSP for non-HTML responses —
  both via the shared apply core. Its bare ``warn`` to stderr when overwriting an
  existing CSP is also gone: replacement is deliberate in ``:override`` mode, and
  the shim instead logs a one-time deprecation notice through ``Otto.logger``.

Security
--------

- Nonce-CSP emission now detects and normalizes CSP / Content-Type headers
  case-insensitively, so a canonical-/mixed-cased header from a downstream layer
  is recognized (and the CSP key rewritten to lowercase) rather than silently
  duplicated — de-duplicating the hand-rolled, case-sensitive guards adopters
  previously re-implemented at each raw-tuple boundary. (delano/otto#180)

AI Assistance
-------------

- The nonce-CSP emission redesign — the ``Writer`` apply core, the
  framework-owned lazy nonce, the ``EmitMiddleware`` backstop, and the
  ``Policy`` extraction — was designed and implemented with AI assistance.
  (delano/otto#180)

.. _changelog-2.4.0:

2.4.0 — 2026-07-01
==================

Added
-----

- ``Otto#enable_csp_reporting!(report_uri, endpoint_url: nil, &block)`` —
  turnkey CSP violation reporting. Emits a ``report-uri`` directive and, with
  ``endpoint_url:``, a ``report-to`` directive plus ``Reporting-Endpoints``
  header. Parses legacy ``application/csp-report`` and Reporting API
  ``application/reports+json`` payloads into ``Otto::Security::CSP::Report``
  and invokes the callback per violation. Opt-in. (delano/otto#174)

- ``MiddlewareStack`` ``:outermost`` position, for middleware that must run
  ahead of all others regardless of registration order.

- ``Otto::CaddyTLS``: an opt-in Caddy on-demand TLS permission endpoint,
  enabled with ``otto.enable_caddy_tls! { |domain| ... }``. (delano/otto#175)

Fixed
-----

- ``IPPrivacyMiddleware`` no longer writes ``nil`` into CGI-style Rack env
  keys (e.g. ``HTTP_REFERER``, ``HTTP_USER_AGENT``, ``REMOTE_ADDR``) when
  redacting request data, which violated the Rack SPEC and tripped
  ``Rack::Lint``. Empty anonymized values now delete the key instead of
  setting it to ``nil``, and a request with no resolvable client IP no
  longer gets a ``nil`` ``REMOTE_ADDR``. (delano/otto#167)

- ``Otto::Security::CSP::ReportMiddleware`` no longer turns a downstream
  error on a non-report request into an empty ``204``.

Security
--------

- The ``Otto::CaddyTLS`` permission endpoint is loopback-only by default and
  fails closed. (delano/otto#175)

- Security middleware registered through the ``otto.security.*``
  Configurator after ``Otto.new`` now actually runs on the request chain —
  previously CSRF, request validation, rate limiting, and CSP reporting
  silently went unenforced.

AI Assistance
-------------

- CSP violation reporting (``report-uri`` / ``report-to``), the
  ``:outermost`` middleware position, and the Configurator
  middleware-registration fix were designed and implemented with AI
  assistance.

- ``Otto::CaddyTLS`` designed, implemented, and reviewed with AI assistance.

- The Rack SPEC ``nil``-into-CGI-key fix — including the sibling
  ``REMOTE_ADDR`` masking bug and ``Rack::Lint`` test coverage — diagnosed
  and fixed with AI assistance.

.. _changelog-2.3.1:

2.3.1 — 2026-06-22
==================

Added
-----

- Depth mode (``Otto::Security::Config#trusted_proxy_depth``) can now count hops
  from a configurable forwarded header, via a new ``#trusted_proxy_header``
  accessor: ``X-Forwarded-For`` (default), ``Forwarded`` (RFC 7239), or ``Both``
  (``Forwarded`` when it carries a ``for=``, otherwise ``X-Forwarded-For``).
  Settable through ``Otto::Security::Configurator#configure`` and the
  ``trusted_proxy_header`` option of ``Otto.new`` / ``configure_security``; an
  unrecognized value raises ``ArgumentError`` at assignment. This reaches parity
  with OneTimeSecret's ``site.network.trusted_proxy.header``. (delano/otto#150,
  onetimesecret#3436)

AI Assistance
-------------

- RFC 7239 ``Forwarded`` / ``Both`` depth-header support designed and implemented
  with AI pair programming, with per-header, quoted-IPv6, and ``Both``-precedence
  test coverage.

.. _changelog-2.3.0:

2.3.0 — 2026-06-21
==================

Added
-----

- Count-based trusted-proxy resolution ("trust the last N hops"), the Express
  ``trust proxy = N`` primitive, via a new
  ``Otto::Security::Config#trusted_proxy_depth`` accessor (Integer, default
  ``nil``). ``nil`` / ``0`` keeps the existing CIDR-walk; ``>= 1`` enables depth
  mode. This is the sound model for non-enumerable proxy tiers (Fly, cloud load
  balancers, dynamic reverse proxies) whose addresses cannot be listed as CIDRs.
  Resolution flows through the shared ``Otto::Utils.resolve_client_ip``, so the
  canonical ``env['otto.client_ip']`` (masking, idempotency, "read everywhere")
  and the standalone ``Request#client_ipaddress`` fallback both honor depth with
  no further wiring. Settable through ``Otto::Security::Configurator#configure``
  (``trusted_proxy_depth:``) and the ``trusted_proxy_depth`` option of
  ``configure_security``. Depth resolves the client *IP* only; it is decoupled
  from proxy proto-trust — ``env['otto.via_trusted_proxy']`` (and therefore
  ``Otto::Request#secure?`` honoring ``X-Forwarded-Proto`` / ``X-Scheme``) remains
  the trusted-proxy *identity* check and is never derived from hop depth,
  matching the downstream OneTimeSecret behavior. (onetimesecret#3436,
  onetimesecret#3116)

Changed
-------

- ``Otto::Security::Config#trusted_proxy?`` now matches string entries with
  proper ``IPAddr`` CIDR containment for both IPv4 and IPv6, replacing the
  previous ``==`` / ``start_with?`` text matching. Bare hosts (e.g.
  ``192.168.1.1``) match only exactly, and CIDR ranges (e.g. ``10.0.0.0/8``)
  now actually match contained addresses. Non-IP entries (e.g. ``172.16.``)
  still fall back to the legacy prefix match, and ``Regexp`` entries are
  unchanged. This is a behavior change: addresses that were previously
  matched only because they shared a textual prefix are no longer treated as
  trusted. (otto#58, onetimesecret#3436)
- ``IPPrivacyMiddleware`` now resolves the client IP once into a canonical
  ``env['otto.client_ip']`` ("resolve once, read everywhere") and is
  idempotent: a second pass (e.g. when the middleware is mounted both at the
  app and router levels) yields instead of re-resolving and double-masking.
- ``Otto::Request#ip`` and ``#client_ipaddress`` now prefer
  ``env['otto.client_ip']`` when present, falling back to Rack's native
  resolution when the middleware has not run. Downstream code no longer
  depends on ``REMOTE_ADDR`` / ``X-Forwarded-For`` rewriting being
  load-bearing.
- ``Otto::Request#secure?`` now authorizes ``X-Forwarded-Proto`` /
  ``X-Scheme`` from a canonical, leak-free ``env['otto.via_trusted_proxy']``
  flag recorded by ``IPPrivacyMiddleware`` before masking, instead of
  re-deriving trust from the (now masked) ``REMOTE_ADDR``. It falls back to
  the previous behavior when the middleware has not run.
- ``add_trusted_proxy`` now logs a warning when given a string that is not a
  valid IP or CIDR (e.g. ``'172.16.'``), since such entries use legacy
  string-prefix matching; prefer a CIDR range.
- IP validation and port-stripping were consolidated into
  ``Otto::Utils.normalize_ip`` / ``strip_ip_port`` (previously duplicated in
  ``IPPrivacyMiddleware`` and ``Otto::Request``).
- Trusted-proxy string entries are now parsed to ``IPAddr`` once at
  registration (in ``add_trusted_proxy``) and cached, so ``trusted_proxy?``
  no longer re-parses each entry on every request.
- Client-IP resolution from forwarded headers is now a single shared
  ``Otto::Utils.resolve_client_ip`` used by both ``IPPrivacyMiddleware``
  ("resolve once") and ``Otto::Request#client_ipaddress`` (its no-middleware
  fallback), so the two paths can no longer disagree on which headers to trust
  or how to walk a proxy chain. The standalone ``Request`` fallback now walks
  the forwarded chain skipping trusted proxies (matching the middleware) and
  consults ``X-Client-IP`` instead of the legacy ``Client-IP`` header.

- ``RouteHandlers::BaseHandler`` raises ``ArgumentError`` (was ``NameError``)
  for an unresolvable handler class name. (otto#147)
- ``Otto.logger`` never returns ``nil`` (lazy ``$stdout`` default); assign
  ``Otto.logger=`` to override or silence. (otto#147)

Removed
-------

- SQL-injection pattern matching from input validation
  (``ValidationMiddleware::SQL_INJECTION_PATTERNS`` and related checks). It
  produced false positives and was trivially bypassable; defend against SQL
  injection with parameterized queries at the data-access layer. (otto#147)

Fixed
-----

- IPv6 addresses are no longer truncated during proxy resolution.
  ``validate_ip_address`` previously did ``ip.split(':').first``, collapsing
  an IPv6 address to its first hextet; it now uses ``IPAddr`` validation with
  IPv6-safe port stripping (bracketed ``[2001:db8::1]:443`` and IPv4
  ``host:port``). IPv6 clients behind trusted proxies now resolve and mask
  correctly. (onetimesecret#3436)
- ``Otto::Request#redacted_fingerprint``, ``#geo_country``, ``#hashed_ip``
  and ``#masked_ip`` (plus ``NoAuthStrategy`` metadata and
  ``LoggingHelpers`` country) read the canonical ``otto.privacy.*`` env keys
  the middleware actually writes; they previously read un-namespaced keys
  that were never set and so always returned ``nil``.
- ``Otto::Request#private_ip?`` (and therefore ``#local_or_private_ip?`` /
  ``#local?``) is now IPv4- **and** IPv6-aware via ``Otto::Utils.private_ip?``.
  It recognizes IPv6 loopback (``::1``), unique-local (``fc00::/7``),
  link-local (``fe80::/10``), multicast and unspecified addresses; the previous
  IPv4-only regex silently classified every IPv6 address as public.
- Anonymous and auth-failure metadata (``NoAuthStrategy``,
  ``RouteAuthWrapper``) and ``LoggingHelpers.request_context`` now record the
  canonical ``otto.client_ip`` (falling back to ``REMOTE_ADDR``), so the real
  client — not the connecting proxy — is logged when IP privacy is disabled
  behind a trusted proxy.

- The CSRF ``<meta>`` tag is now injected into ``<head>`` tags that carry
  attributes, not only a bare ``<head>``. (otto#147)

Security
--------

- Trusted-proxy matching is now correct CIDR containment rather than text
  prefix matching, removing both false positives (e.g. ``192.168.1.100``
  matching the host ``192.168.1.1``) and false negatives (CIDR ranges that
  never matched). ``secure?`` no longer silently fails to trust
  ``X-Forwarded-Proto`` behind a TLS-terminating trusted proxy when IP
  privacy is enabled. (onetimesecret#3436)

- CSRF tokens are now signed with HMAC-SHA256 keyed by a server-side secret and
  bound to the session id, so they can no longer be self-minted or replayed
  across sessions. Set the secret via ``OTTO_CSRF_SECRET`` or
  ``Otto::Security::Config#csrf_secret=``; enabling CSRF in production without
  one now raises instead of silently using a per-process secret. (otto#147)
- All route/handler class-name resolution goes through
  ``Otto::Security::ConstantResolver``, extending the existing format check and
  forbidden-class blocklist to ``RouteHandlers::BaseHandler`` and the MCP
  registry/server (previously unguarded). Forbidden classes reached via a
  namespace prefix or constant inheritance (e.g. ``Object::Kernel``) are now
  rejected as well. (otto#147)
- MCP bearer tokens and API keys are compared in constant time. (otto#147)

- Depth resolution trusts exactly N hops counted from the right of
  ``X-Forwarded-For`` plus ``REMOTE_ADDR``, so a forged leftmost forwarded entry
  is never reached. Positions are counted raw (never dropped) so junk padding
  cannot shift the index, and only the selected entry is validated. A chain
  shorter than ``N + 1`` (a request that may have bypassed the proxy tier) or an
  invalid target entry falls back to ``REMOTE_ADDR`` rather than a spoofable
  forwarded value. Depth mode is XFF-only (single-value ``X-Real-IP`` /
  ``X-Client-IP`` cannot express a hop chain) and **assumes origin lockdown** —
  the app must be unreachable except through the proxy tier. CIDR-walk and depth
  are mutually exclusive, and ``trusted_proxy_depth`` must be a non-negative
  Integer or ``nil``; both are validated immediately at configuration time (with
  a freeze-time backstop), so an invalid or contradictory setup fails fast.

Documentation
-------------

- Extended ``docs/migrating/v2.3.0.md`` with a count-based depth section covering
  when to use depth vs CIDR-walk, the origin-lockdown prerequisite, configuration
  examples, Express parity, and the XFF-only / short-chain / mutual-exclusivity
  semantics.

AI Assistance
-------------

- Issue #147 findings triaged, fixed, and verified with AI assistance, including
  an adversarial review that surfaced the namespace-prefix blocklist bypass.

- Trusted-proxy depth design review, threat-model analysis (origin-lockdown
  trade vs CIDR enumerability, raw-position counting to defeat XFF padding),
  implementation and test coverage developed with AI pair programming.

.. _changelog-2.2.0:

2.2.0 — 2026-06-09
==================

Added
-----

- Added ``AuthorizationFailure`` result type for auth strategies to signal 403 Forbidden distinct from 401 Unauthorized. Strategies that perform combined authentication and authorization in one pass can now return ``authorization_failure(reason)`` when a valid credential is denied a permission, allowing ``RouteAuthWrapper`` to map the result to a proper 403 response rather than collapsing it to 401.
- Added ``#authorization_failure`` helper to ``AuthStrategy`` base class for consistent error signaling across strategy implementations.
- Extracted ``#strategy_auth_method`` private helper to handle anonymous strategy classes (common in tests) that have a nil ``#name``.

.. _changelog-2.1.1:

2.1.1 — 2026-05-26
==================

Tagged, but not published to RubyGems. Otto's code is unchanged from 2.1.0.

- The release workflow is pinned to Ruby 3.3. (#135)

.. _changelog-2.1.0:

2.1.0 — 2026-05-27
==================

- Add ``Otto#on_route_matched`` lifecycle hook. Callbacks fire after a
  route matches but before the handler dispatches, with signature
  ``(env, route_definition)``. Mirrors ``on_request_complete`` for
  registration and freezing, but exceptions raised from a callback
  propagate through ``handle_error`` rather than being swallowed, so
  consumers can route custom error classes through
  ``register_error_handler`` for short-circuit gating. Skipped for
  static file routes and the 404 fallback; fires on both literal and
  dynamic matches. Per-instance state, zero overhead when no callbacks
  are registered. (#129)

- Add ``Otto#register_handler_wrapper`` API for per-request handler
  composition. Registers factory blocks composed around each route
  handler at request time; wrappers nest outermost-first in
  registration order, with ``RouteAuthWrapper`` preserved as the
  innermost wrapper so consumers see ``env['otto.strategy_result']``.
  ``freeze_configuration!`` now exercises every registered wrapper
  against every loaded route, surfacing ``TypeError`` and factory bugs
  at boot rather than on the first matching request. (#130)

.. _changelog-2.0.2:

2.0.2 — 2026-04-15
==================

- Load failure under facets 3.2.0. ``Otto::Security::ValidationHelpers`` no
  longer requires ``facets/file``, whose aggregator in 3.2.0 does
  ``require_relative 'file/write.rb'`` against a file deleted in the same
  release. The one function Otto borrowed from facets — ``File.sanitize`` —
  is now inlined as a private method on the helper module (with credit in
  the source comment), and the ``facets`` runtime dependency is removed
  from the gemspec entirely. Applications depending on facets directly are
  unaffected.

- CI now runs the RSpec suite twice for each Ruby in the matrix: once
  against the committed ``Gemfile.lock`` and once with the lockfile removed
  so Bundler resolves fresh inside the gemspec's pessimistic constraints.
  The unlocked cells catch upstream releases that satisfy ``~> X.Y`` but
  break Otto at load time.

.. _changelog-2.0.1:

2.0.1 — 2026-04-15
==================

- Allow running with Ruby 4
- Update gems rack, ruby-lsp, rspec, rubocop, loofah, rack-test

.. _changelog-2.0.0:

2.0.0 — 2026-03-14
==================

This is the stable release of Otto v2, the culmination of 10 pre-releases
since September 2025.

Highlights
----------

- **Modular architecture**: the core ``Otto`` class is now a thin composition
  of focused modules (Router, FileSafety, Configuration, ErrorHandler,
  UriGenerator).
- **Security by default**: IP masking, user agent anonymization, CSRF
  protection, input validation, and backtrace sanitization.
- **Privacy by default**: public IP masking, country-level geo-location only
  (no external APIs), daily-rotating IP hashes for analytics.
- **Handler-level authentication**: authentication moved from middleware to
  ``RouteAuthWrapper``, so it runs after routing.
- **Configuration freezing**: configuration is frozen after the first request
  to prevent runtime security bypasses.
- **MCP support**: JSON-RPC 2.0 endpoints for CLI automation and integrations.
- **Base error classes**: ``NotFoundError``, ``BadRequestError``,
  ``ForbiddenError`` and friends, with automatic HTTP status codes.
- **Request/response helpers**: extensible ``Otto::Request`` and
  ``Otto::Response`` with application-specific helper registration.

Breaking changes
----------------

Individual breaking changes are documented in the pre-release entries below.
The migrations most applications need:

- Logic class constructor: ``initialize(session, user, params, locale)`` →
  ``initialize(context, params, locale)``
- Middleware stack: ``otto.middleware_stack <<`` → ``otto.use()``
- Request callbacks: ``Otto.on_request_complete`` → ``otto.on_request_complete``
  (instance method)

See `docs/migrating/v2.0.0.md <docs/migrating/v2.0.0.md>`__ for the full
upgrade guide.

Added
-----

- Optional ``fallback_locale`` configuration for ``Otto::Locale::Middleware`` and ``Locale::Config``, enabling custom locale fallback chains between exact region match and primary code resolution

Fixed
-----

- Locale middleware now tries exact region match (``fr-FR`` → ``fr_FR``) before falling back to primary language code, fixing locale resolution for region-qualified ``available_locales`` entries (#117)

.. _changelog-2.0.0.pre10:

2.0.0.pre10 — 2025-12-09
========================

Added
-----

- ``Otto::Request`` and ``Otto::Response`` classes extending Rack equivalents
- ``register_request_helpers`` and ``register_response_helpers`` for application-specific helpers
- Helper modules included at class level (not per-request extension)

Changed
-------

- Moved ``lib/otto/helpers/request.rb`` → ``lib/otto/request.rb``
- Moved ``lib/otto/helpers/response.rb`` → ``lib/otto/response.rb``
- All internal code now uses ``Otto::Request``/``Otto::Response`` instead of ``Rack::Request``/``Rack::Response``

.. _changelog-2.0.0.pre9:

2.0.0.pre9 — 2025-12-06
=======================

Added
-----

- Base HTTP error classes (``Otto::NotFoundError``, ``Otto::BadRequestError``, ``Otto::ForbiddenError``, ``Otto::UnauthorizedError``, ``Otto::PayloadTooLargeError``) that implementing projects can subclass for consistent error handling
- Auto-registration of all framework error classes during ``Otto#initialize`` - framework errors now automatically return correct HTTP status codes without manual registration

Changed
-------

- Framework error classes now inherit from new base classes: ``Otto::Security::AuthorizationError`` < ``Otto::ForbiddenError``, ``Otto::Security::CSRFError`` < ``Otto::ForbiddenError``, ``Otto::Security::RequestTooLargeError`` < ``Otto::PayloadTooLargeError``, ``Otto::Security::ValidationError`` < ``Otto::BadRequestError``, ``Otto::MCP::ValidationError`` < ``Otto::BadRequestError``
- ``Otto::Security::RequestTooLargeError`` now returns HTTP 413 (Payload Too Large) instead of 500, semantically correct per RFC 7231

- Consolidated route handler implementation using Template Method pattern, reducing duplication by ~120 lines while improving maintainability

Fixed
-----

- Error handlers now respect route's ``response=json`` parameter for content
  negotiation, ensuring API routes always return JSON error responses regardless
  of the Accept header.

- Rate limiters now respect route ``response=json`` declarations when returning
  throttled responses, matching the error handler fix for consistent content
  negotiation across all error paths.

- ClassMethodHandler direct testing context now respects route ``response_type``
  when generating error responses.

- Unified error handling across ClassMethodHandler and InstanceMethodHandler to consistently support JSON content negotiation

AI Assistance
-------------

- Implementation design and architecture developed with AI pair programming
- Comprehensive test coverage (31 new base class tests, 12 auto-registration tests) developed with AI assistance
- Error class hierarchy and inheritance patterns refined through AI-guided architectural discussion

.. _changelog-2.0.0.pre8:

2.0.0.pre8 — 2025-11-27
=======================

Fixed
-----

- Routes declaring ``response=json`` now return 401 JSON errors instead of 302 redirects when authentication fails, regardless of Accept header. The route's explicit configuration takes precedence over content negotiation.

.. _changelog-2.0.0.pre7:

2.0.0.pre7 — 2025-11-24
=======================

Added
-----

- Error handler registration system for expected business logic errors via ``otto.register_error_handler(ErrorClass, status:, log_level:)``. Supports custom response handlers via blocks.

Changed
-------

- Backtrace logging now always logs at ERROR level with sanitized file paths (was DEBUG level with full paths)
- Increased backtrace limit from 10 to 20 lines for better debugging context
- Improved gem path formatting in backtraces (e.g., ``[GEM] rack/lib/rack.rb:20``)

Fixed
-----

- Fixed path sanitization for bundler git-based gems and multi-hyphenated gem names

Documentation
-------------

- Documented security guarantees and sanitization rules
- Added examples showing before/after path transformations

AI Assistance
-------------

- Implemented error handler registration architecture with comprehensive test coverage (17 test cases) using sequential thinking to work through security implications and design decisions. AI assisted with path sanitization strategy, error classification patterns, and ensuring backward compatibility with existing error handling.

.. _changelog-2.0.0.pre6:

2.0.0.pre6
==========

Never tagged or published. These changes first shipped in 2.0.0.pre7.

Changed
-------

- **BREAKING**: ``Otto.on_request_complete`` is now an instance method instead of a class method. This fixes duplicate callback invocations in multi-app architectures (e.g., Rack::URLMap with multiple Otto instances). Each Otto instance now maintains its own isolated set of callbacks that only fire for requests processed by that specific instance.

  **Migration**: Change ``Otto.on_request_complete { |req, res, dur| ... }`` to ``otto.on_request_complete { |req, res, dur| ... }``

- **Logging**: Eliminated duplicate error logging in route handlers. Previously, errors produced two log lines ("Handler execution failed" + "Unhandled error in request"). Now produces a single comprehensive error log with all context (handler, duration, error_id). Lambda handlers now use centralized error handling for consistency. #86

Fixed
-----

- Fixed issue #84 where ``on_request_complete`` callbacks would fire N times per request in multi-app architectures, causing duplicate logging and metrics
- Fixed ``Otto.structured_log`` to respect ``Otto.debug`` flag - debug logs are now properly skipped when ``Otto.debug = false``

AI Assistance
-------------

- This enhancement was developed with assistance from Claude Code (Opus 4.1)

.. _changelog-2.0.0.pre5:

2.0.0.pre5 — 2025-10-21
=======================

Never tagged or published. These changes first shipped in 2.0.0.pre7.

Added
-----

- Added ``Otto::LoggingHelpers.log_timed_operation`` for automatic timing and error handling of operations
- Added ``Otto::LoggingHelpers.log_backtrace`` for consistent backtrace logging with correlation fields
- Added microsecond-precision timing to configuration freeze process
- Added unique error ID generation for nested error handler failures (links via ``original_error_id``)

Changed
-------

- Timing precision standardization: All timing calculations now use microsecond precision instead of milliseconds. This affects authentication duration tracking and request lifecycle timing. Duration values are now reported in microseconds as integers (e.g., ``15200`` instead of ``15.2``).
- Request completion hooks API improvement: ``Otto.on_request_complete`` callbacks now receive a ``Rack::Response`` object instead of the raw ``[status, headers, body]`` tuple. This provides a more developer-friendly API consistent with ``Rack::Request``, allowing clean access via ``res.status``, ``res.headers``, and ``res.body`` instead of array indexing.
- All timing now uses microseconds (``Otto::Utils.now_in_μs``) for consistency
- Configuration freeze process now logs detailed timing metrics

Documentation
-------------

- Added example application demonstrating three new logging patterns (``examples/logging_improvements.rb``)
- Documented base context pattern for downstream projects to inject custom correlation fields
- Added output examples for both structured and standard loggers

AI Assistance
-------------

- This enhancement was developed with assistance from Claude Code (Opus 4.1)

.. _changelog-2.0.0.pre4:

2.0.0.pre4 — 2025-10-20
=======================

Tagged, but not published to RubyGems. The entries that stood here described
changes that shipped in 2.0.0.pre3 and are now listed there.

Added
-----

- ``Otto.on_request_complete`` hook with request timing, and
  ``Otto.structured_log`` for structured logging of routing, authentication,
  CSRF and input validation events (#66)
- ``Otto::Locale::Middleware`` for locale detection (#61)
- ``strategy_name`` on ``StrategyResult``, the name the strategy was registered
  under (#68)
- ``Otto::Privacy::GeoResolver`` reads country headers from CloudFront, Fastly,
  Akamai and Azure Front Door besides Cloudflare, and accepts a
  ``custom_resolver`` (#70)

Changed
-------

- **BREAKING**: ``StrategyResult`` has a ``strategy_name`` member, so code that
  builds one must pass it (#68)
- **BREAKING**: Privacy env keys moved from ``otto.*`` to ``otto.privacy.*``:
  ``masked_ip``, ``hashed_ip`` and ``geo_country`` keep their names, and
  ``otto.redacted_fingerprint`` is ``otto.privacy.fingerprint`` (#61)
- With IP privacy enabled, ``HTTP_USER_AGENT`` and ``HTTP_REFERER`` in env are
  replaced with anonymized values: no version numbers, no query string (#69)
- An unknown country is ``**`` instead of ``XX`` (#69)

Removed
-------

- ``env['otto.user']`` and ``env['otto.user_context']``. Read
  ``env['otto.strategy_result']`` instead (#61)

.. _changelog-2.0.0.pre3:

2.0.0.pre3 — 2025-10-15
=======================

Added
-----

- IP privacy, on by default. ``IPPrivacyMiddleware`` replaces ``REMOTE_ADDR``
  with a masked address (the last octet of IPv4, the last 80 bits of IPv6)
  before other middleware runs. Private and localhost addresses are not masked
  unless configured. ``disable_ip_privacy!`` turns it off (#59)
- ``env`` keys and request helpers for the masked IP, a hash of the IP under a
  daily-rotating key, the country and a redacted fingerprint (#59)

Changed
-------

- Authentication moved from middleware to RouteAuthWrapper at handler level (executes after routing) (#56)
- RouteAuthWrapper now wraps all routes and provides session persistence, security headers, strategy caching, and pattern matching (exact, prefix, fallback)
- env['otto.strategy_result'] now guaranteed present on all routes (authenticated or anonymous)
- Renamed MiddlewareStack#build_app to #wrap (reflects per-request wrapping vs one-time initialization)
- Configuration is deep-frozen at the first request. Changing it afterwards raises ``FrozenError`` (#57)
- ``FailureResult`` is renamed ``AuthFailure``
- ``concurrent-ruby`` and ``ipaddr`` are runtime dependencies (#59)

Removed
-------

- AuthenticationMiddleware (executed before routing)
- enable_authentication! (RouteAuthWrapper handles auth automatically)
- Defensive nil fallback from LogicClassHandler (no longer needed)

Fixed
-----

- Session persistence: env['rack.session'] now references same object as strategy_result.session
- Security headers included on all auth failure responses (401/302)
- Anonymous routes now receive StrategyResult with IP metadata

Documentation
-------------

- Updated CLAUDE.md with RouteAuthWrapper architecture
- Updated env_keys.rb to document strategy_result guarantee
- Added tests for anonymous route handling


.. _changelog-2.0.0.pre2:

2.0.0.pre2 — 2025-10-11
=======================

Added
-----

- Added `StrategyResult` class with improved user model compatibility and cleaner API
- Helper methods ``authenticated?``, ``has_role?``, ``has_permission?``, ``user_name``, ``session_id`` for cleaner Logic class implementation
- Added JSON request body parsing support in Logic class handlers
- Added new modular directory structure under ``lib/otto/security/``
- Added backward compatibility aliases to maintain existing API compatibility
- Added proper namespacing for authentication components and middleware classes

Changed
-------

- **BREAKING**: Logic class constructor signature changed from ``initialize(session, user, params, locale)`` to ``initialize(context, params, locale)``
- Logic classes now receive an immutable context object instead of separate session/user parameters
- LogicClassHandler simplified to single arity pattern, removing backward compatibility code
- Authentication middleware now creates `StrategyResult` instances for all requests
- Replaced `RequestContext` with `StrategyResult` class for better authentication handling
- Simplified authentication strategy API to return `StrategyResult` or `nil` for success/failure
- Enhanced route handlers to support JSON request body parsing
- Updated authentication middleware to use `StrategyResult` throughout
- Reorganized Otto security module structure for better maintainability and separation of concerns
- Moved authentication strategies to ``Otto::Security::Authentication::Strategies`` namespace
- Moved security middleware to ``Otto::Security::Middleware`` namespace
- Moved ``StrategyResult`` and ``FailureResult`` to ``Otto::Security::Authentication`` namespace

Removed
-------

- Removed `RequestContext` class (which was introduced and then replaced by `StrategyResult` during this development cycle)
- Removed `AuthResult` class from authentication system
- Removed `ConcurrentCacheStore` example class for an ActiveSupport::Cache::MemoryStore-compatible interface with Rack::Attack
- Removed OpenStruct dependency across the framework

Documentation
-------------

- Updated migration guide with comprehensive examples for the new context object and step-by-step conversion instructions
- Updated Logic class examples in advanced_routes and authentication_strategies to demonstrate new pattern
- Enhanced documentation with API reference and helper method examples for the new context object

AI Assistance
-------------

- AI-assisted architectural design for RequestContext Data class and security module reorganization
- Comprehensive migration of Logic classes and documentation with AI guidance for consistency
- Automated test validation and intelligent file organization following Ruby conventions


.. _changelog-2.0.0-pre1:

2.0.0-pre1 — 2025-09-10
=======================

Added
-----

- Comprehensive test coverage for error handling methods (handle_error, secure_error_response,
json_error_response)
- Test coverage for private configuration methods (configure_locale, configure_security,
configure_authentication, configure_mcp)
- Expanded MCP functionality test coverage including route parsing and server initialization
- Security header validation in all error responses
- Content negotiation testing for JSON vs plain text error responses
- Development vs production mode error handling verification

- ``Otto::Security::Configurator`` class for consolidated security configuration
- ``Otto::Core::MiddlewareStack`` class for enhanced middleware management
- Unified ``security.configure()`` method for streamlined security setup
- Middleware introspection capabilities via ``middleware_list`` and ``middleware_details`` methods

Changed
-------

- **BREAKING**: Direct middleware_stack manipulation no longer supported. Use ``otto.use()`` instead
of ``otto.middleware_stack <<``. See `migration guide <docs/migrating/v2.0.0-pre1.md>`__ for upgrade
path.

- Refactored main Otto class from 767 lines to 348 lines using composition pattern (#29)
- Modernized initialization method with helper functions while maintaining backward compatibility
- Applied Ruby 3.2+ features including pattern matching and anonymous block forwarding
- Improved method organization and separation of concerns

- Refactored security configuration methods to use new ``Otto::Security::Configurator`` facade
- Enhanced middleware stack management with better registration and execution interfaces
- Improved separation of concerns between security configuration and middleware handling

- Unified middleware stack implementation for improved performance and consistency
- Optimized middleware lookup and registration with O(1) Set-based tracking
- Memoized middleware list to reduce array creation overhead
- Improved middleware registration to handle varied argument scenarios

Documentation
-------------

- Added changelog management system with Scriv configuration
- Created comprehensive changelog process documentation

AI Assistance
-------------

- Comprehensive test suite development covering 76 new test cases across 3 test files
- Error handling analysis and edge case identification
- Configuration method testing strategy development
- MCP functionality testing with proper mocking and stubbing techniques
- Test quality assurance ensuring all 460 examples pass with 0 failures

- Extracted core Otto class functionality into 5 focused modules (Router, FileSafety, Configuration,
ErrorHandler, UriGenerator) using composition pattern for improved maintainability while preserving
complete API backward compatibility (#28)

- Comprehensive refactoring implementation developed with AI assistance
- Systematic approach to maintaining backward compatibility during modernization
- Full test suite validation ensuring zero breaking changes across 460 test cases

- Comprehensive refactoring of middleware stack management
- Performance optimization and code quality improvements
- Developed detailed migration guide for smooth transition
