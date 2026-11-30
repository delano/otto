# Model Context Protocol (MCP)

`Otto::MCP` adds one JSON-RPC 2.0 HTTP endpoint to an Otto application. An MCP
client uses that endpoint to list registered resources and tools, read
resources, and call tools. The default endpoint is `POST /_mcp`.

MCP is opt-in. It can invoke the handlers that you register, so require
authentication before exposing the endpoint outside a trusted local
environment.

An endpoint serves MCP revision `2026-07-28` unless `protocol_versions` selects
another, and serves `2024-11-05` only when that option names it. The first
half of this guide describes static tokens and route-file declarations, which
work under both revisions, and its request examples use `2024-11-05`. The
second half describes what the newer options add:

- [Declare a tool in Ruby](#declare-a-tool-in-ruby): schemas that Otto
  enforces on every call.
- [Authenticate callers with an authenticator](#authenticate-callers-with-an-authenticator):
  a verified caller and per-tool scopes.
- [Serve MCP 2026-07-28](#serve-mcp-2026-07-28): the default revision, which
  has no `initialize` handshake.
- [Hosted endpoints](#hosted-endpoints): one option that refuses to boot
  without the settings a public endpoint needs.
- [Ask the person for input through a page](#ask-the-person-for-input-through-a-page):
  a tool that sends the person to a URL instead of taking a secret through
  the conversation.
- [Audit log](#audit-log): one log line for every tool call and resource
  read.

## Before you start

MCP validation and rate limiting are enabled by default. Add their optional
dependencies to the application's `Gemfile` before enabling MCP:

```ruby
# Gemfile
gem 'json_schemer', '~> 2.0'
gem 'rack-attack', '~> 6.7'
```

Mount `Rack::Attack` in the Rack application. Without it, the configured MCP
rate limits per IP address are not enforced, and Otto logs a warning the first
time a request reaches the endpoint without passing through it.

```ruby
# config.ru
use Rack::Attack
run otto
```

If a dependency is missing, enabling its corresponding feature raises
`Otto::OptionalDependencyError`. You may disable validation or rate limiting
with `enable_validation: false` or `enable_rate_limiting: false`, but doing so
removes that protection. A tool registered with `register_mcp_tool` needs
`json_schemer` whatever `enable_validation` is set to.

Configure MCP during boot, before Otto serves its first request. See
[configuration freezing](configuration_freezing.md) for the lifecycle rule.
Registered tools and resources freeze with the rest of the configuration:
after the first request, none can be added, replaced or removed.

## Enable a protected endpoint

Use `mcp_enabled: true` when constructing the application. Use
`ENV.fetch('MCP_TOKEN')` without a default so a missing deployment secret stops
boot instead of creating an open endpoint.

```ruby
# config.ru
require 'otto'
require_relative 'app'

otto = Otto.new('routes',
  mcp_enabled: true,
  mcp_auth_tokens: [ENV.fetch('MCP_TOKEN')],
  mcp_requests_per_minute: 120,
  mcp_tool_calls_per_minute: 30,
)

use Rack::Attack
run otto
```

The endpoint is `POST /_mcp` unless `mcp_endpoint:` (or `http_endpoint:`) sets
another slash-prefixed path. The path must be literal: `/`, or `/`-separated
segments of letters, digits, `-`, `.`, `_` and `~`, with an optional trailing
`/`. Any other path raises `ArgumentError`. Otto routes a path with a `:name`
segment, a `*`, or a character such as `?`, `[` or `|` as a pattern, and the
MCP guards compare the path exactly, so they would not apply to the requests
such a pattern matched. Otto keeps a frozen copy of the path, so changing
the String passed in afterwards changes neither the route nor the guards.
`mcp_enabled?` returns `true` after MCP has been enabled.

For multi-step boot configuration, construct Otto without a routes file, call
`enable_mcp!`, then load the routes file:

```ruby
otto = Otto.new
otto.enable_mcp!(
  http_endpoint: '/api/mcp',
  auth_tokens: [ENV.fetch('MCP_TOKEN')],
)
otto.load('routes')
```

Otto registers `MCP` and `TOOL` lines only while a routes file loads, and only
if MCP is already enabled. `Otto.new('routes')` followed by `enable_mcp!` loads
the file first: Otto logs an error for each `MCP` and `TOOL` line, skips it,
and the endpoint serves no resources or tools.

Enable MCP only once per `Otto` instance. A second call raises `ArgumentError`;
provide all MCP settings in the first call.

## Register resources and tools

Declare resources and tools in the normal Otto routes file. The initial verb
and path are required by the route-file grammar, but they do not create HTTP
routes for these declarations. Otto registers the MCP definition that follows
them. The single MCP HTTP endpoint remains the only transport route.

```text
# routes
GET  /mcp/users        MCP users AppMCP.users
POST /mcp/create-user  TOOL create_user AppMCP.create_user
```

`MCP` registers a resource. Its resource URI is `users`: Otto removes one
leading slash from the declaration. The handler is a class method that takes
no arguments, or one argument: the Rack `env` of the MCP request. A handler
that requires more than one argument, or a keyword argument, fails the read
with a JSON-RPC internal error. Otto returns the handler's value as text with
the `text/plain` MIME type.

`TOOL` registers a tool. Its handler is a class method that receives
`arguments` and the Rack `env`:

```ruby
# app.rb
require 'json'

class AppMCP
  def self.users
    JSON.generate(users: [{ id: 1, name: 'Ada' }])
  end

  def self.create_user(arguments, _env)
    "Created user: #{arguments.fetch('name')}"
  end
end
```

A resource declaration supplies its name, description, and MIME type
automatically: the resource URI determines the name, descriptions are generated
from the URI or tool name, and resources use `text/plain`. A `TOOL` line
advertises an empty input schema, and Otto does not check the arguments of a
tool registered this way. The tool receives the `params.arguments` object
supplied by the client, so validate its fields in the handler before using
them, or [declare the tool in Ruby](#declare-a-tool-in-ruby) instead.

`MCP` and `TOOL` declarations cannot use the `auth=`, `role=`, or `csrf=` route
options. Otto does not run route-level authentication, role, or CSRF checks
for resources and tools. When MCP is enabled as the routes file loads, a line
that sets any of these options raises `Otto::RouteDefinitionError` and the
application fails to boot:

```text
# Rejected when the routes file loads with MCP enabled:
POST /mcp/delete-user  TOOL delete_user AppMCP.delete_user auth=session role=admin
```

When MCP is not enabled as the file loads, Otto logs and skips every `MCP` and
`TOOL` line, as described above, without checking its options.

Any other `key=value` option on an `MCP` or `TOOL` line, such as
`response=json`, still loads, but Otto logs a `MCP/tool route option not
applied` warning for it. The MCP server reads only the resource URI or tool
name and the handler, so these options have no effect.

Use `mcp_auth_tokens` to require a token for the MCP endpoint (see
[Authentication](#authentication)). A request that passes the token check can
list, read, and call every resource and tool registered from a route line, so
check permissions inside the handler of any resource or tool that needs them.
Both receive the Rack `env` of the MCP request: a tool handler always, a
resource handler when it takes one argument.

### Declare a tool in Ruby

`register_mcp_tool` registers a tool together with the schemas Otto enforces
for it. Call it after MCP is enabled and before the first request.

```ruby
otto.enable_mcp!(auth_tokens: [ENV.fetch('MCP_TOKEN')])

otto.register_mcp_tool('create_user',
  description: 'Create a user account.',
  input_schema: {
    type: 'object',
    properties: { name: { type: 'string', maxLength: 80 } },
    required: ['name'],
  },
  output_schema: {
    type: 'object',
    properties: { id: { type: 'integer' } },
    required: ['id'],
    additionalProperties: false,
  },
) do |arguments, _env|
  { id: Users.create(arguments.fetch('name')).id }
end
```

The handler is the block, a callable passed as the second argument, or a
String that names a class method, such as `'AppMCP.create_user'`. It receives
`arguments` and the Rack `env`.

| Keyword | Required | Effect |
| --- | --- | --- |
| `description:` | yes | Shown to the client and the model. |
| `input_schema:` | yes | JSON Schema for `arguments`, as a Hash. Its root `type` must be `object`. |
| `output_schema:` | on a hosted endpoint | JSON Schema for the handler's return value, as a Hash. On a hosted endpoint it must [describe every member](#closed-output-schemas). |
| `scopes:` | on a hosted endpoint | Scopes a caller must have, as a String, an Array or a Set. See [scopes](#require-scopes-for-a-tool-or-resource). |
| `title:` | no | Display name. |
| `annotations:` | no | `title` (a String) and the hints `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint` (each `true` or `false`), passed to the client. |

A tool name is 1 to 128 letters, digits, underscores, hyphens and dots, and a
name can be registered once. A definition that Otto cannot enforce raises
`ArgumentError` at registration: an invalid JSON Schema, a `$ref`,
`$dynamicRef` or `$recursiveRef` that does not resolve inside the schema or
names a network address, an `x-mcp-header` annotation, or a `$ref` at the
root in a `$schema` dialect older than 2019-09, which ignores the keywords
beside it there, so the root could not be closed. Put such a `$ref` in
`allOf`. Otto does not fetch remote schemas and does not
implement the `Mcp-Param-*` request headers. Otto compiles and checks tool
schemas with json_schemer options of its own, so nothing set with
`JSONSchemer.configure`, such as a `ref_resolver`, a default `meta_schema` or
`insert_property_defaults`, applies to them. A `$schema` dialect that
json_schemer does not know raises `ArgumentError` and is not fetched.
`Otto::MCP::Registry#register_tool`, which takes a name, a description, an
input schema and a handler and checks no arguments, refuses an
`x-mcp-header` annotation in the same way, since it advertises the schema as
given.

A `$ref` is resolved as json_schemer resolves it when it validates: against
the schema resource it is in. A subschema with an `$id` begins a resource, so
`'$ref' => '#/$defs/date'` inside it names that subschema's own `$defs`.
Registration reads only the keywords whose values are subschemas. The value
of `const`, `enum`, `default`, `examples` or an unknown keyword is data, and
a `$ref`, `$id`, `$anchor` or `x-mcp-header` key in it is not checked,
unless a reference points into it. json_schemer then reads the target as a
subschema, and so does a client, so an `x-mcp-header` in a target such as
`'$ref' => '#/x-shared/region'` is refused. A positional registration
follows references that are JSON Pointer fragments for this check. A
hosted endpoint still refuses an `$id` below the root of an output schema
(see [Closed output schemas](#closed-output-schemas)).

`annotations:` with any other key, with a value of another type, or with a
Symbol and a String spelling of one key, also raises `ArgumentError`. Otto
checks the keys and types of the hints, not whether they describe the
handler.

A declared tool cannot be replaced, and neither can a resource that requires
scopes. A `TOOL` or `MCP` route line that names one raises
`Otto::RouteDefinitionError` and stops the boot, so a later registration
cannot drop the schemas or scopes of an earlier one.

On every call to a declared tool:

1. **Arguments are checked against `input_schema` before the handler runs.**
   When the root states neither `additionalProperties` nor
   `unevaluatedProperties`, Otto adds `additionalProperties: false` and
   advertises the schema that way, so an argument the schema does not name is
   refused. A root that takes its members through `allOf`, `anyOf`, `oneOf`,
   `$ref`, `$dynamicRef`, `if`, `then`, `else` or `dependentSchemas` gets
   `unevaluatedProperties: false` instead, since `additionalProperties` sees
   only the properties beside it and would refuse those members. A `$schema`
   dialect older than 2019-09 ignores `unevaluatedProperties`, so there every
   root gets `additionalProperties: false`, even one that states
   `unevaluatedProperties`. Set
   `additionalProperties: true` to accept other arguments. Under
   `2026-07-28`, a call with invalid arguments returns a tool result with
   `isError: true` whose text names each location and rule, and never a
   value:

   ```json
   {"content":[{"type":"text","text":"Invalid arguments for tool create_user: object property at `/role` is a disallowed additional property"}],"isError":true}
   ```

   Under `2024-11-05` it gets `400` and `-32602`, with the message
   `Invalid params` and the same violations as an Array in `data`:

   ```json
   {"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Invalid params","data":["object property at `/role` is a disallowed additional property"]}}
   ```

   The handler does not run under either revision. The
   [`2024-11-05` text](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/docs/specification/2024-11-05/server/tools.mdx)
   lists "Invalid arguments" under "**Protocol Errors**: Standard JSON-RPC
   errors for issues like:" (lines 231 to 233). It also lists "Invalid input
   data" under "**Tool Execution Errors**" (lines 236 to 238). Otto reads
   arguments that fail the input schema as the first. The
   [`2026-07-28` text](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/docs/specification/2026-07-28/server/tools.mdx)
   lists "Input validation errors (e.g., date in wrong format, value out of
   range)" under "**Tool Execution Errors**" (lines 765 to 767).

2. **With an `output_schema`, the return value is checked before it is sent.**
   Otto converts the value to JSON types and returns it as `structuredContent`
   and as a text block that contains the same JSON. A value that does not
   conform is never sent. The client receives a JSON-RPC internal error, and
   Otto logs the code `tool_output_invalid` with the failed keyword and its
   location in the schema. An output schema whose root `type` is or includes
   `object` is closed the same way as an input schema, so a handler that
   returns a member the root does not name fails the check. Only the root is
   closed: state `additionalProperties: false` on each nested object.

Otto reads a `pattern` as an ECMA-262 regular expression, in both schemas, so
`^` and `$` match only at the start and end of the string and not beside a
newline in it.

3. **Without an `output_schema`, the return value's `to_s` is the text result.**

Report a failure the caller can act on by raising `Otto::MCP::ToolError`. Its
message becomes the text of a result with `isError: true`, so it reaches the
model. Write it for that reader:

```ruby
raise Otto::MCP::ToolError, 'That name is taken. Choose another.'
```

An `Otto::ForbiddenError`, such as `Otto::Security::AuthorizationError`, gets
a tool result with `isError: true`, as described under
[Require scopes for a tool or resource](#require-scopes-for-a-tool-or-resource).
Any other exception produces a JSON-RPC internal error with a fixed message.
Otto logs the exception class, a code (`tool_failed`), an `error_id` and a
sanitized backtrace. It does not log or return the exception's message, which
can contain whatever the handler was working with. This applies to tools and
resources from route lines too.

`register_mcp_resource` registers a resource from Ruby:

```ruby
otto.register_mcp_resource('policy/retention', description: 'Retention policy') do
  File.read('config/retention.md')
end
```

It accepts `name:` (default: the last segment of the URI), `mime_type:`
(default: `text/plain`) and `scopes:`. The handler takes no argument or the
Rack `env`. A URI can be registered this way once.

## Call the endpoint

This section shows requests under `2024-11-05`, to an endpoint enabled with
`protocol_versions: '2024-11-05'` (`mcp_protocol_versions:` on `Otto.new`).
For `2026-07-28`, the default, see
[Serve MCP 2026-07-28](#serve-mcp-2026-07-28).

Every request must be a JSON-RPC 2.0 `POST` with
`Content-Type: application/json`. A request needs `jsonrpc`, `id`, and
`method`; `params`, when present, must be an object, and so must
`arguments` in a `tools/call`. A member given as `null` or `false` is
present and is refused. An omitted `arguments` is an empty object. The body
must be UTF-8, and a number in it must be finite: `1e400`, which Ruby's JSON
parser reads as `Infinity`, is refused as invalid JSON.

Pass a configured token in either header. `Authorization` is checked first.

```text
Authorization: Bearer <token>
X-MCP-Token: <token>
```

Initialize the connection:

```sh
curl -sS -X POST http://localhost:9292/_mcp \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer s3cret' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
```

Replace `s3cret` in these requests with a configured token. A successful
response has the same `id` and a `result` containing the protocol version,
supported capabilities, and server information.

After registering the preceding routes, list the available resources and tools:

```sh
curl -sS -X POST http://localhost:9292/_mcp \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer s3cret' \
  -d '{"jsonrpc":"2.0","id":2,"method":"resources/list","params":{}}'

curl -sS -X POST http://localhost:9292/_mcp \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer s3cret' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}'
```

Read the `users` resource or call the `create_user` tool:

```sh
curl -sS -X POST http://localhost:9292/_mcp \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer s3cret' \
  -d '{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"users"}}'

curl -sS -X POST http://localhost:9292/_mcp \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer s3cret' \
  -d '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"create_user","arguments":{"name":"Ada"}}}'
```

## Authentication

An endpoint authenticates in one of two ways: with static tokens
(`auth_tokens:`), described here, or with an
[authenticator](#authenticate-callers-with-an-authenticator). Setting both
raises `ArgumentError`.

`auth_tokens:` accepts a string or an array of strings. The endpoint accepts a
request when the token matches any configured token. Missing, malformed, or
unknown credentials return HTTP `401`. The body has not been read, so the
request's `id` is unknown, and the body of the `401` follows the
[ids rule](#ids-before-the-body-is-read). A request answered under
`2026-07-28` gets this body:

```json
{"jsonrpc":"2.0","error":{"code":401,"message":"Unauthorized","data":"Valid token required"}}
```

A request answered under `2024-11-05` gets the `401` with an empty body.

Once the token is checked, Otto removes the `Authorization` and `X-MCP-Token`
headers from the request's env, whatever the outcome, so handlers, error
handlers and request completion hooks do not see a token.

Supplying `nil`, a blank string, or an otherwise empty token value raises
`ArgumentError`. An explicit empty array means no token authentication is
mounted, so do not use it as a way to disable access.

A static token identifies no one. Anyone with a token can list, read and
call everything, and a tool or resource cannot require scopes on such an
endpoint: registering one raises `ArgumentError`, because no caller could ever
satisfy it.

For a deliberate localhost-only endpoint, omit `auth_tokens:` and acknowledge
that choice explicitly:

```ruby
otto.enable_mcp!(allow_unauthenticated: true)
```

This option only suppresses Otto's unauthenticated-endpoint warning; it does
not add or remove authentication. An open endpoint lets any caller list and
invoke every registered MCP resource and tool.

### Authenticate callers with an authenticator

An authenticator tells Otto who is calling. It is any object that responds to
`call(token, env)`. Otto reads the bearer token from the request and passes it
in. The authenticator verifies the token and returns an
`Otto::MCP::Auth::Context` for a token it accepts, or `nil` for one it rejects.

```ruby
verifier = lambda do |token, _env|
  verified = AccessTokens.verify(token) # your code: signature, expiry, issuer, revocation
  next nil unless verified

  Otto::MCP::Auth::Context.new(
    subject: verified['sub'],        # required: who the token was issued for
    client_id: verified['client_id'],
    tenant: verified['org'],
    scopes: verified['scope'],       # 'a b', or an Array
    audience: verified['aud'],       # every resource the token was issued for
    issuer: verified['iss'],         # one of authorization_servers, when that is set
  )
end

otto.enable_mcp!(authenticator: verifier)
```

How Otto treats the request and the authenticator's answer:

- Otto takes the token from `Authorization: Bearer <token>` and from nowhere
  else. It does not read `X-MCP-Token` or a query parameter. The scheme is
  matched without regard to case. A header that is missing, uses another
  scheme, is malformed, or has a token longer than 4096 bytes is refused
  without calling the authenticator.
- A returned `Context` is stored in `env['otto.mcp.auth']`. Any value already
  under that key is removed first. The protocol handler uses a context only
  when its own authenticator produced it on this request, so a context cannot
  arrive from an outer application, from another endpoint, or on a request
  that did not pass the authentication middleware. An endpoint with no
  authenticator discards the key.
- A return value other than a `Context`, `nil` or `false` raises `TypeError`.
  When the authenticator raises, Otto raises `Otto::MCP::AuthenticatorError`
  in its place. Both are answered with `500`: an outage in the token store is
  never reported as a refusal or as a success.
- `Otto::MCP::AuthenticatorError` has the class and backtrace of the original
  exception and not its message. An authenticator works with the token, and
  its exceptions can quote it, so the message is kept out of the log. It has
  no `cause`, so an error reporter that follows causes does not find the
  message there either. Register an error handler for
  `Otto::MCP::AuthenticatorError` to map such failures to another status.
- Once the authenticator has answered or raised, Otto removes the
  `Authorization` and `X-MCP-Token` headers from the request's env. Tool and
  resource handlers, error handlers and request completion hooks see no
  token. Put anything a handler needs from the token in the `Context`.
- `issuer:` is required when `authorization_servers:` is set: see
  [tokens issued for this endpoint](#tokens-issued-for-this-endpoint).
  Otherwise give it when the endpoint accepts tokens from more than one
  authorization server: two servers can issue the same `subject`, and the
  issuer is part of what Otto binds a `requestState` to.
- A refused request gets `401` and a `WWW-Authenticate: Bearer` challenge. The
  challenge has `error="invalid_token"` when the request sent a Bearer
  credential, names `scopes_supported` when that option is set, and names the
  metadata document when `resource_uri` is set. No part of the request is
  echoed in it. The body follows the
  [ids rule](#ids-before-the-body-is-read): the JSON-RPC code `401` with no
  `id` under `2026-07-28`, and empty under `2024-11-05`.
- Otto does not log or store the token.
- The `Context` keeps frozen copies of the values it is given. In `claims:`,
  every Hash, Array and String is copied and frozen at every depth, and other
  values are kept as they are. The authenticator's own Hash and Strings are
  not frozen.
- `#inspect` of the auth object in `otto.security_config.mcp_auth`, of the MCP
  server and of `otto.option` shows the authenticator as `[REDACTED]`, since
  its own `#inspect` can print the key it verifies with. The same goes for a
  `rate_limit_counter:` and an `audit:` callable, and for the key the caller
  limits derive from `request_state_secret:`.

An authenticator passed to `Otto.new` as `mcp_authenticator:` is frozen with
the rest of the options at the first request, as authentication strategies
are. Give it no state that it changes afterwards, or pass it to `enable_mcp!`.

### Require scopes for a tool or resource

`scopes:` on `register_mcp_tool` or `register_mcp_resource` lists the scopes a
caller must have. Each is an OAuth scope token.

```ruby
otto.register_mcp_tool('delete_user',
  description: 'Delete a user account.',
  input_schema: { type: 'object', properties: { id: { type: 'integer' } }, required: ['id'] },
  scopes: ['users:write'],
) { |arguments, env| Users.delete(arguments.fetch('id'), by: env['otto.mcp.auth'].subject) }
```

- `tools/list` and `resources/list` return only what the caller's scopes
  cover.
- `tools/call` and `resources/read` check the scopes again, whatever the lists
  returned, so naming a tool that was left out of the list does not reach its
  handler. The check is made where the handler is invoked, for both protocol
  revisions.
- A caller who lacks a scope gets `403` with
  `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."` naming
  every scope the tool requires, and the JSON-RPC error `403` (`Forbidden`)
  with the same list in `data.requiredScopes`. Otto logs the refusal with the
  tool name and the client ID.
- A tool or resource with no scopes is available to every caller the endpoint
  admits.

Scopes say which callers may use a tool at all. Whether this caller may act on
this object is for the handler to decide, as in Otto's
[two-layer authorization](authentication.md): read the caller from
`env['otto.mcp.auth']` and check ownership before acting.

A handler that raises `Otto::Security::AuthorizationError`, or any other
`Otto::ForbiddenError`, gets the body the same error gets from a route: the
Hash the block registered with `register_error_handler` returns, or
`{ "error": "AuthorizationError", "message": "..." }`. Invalid UTF-8 in it is
replaced with U+FFFD.

- **Tool.** `200` and a tool result with `isError: true` whose text is the
  body as JSON, so the model reads the refusal, as it reads an
  `Otto::MCP::ToolError`.
- **Resource.** `403` and a JSON-RPC error with the code `403`
  (`Forbidden`) and the body in `data`. If the application registered the
  error as `404` to hide another tenant's objects, the read is answered as a
  read of a resource that is not registered.
- **Log.** A line at the registered level, `warn` by default, with the tool
  or resource, the client ID and the error's `to_log_data` under `refusal`.
- **Audit.** The [audit](#audit-log) outcome is `forbidden`.

A status the application registered is never copied to the MCP response.
Under MCP a status has a meaning of its own: `404` with `-32601` says the
method is unknown. There is no `WWW-Authenticate` challenge, since no scope
would help.

```ruby
otto.register_mcp_tool('delete_post', description: 'Delete a post.', input_schema: schema) do |arguments, env|
  post = Post.find(arguments.fetch('id'))
  unless post.owner == env['otto.mcp.auth'].subject
    raise Otto::Security::AuthorizationError.new("Cannot delete another user's post", resource: 'Post', action: 'delete')
  end

  post.destroy
end
```

### Scope hierarchies

The specification says: "Servers **MUST** account for scope hierarchies,
where a broader scope implies narrower ones, when deciding whether a token is
sufficient for an operation."
([`2026-07-28/basic/authorization/index.mdx`](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/docs/specification/2026-07-28/basic/authorization/index.mdx),
lines 424 and 425). Otto compares scopes as exact strings, and `implied_scopes:`
says which broader scope implies which narrower ones:

```ruby
otto.enable_mcp!(
  authenticator: verifier,
  implied_scopes: { 'files' => %w[files:read files:write], 'files:write' => 'files:delete' },
)
```

- A token with `files` is granted `files:read`, `files:write` and
  `files:delete`. Implication is followed through every step, and a cycle
  ends.
- A token with `files:read` is granted nothing broader.
- The `Context` in `env['otto.mcp.auth']` has the granted scopes and the scopes
  they imply, so a handler checks the same scopes Otto checks. When a scope
  implies another, Otto builds the context again in the class the
  authenticator returned, from the members of `Context` with the wider
  scopes, so state a subclass derives from the scopes is derived again. A
  subclass whose `#initialize` needs keywords of its own gets a copy
  instead, with its instance variables and the wider scopes; state it
  derived from the scopes is then the old state, so derive that in a method.
- Each key and value is an OAuth scope token. Anything else, or a Hash that is
  empty, raises `ArgumentError` at boot.

### Tokens issued for this endpoint

The specification's
[token handling section](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/docs/specification/2026-07-28/basic/authorization/index.mdx)
says: "MCP servers **MUST** validate that access tokens were issued
specifically for them as the intended audience".

When `resource_uri:` is set, Otto refuses any `Context` whose `audience` does
not include that URI, compared as an exact string, and logs
`MCP token not issued for this endpoint`. The authenticator must therefore
report the audience it verified. A token your authorization server issued for
another API is refused even though the authenticator accepted it.

When `authorization_servers:` is set, Otto also refuses any `Context` whose
`issuer` is missing or is not one of those URLs, compared as exact strings,
and logs `MCP token not issued by an authorization server of this endpoint`.
The authenticator may trust more issuers than the endpoint publishes, and a
token from one of the others is refused. Without `authorization_servers:`,
the issuer is not compared.

Otto does not verify tokens. It compares the audience and issuer the
authenticator reports. Signature, expiry, issuer and revocation are the
authenticator's work, and Otto calls it on every request, so a revoked token
stops working as soon as the authenticator says so.

### Protected resource metadata

With `resource_uri:` and `authorization_servers:` set, Otto builds the OAuth
protected resource metadata document (RFC 9728) that tells a client which
authorization servers issue tokens for the endpoint:

```json
{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://auth.example.com"],"scopes_supported":["handoff:read"],"bearer_methods_supported":["header"]}
```

A `401` or `403` challenge names the document's URL, which is the well-known
path inserted before the path of `resource_uri`:
`https://mcp.example.com/.well-known/oauth-protected-resource/mcp`.

Otto's rules for these URLs, checked at boot on every endpoint:

- `resource_uri:`, and each `authorization_servers:` entry, must be an
  absolute https URI with a host and no fragment.
- An `authorization_servers:` entry, which is the issuer a token names, has
  no query either. `resource_uri:` may have one.
- An endpoint that is not hosted also accepts http for the hosts
  `localhost`, `127.0.0.1` and `[::1]`, for development. A hosted endpoint
  accepts https only.
- The error names the option, or the entry by its index, and does not print
  the URL.

Otto serves the document, without authentication, at the path of that URL:
`/.well-known/oauth-protected-resource` followed by the path of
`resource_uri`, whatever the endpoint path is. A client finds it there when
the application is mounted at the root of the origin in `resource_uri`. The
path is matched exactly, never as a route pattern. An application mounted
under a path prefix cannot serve a path at the root. Serve the document from
the application that owns the root, using
`otto.mcp_server.protected_resource_metadata`, which returns it as a frozen
Hash.

## Serve MCP 2026-07-28

An endpoint serves `2026-07-28` unless `protocol_versions` selects other
revisions. `2024-11-05` is served only when that option names it:

```ruby
otto.enable_mcp!(authenticator: verifier) # 2026-07-28

# or both, while clients migrate
otto.enable_mcp!(protocol_versions: %w[2026-07-28 2024-11-05], auth_tokens: [ENV.fetch('MCP_TOKEN')])

# or 2024-11-05 alone
otto.enable_mcp!(protocol_versions: '2024-11-05', auth_tokens: [ENV.fetch('MCP_TOKEN')])
```

Under `2026-07-28` there is no `initialize` request and no session. Every
request states its protocol version and the client's capabilities in
`params._meta`, and repeats the version, the method, and the tool name or
resource URI in HTTP headers:

```sh
curl -sS -X POST http://localhost:9292/_mcp \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <access-token>' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/call' \
  -H 'Mcp-Name: create_user' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
        "name":"create_user","arguments":{"name":"Ada"},
        "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",
                 "io.modelcontextprotocol/clientCapabilities":{}}}}'
```

What Otto does for a request under this revision:

- **Methods.** `server/discover`, `tools/list`, `tools/call`, `resources/list`
  and `resources/read`. Any other method, including `initialize`, gets `404`
  and `-32601`.
- **Metadata.** A request without the `MCP-Protocol-Version` header gets
  `400` and `-32020`. A header that names a version the endpoint does not
  serve gets `400` and `-32022`, with the versions it does serve in
  `data.supported`, whatever metadata the request lacks. With
  `enable_validation`, the default, an envelope that fails validation, such
  as one with no `id` or with `params: null`, gets `400` and `-32600` before
  the version is read. On an endpoint that also serves `2024-11-05`, a
  request whose header and `_meta` both name `2024-11-05` gets `-32022` with
  only `2026-07-28` in `data.supported`, since that revision has no
  per-request metadata. After that, an
  `Mcp-Method` or `Mcp-Name` header that is missing or differs from the body,
  or a header version that differs from the version in `_meta`, gets `400`
  and `-32020`, and a `_meta` that lacks the version or the client
  capabilities gets `400` and `-32602`. `Mcp-Name` is compared as bytes, and
  its Base64 form must be the canonical encoding. An `Mcp-Name` with a byte
  other than visible ASCII, space or tab gets `400` and `-32020`: a client
  sends such a name in the Base64 form.
- **Ids.** An error returns the request's `id` when the body has been read
  and the `id` is a String or an Integer. Otherwise it has no `id` member,
  since that revision has no null id. On an endpoint that also serves
  `2024-11-05`, which revision a request is served under is decided per
  request, for an error sent before the body is read and for one sent after
  it, as [ids before the body is read](#ids-before-the-body-is-read)
  describes.
- **Results.** Every result has `resultType` and names the server in
  `_meta`. Set the name and version with `server_info:`. `server/discover`
  also returns `instructions:` when that option is set.
- **Caching hints.** `server/discover` and the two lists return `ttlMs`
  (`cache_ttl_ms:`, default `0`) and `cacheScope`. The scope is `private`
  when any tool or resource requires a scope, since the list then depends on
  the caller. `resources/read` always returns `ttlMs: 0` and
  `cacheScope: "private"`.
- **Errors.** An unknown tool or an unknown resource is `400` and `-32602`.
  Under `2024-11-05` an unknown tool is the same, and an unknown resource is
  `404` and `-32002`. A handler failure is `-32603` with the `error_id` of the
  log entry in `data.error_id`.
- **GET and DELETE** on the endpoint get `405` with `Allow: POST`. The
  request has no body, so the `405` follows the
  [ids rule](#ids-before-the-body-is-read).
- **Origin.** A request with an `Origin` header gets `403` unless the origin
  is listed in `allowed_origins:`. Every endpoint checks it, whichever
  revisions it serves. See below.

On an endpoint that serves both revisions, a request whose `_meta` states a
protocol version is served under `2026-07-28`, and its headers must agree
with it. Without that, the `MCP-Protocol-Version` header decides: any version
other than `2024-11-05` selects `2026-07-28`. A request that declares
nothing, which is how a `2024-11-05` client sends every request, is served
under `2024-11-05`.

### Ids before the body is read

The Origin `403`, the body limit `413`, both `401`s, the `429` of the limits
per IP address, the `429` and `503` of the caller request limits, the `405`
to `GET` and `DELETE`, and the protocol handler's `400` and `-32600` for a
content type other than JSON are sent before Otto reads the body, so the
request's `id` is unknown. Otto answers each request under the revision the
request would be served under, by the rule that routes it: on an endpoint
that serves both revisions, a request whose `MCP-Protocol-Version` header
names any version other than `2024-11-05` is a `2026-07-28` request, and a
request with no header, or one that names `2024-11-05`, is a `2024-11-05`
request. Only the header is known before the body is read, so the version in
`_meta` plays no part here.

- **Under `2026-07-28`**, a JSON-RPC error with no `id` member. The
  [schema](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/schema/2026-07-28/schema.ts#L298-L302)
  declares the member of `JSONRPCErrorResponse` as `id?: RequestId`. An
  endpoint that serves only `2026-07-28` answers every request this way.
- **Under `2024-11-05`**, the HTTP status and its headers
  (`WWW-Authenticate`, `Retry-After`, `Allow`) with an empty body and no
  `content-type`. An endpoint that serves only `2024-11-05` answers every
  request this way. The
  [`2024-11-05` schema](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/schema/2024-11-05/schema.ts#L89-L91)
  declares the member of `JSONRPCError` as `id: RequestId` (line 91), and
  `RequestId` as `string | number` (line 53), so neither a null nor a
  missing `id` fits it.

The `503` returns the `id` when the body limit has already read the body and
its `id` is a String or an Integer. Once the body is read, an error whose
`id` is unknown, such as the parse error for a body that is not JSON, has no
`id` member for a request served under `2026-07-28` and a null `id` for any
other. There the version in `_meta` counts too, as it does for routing.

### Origin validation

The specification's
[transport security section](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/docs/specification/2026-07-28/basic/transports/streamable-http.mdx)
says: "Servers **MUST** validate the `Origin` header on all incoming
connections to prevent DNS rebinding attacks." and "If the `Origin` header is
present and invalid, servers **MUST** respond with HTTP 403 Forbidden."
Revision `2024-11-05` has the first requirement in its
[security warning for HTTP with SSE](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/docs/specification/2024-11-05/basic/transports.mdx):
"Servers **MUST** validate the `Origin` header on all incoming connections to
prevent DNS rebinding attacks".

Otto treats an origin as valid only when it appears in `allowed_origins:`.
Each entry is `scheme://host` with an optional port and nothing after it. The
comparison ignores case and the scheme's default port (`443` for https, `80`
for http), on both the entries and the request's `Origin`, so
`https://ui.example:443` admits the `https://ui.example` a browser sends.
Any other port must match. The default list is empty, so a browser page
cannot call the endpoint until its origin is listed. A request with no
`Origin` header, which is what a non-browser client sends, is not affected.

Otto does not compare `Origin` with the request's `Host`. A page that has
rebound its hostname to the server's address sends an `Origin` that matches
`Host`, so that comparison would admit it.

The check runs on every request to every endpoint, whichever revisions the
endpoint serves and whichever revision the request uses. An endpoint that
serves only `2024-11-05` checks `Origin` against the same empty default
list.

`allowed_origins:` decides which origins are refused. It does not make the
endpoint usable from a browser page by itself: Otto's MCP endpoint sends no
CORS response headers and does not answer preflight `OPTIONS` requests. Add
those in the application if a browser client needs them.

### Not implemented

Otto answers every request with a single JSON object. It does not implement
prompts, `subscriptions/listen`, streamed (SSE) responses, pagination cursors,
client-to-server notifications, sampling, roots, MCP logging, form-mode
elicitation or `x-mcp-header`. It declares no `listChanged` capability. A
`cursor` on a list request gets `-32602`, because Otto never issues one.

## Hosted endpoints

`hosted: true` is for an endpoint that people outside your organization
connect their own MCP clients to. It makes the application refuse to boot
unless the endpoint has everything in the table below.

```ruby
otto = Otto.new
otto.enable_mcp!(
  hosted: true,
  http_endpoint: '/mcp',
  authenticator: verifier,
  resource_uri: 'https://mcp.example.com/mcp',
  authorization_servers: ['https://auth.example.com'],
  scopes_supported: ['handoff:read'],
  allowed_origins: [],
  request_state_secret: ENV.fetch('MCP_REQUEST_STATE_SECRET'),
  server_info: { name: 'Example', version: '1.4.0' },
)
```

| Requirement | Reason |
| --- | --- |
| `authenticator:` | Every request has a verified caller. `auth_tokens:` and `allow_unauthenticated: true` are refused. |
| `resource_uri:` and `authorization_servers:` | A token must have been issued for this endpoint by one of these servers, and a client must be able to find where to get one. |
| https in `resource_uri:` and every `authorization_servers:` entry, with no user name or password | A client sends its credentials to these URLs. The error names the option, or the entry by its index, and does not print the URL. |
| `request_state_secret:` | A public endpoint usually runs as more than one process. A key generated per process would make a retry fail whenever it reached another process. |
| `2026-07-28` only | `protocol_versions` defaults to it on every endpoint. A hosted endpoint refuses a list that includes `2024-11-05`. |
| Every tool states `output_schema:` and `scopes:` | Every return value is checked against a schema the tool states, and no tool is open to every caller by omission. `scopes: []` states that any authenticated caller may use the tool. |
| Every output schema describes every member | A result cannot have a member the schema does not describe. See [closed output schemas](#closed-output-schemas). |
| Every resource states `scopes:` | As for tools. |
| No `MCP` or `TOOL` route lines | A route line has no place for schemas or scopes. Loading one raises `Otto::RouteDefinitionError`. Use `register_mcp_tool` and `register_mcp_resource`. |
| Enabled before anything is registered | `enable_mcp!(hosted: true)` raises if a tool or resource is already registered, for example from a routes file loaded with `mcp_http: false`. |
| A counter for the [caller rate limits](#limits-per-caller) | `rate_limit_counter:`, or a `Rack::Attack.cache` store. `caller_rate_limits: false` is refused. |
| A [body limit](#request-body-size) | `max_body_bytes: false` is refused. |
| Input request URLs are https, on a listed origin | A URL that is not https, or whose origin is not in `input_request_origins:`, fails the call. Without `input_request_origins:` every input request fails. An entry that is not https is refused at boot. |

`output_schema: nil` and `scopes: nil` count as not stated. `output_schema:
false` or `true`, and `scopes: false`, raise `ArgumentError` on every
endpoint: a Boolean output schema would skip the check of every result. The
registry of a hosted endpoint applies the same rules to anything handed to it
directly. An `Otto::MCP::Tool` given to `add_tool` must have been built with
`scopes:`, since `Tool.new` reads an omitted `scopes:` as `[]`.

### Closed output schemas

On a hosted endpoint, `register_mcp_tool` raises `ArgumentError` for an output
schema with a place where a conforming result could have members the schema
does not describe. The message names each such place by its JSON pointer:

```text
MCP tool get_delivery_status on a hosted endpoint must describe every member of its result in output_schema: #/properties/receipt can match an object and states neither additionalProperties nor unevaluatedProperties. A stated additionalProperties: true or items: true is accepted.
```

A place is open when it is:

- a subschema that can match an object and states neither
  `additionalProperties` nor `unevaluatedProperties`;
- a subschema that can match an array and states neither `items` nor
  `unevaluatedItems`;
- `true`, or a subschema such as `{}` or `{ format: 'date-time' }` that has no
  `type` and so can match an object or an array.

A subschema with `enum` or `const`, or with a `type` that excludes objects and
arrays, is closed. Stating `true` for one of the four keywords above is
accepted as a choice the schema makes.

Which subschemas are checked, and how:

- **Members and items.** The subschemas under `properties`,
  `patternProperties`, `additionalProperties`, `unevaluatedProperties`,
  `prefixItems`, `items`, `contains` and `unevaluatedItems` are checked on
  their own, and so are the entries of `$defs` and `definitions`.
- **The same value.** A subschema under `allOf`, `anyOf`, `oneOf`, `if`,
  `then`, `else` or `dependentSchemas` applies to the same value as its
  parent, so it need not close what the parent closes. The members it
  describes count as evaluated for an `unevaluatedProperties` or
  `unevaluatedItems` beside it, and are checked like any other member.
- **Leaving the closing to others.** A subschema with `allOf`, `anyOf`,
  `oneOf` or `$ref` need not close itself: each of its `allOf`, `anyOf` and
  `oneOf` subschemas, and the target of its `$ref`, must close what it leaves
  open. `if`, `then`, `else` and `dependentSchemas` do not do this for their
  parent, since none of them applies to every value.
- **Not checked for closing.** `not` and `propertyNames` describe no member's
  value and mark no member as evaluated, so their subschemas are checked for
  references only.

A `$ref` must be `#`, `#/$defs/<name>` or `#/definitions/<name>`, whose
targets are checked on their own. Any other `$ref` is refused, and so are
`$anchor`, `$dynamicAnchor`, `$dynamicRef`, `$recursiveRef`,
`$recursiveAnchor` and an `$id` below the root, each named by its JSON
pointer: the target of such a reference could be a subschema that is checked
only together with its parent, or not at all. A schema that declares a
`$schema` other than JSON Schema 2020-12 is refused, since its keywords can
mean something else.

Because a `$defs` entry is checked on its own, a shared base that a schema
extends with `unevaluatedProperties: false` is refused even though the schema
as a whole is closed:

```ruby
# Refused: #/$defs/base can match an object and states neither additionalProperties nor unevaluatedProperties
{ type: 'object', '$ref' => '#/$defs/base', properties: { b: { type: 'string' } },
  unevaluatedProperties: false,
  '$defs' => { base: { type: 'object', properties: { a: { type: 'string' } } } } }
```

Write the base's members inline instead, beside the ones that extend it, or
in an `allOf` entry, which is checked with its parent:

```ruby
{ type: 'object', allOf: [{ properties: { a: { type: 'string' } } }],
  properties: { b: { type: 'string' } }, unevaluatedProperties: false }
```

A closed schema still admits any string where a string is allowed. To keep a
key or a URL out of a string member, give it an `enum` or a `pattern`
anchored with `^` and `$`. A `format` is no substitute: Otto's validator
checks only the formats it knows and accepts any string for another, and a
reveal URL is a valid `uri`.

### What remains the application's work

- Verifying tokens, as described above.
- Deciding whether this caller may act on this object. Scopes do not express
  ownership.
- The page behind a URL input request, including the check that the person
  who opened it is the caller it was issued to.
- Keeping secrets and handles that grant access out of tool results. A closed
  output schema turns a handler that returns an extra member into an error
  instead of a disclosure, but a string member can still contain anything its
  schema allows. The message of an `Otto::MCP::ToolError`, and the message and
  URL of an input request, are not checked against the output schema.
- Quotas that are business rules, such as how many invitations a tenant may
  send in a day. The [caller rate limits](#limits-per-caller) count requests,
  not what they do.
- Keeping the [audit log](#audit-log) where it is needed, or passing
  `audit:` to write a record of your own.

## Ask the person for input through a page

A tool that needs something sensitive from the person at the MCP client, such
as a secret to hand off, should not take it as an argument. Arguments pass
through the client and the model. The specification's
[elicitation page](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/docs/specification/2026-07-28/client/elicitation.mdx)
says: "Servers **MUST NOT** use form mode elicitation to request sensitive
information such as passwords, API keys, access tokens, or payment
credentials".

Instead, the handler returns `Otto::MCP::InputRequired.url`. Otto answers the
call with a request for the client to open a page, and the client retries the
call when the person has responded.

```ruby
otto.register_mcp_tool('arrange_secret_delivery',
  description: 'Hand a secret to a recipient without showing it to the assistant.',
  input_schema: { type: 'object', properties: { recipient: { type: 'string' } }, required: ['recipient'] },
  output_schema: {
    type: 'object',
    properties: { operation_id: { type: 'string' }, state: { enum: %w[awaiting_input queued] } },
    required: %w[operation_id state],
    additionalProperties: false,
  },
  scopes: ['handoff:write'],
) do |arguments, env|
  call = env['otto.mcp.call']

  if call.retry?
    operation = Handoffs.find(call.state.fetch('operation_id'), owner: call.auth.subject)
    next { operation_id: operation.id, state: operation.state }
  end

  raise Otto::MCP::ToolError, 'Open your requests inbox to continue.' unless call.url_elicitation?

  operation = Handoffs.open(owner: call.auth.subject, recipient: arguments.fetch('recipient'))
  Otto::MCP::InputRequired.url('handoff',
    url: "https://example.com/handoffs/#{operation.id}",
    message: 'Enter the secret on example.com.',
    state: { 'operation_id' => operation.id },
  )
end
```

`env['otto.mcp.call']` is an `Otto::MCP::Call`:

| Member | Meaning | Source |
| --- | --- | --- |
| `auth` | The caller, as in `env['otto.mcp.auth']` | Verified by the authenticator |
| `state` | The `state:` of the input request this call retries, or `nil` | Verified by Otto |
| `retry?` | Whether `state` is present | Verified by Otto |
| `url_elicitation?` | Whether the client says it can open a URL | Sent by the client |
| `input_action(key)` | `"accept"`, `"decline"` or `"cancel"` for the request with that key | Sent by the client |
| `client_capabilities`, `client_info`, `protocol_version` | What the request declared | Sent by the client |

What Otto does with an input request:

- **It needs a verified caller with a client ID.** The specification says:
  "Servers **MUST** bind elicitation requests to the client and user
  identity". On an endpoint with no authenticator there is no identity, and
  a context without `client_id:` cannot tell one client of a person from
  another, so in both cases Otto does not send the request. The call fails
  with a JSON-RPC internal error and the log code `input_request_unbound`,
  and a `requestState` presented by such a caller gets `400` and `-32602`.
- **It needs a client that can open a URL.** When the client did not declare
  `elicitation.url` in its capabilities, Otto answers `400` and `-32021` with
  the missing capability in `data.requiredCapabilities`, and does not send the
  URL. Check `call.url_elicitation?` first to offer another route, as the
  example does.
- **It seals the state.** Otto encrypts `state:` with AES-256-GCM and sends it
  as `requestState`. The client returns it unchanged on the retry. Otto opens
  it only for the same issuer, subject, client ID and tenant, calling the
  same tool with the same arguments at the same endpoint path and resource
  URI, within `ttl:` seconds (default 900, at most 86400). Otherwise the
  retry gets `400` and `-32602`, and the handler does not run.
- **It limits the state's size.** `state:` is at most 8192 bytes of JSON.
  Keep the record in your own store and put its identifier in the state.
- **It does not make the state single-use.** A state can be presented again
  until it expires. The specification says: "Servers for which a given
  `requestState` must be consumed at most once (e.g., one-time redemptions)
  **MUST** enforce that invariant server-side." Keep that invariant in the
  operation record, as the example does by looking the operation up.

Set `request_state_secret:` to a stable value of at least 32 bytes when the
application runs as more than one process. A hosted endpoint refuses to boot
without it. Without it, each process generates its own key and refuses states
the others issued. Otto logs a warning the first time a process issues a state
under a generated key. Give each endpoint
its own secret: two endpoints with the same secret, endpoint path and
resource URI are one endpoint as far as a state is concerned.

Only a tool can ask for input. A resource handler that returns an input
request fails the read with a JSON-RPC internal error.

`call.retry?` is the way to tell a retry from a first call. `inputResponses`
alone proves nothing, because any client can send it. And the specification
says of a URL request that `"accept"` "indicates that the user has consented
to the interaction. It does not mean that the interaction is complete." Only
the application that serves the page knows whether the person finished, so
the example reads the operation's state from its own record.

The page is the application's. The specification places these requirements on
the server that issues the URL:

- "**MUST NOT** include sensitive information about the end-user, including
  credentials, personally identifiable information, etc., in the URL sent to
  the client in a URL elicitation request."
- "**MUST NOT** provide a URL which is pre-authenticated to access a protected
  resource, as the URL could be used to impersonate the user by a malicious
  client."
- "The MCP Server **MUST** verify the identity of the user who opens the URL
  before accepting information."

So the URL may locate a pending operation, and the page must still establish,
from its own browser session, that the person who opened it is the subject
the operation belongs to. A person other than the caller cannot be reached
this way: the client opens the URL for whoever is using it.

Otto checks what it can of the URL:

- `InputRequired.url` raises `ArgumentError` for a URL with a user name or
  password in it, such as `https://user:pass@example.com/`.
- With `input_request_origins:` set, a URL whose origin is not in the list is
  not sent. Each entry is `http://` or `https://`, a DNS name or an IP
  address, and an optional port, with nothing after: no user name or
  password, path, wildcard or trailing dot. Write an internationalized name
  in its `xn--` form. Any other entry raises `ArgumentError` at boot, naming
  the entry by its index. The comparison ignores case and a default port, so
  `https://example.com:443` and `https://example.com` are the same origin. An
  empty list refuses every input request.
- On a hosted endpoint, a URL that is not https is not sent, and neither is
  any URL while `input_request_origins:` is not set. The specification says
  servers "**SHOULD** use HTTPS URLs for non-development environments."

A URL that is not sent fails the call with a JSON-RPC internal error. Otto
logs the code `input_request_url_refused` and the reason, never the URL.
Whether the path or query contains personal data is for the application to
check: Otto cannot tell.

Under `2024-11-05` there is no way to ask for input in the middle of a call.
A tool that returns an input request there produces a result with
`isError: true` and the text
`This tool needs a client that supports MCP 2026-07-28.`

## Audit log

Otto writes one line at `info` level for every `tools/call` and
`resources/read`, under either revision, with the message `MCP call` and this
entry, shown as the Hash it is:

```ruby
{
  method: 'POST', path: '/mcp', ip: '203.0.113.0',
  tool: 'get_delivery_status', outcome: 'ok', duration: 1840,
  subject: 'cust_42', client_id: 'client_a', tenant: 'org_7', issuer: 'https://auth.example.com',
}
```

With a logger that takes structured data, such as SemanticLogger, the entry is
passed as data. Otherwise it is appended to the message as the Hash's
`inspect`, whose spelling depends on the Ruby version.

| Field | Meaning |
| --- | --- |
| `method`, `path`, `ip`, `country`, `user_agent` | As in Otto's other request logs. The IP is masked unless IP privacy is off. |
| `tool` or `resource` | The tool name or resource URI when the endpoint registered it, and `[unregistered]` otherwise. |
| `outcome` | What the call ended as. See below. |
| `duration` | Microseconds from the start of the call to its response. |
| `subject`, `client_id`, `tenant`, `issuer` | The verified caller, from the authenticator's context, or `nil` on an endpoint with no authenticator. |

| Outcome | Meaning |
| --- | --- |
| `ok` | The tool or resource returned a result. |
| `tool_error` | The handler raised `Otto::MCP::ToolError`. |
| `invalid_arguments` | The arguments failed the input schema. The handler did not run. |
| `input_required` | The handler asked for input. This includes a call refused because the client cannot open a URL. |
| `refused_scope` | The caller lacks a scope. The handler did not run. |
| `forbidden` | The handler raised `Otto::ForbiddenError`, such as `Otto::Security::AuthorizationError`. |
| `invalid_request` | The tool or resource is unknown, or the call's params or `requestState` were refused. No handler ran. |
| `failed` | The handler raised, its result failed the output schema, or its input request could not be sent. |

The entry never contains arguments, results, `requestState`, an input
request's URL or message, or the token itself. A tool name or resource URI
that the endpoint did not register is whatever the client sent, such as a
secret link the model was given, so it is written as `[unregistered]`, with
the outcome `invalid_request`. A request refused before the call starts has no
audit line. Lists and `server/discover` have none either. Of those refusals:

- Authentication logs a request with no `Authorization` header at info, since
  that is how a client learns where to get a token. It logs a header that is
  not a usable Bearer token, whatever its scheme, and a token it refuses, as
  warnings. Neither the token nor the header is logged.
- The `Origin` check, the [body limit](#request-body-size), a
  [caller rate limit](#limits-per-caller) and a failing counter log a
  warning.
- A request refused for its protocol version or its headers (`-32020`,
  `-32021`, `-32022`), or its envelope (`-32600`, `-32700`), is not logged.

`audit:` takes an object that responds to `call(entry)`. Otto passes it the
same entry, as a frozen Hash, after writing the line, with `[unregistered]` in
the same places. Use it to write a record of your own:

```ruby
otto.enable_mcp!(
  authenticator: verifier,
  audit: ->(entry) { AuditRecords.create!(entry.slice(:tool, :outcome, :subject, :client_id, :tenant)) },
)
```

When the callable raises, the response is unchanged and Otto logs
`MCP audit callable failed` with the exception class and not its message. Like
an authenticator, an `audit:` or `rate_limit_counter:` passed to `Otto.new` as
`mcp_audit:` or `mcp_rate_limit_counter:` is frozen with the rest of the
options at the first request. Give it no state that it changes afterwards, or
pass it to `enable_mcp!`.

## Configuration reference

`enable_mcp!` accepts the canonical option names below and the listed `mcp_`
aliases. `Otto.new` accepts both for the options down to
`allow_unauthenticated`, and only the `mcp_` spelling for the options from
`protocol_versions` down: the hash given to `Otto.new` also configures the
rest of Otto and may contain an application's own options, so a bare
`hosted:` or `instructions:` there is not read as MCP's. When `Otto.new`
enables MCP, such a bare name raises `ArgumentError` rather than being
dropped, since a dropped `authenticator:` or `hosted:` would leave the
endpoint without the authentication it asked for. Keys may be Symbols or
Strings. Providing two spellings of one option with different values raises
`ArgumentError`, and the message shows `[REDACTED]` in place of tokens,
`request_state_secret`, an authenticator, a `rate_limit_counter` and an
`audit` callable.

| Option | Alias | Default | Effect |
| --- | --- | --- | --- |
| `http_endpoint` | `mcp_endpoint` | `'/_mcp'` | Literal endpoint path: `/`-separated segments of letters, digits, `-`, `.`, `_` and `~`. Otto keeps a frozen copy. |
| `auth_tokens` | `mcp_auth_tokens` | `[]` | String or array of bearer tokens. |
| `enable_validation` | `mcp_validation` | `true` | Validates the JSON-RPC request envelope. |
| `enable_rate_limiting` | `mcp_rate_limiting` | `true` | Enables MCP rate-limit configuration. |
| `requests_per_minute` | `mcp_requests_per_minute` | `60`, or `600` when the endpoint counts [each caller](#limits-per-caller) | Per-client-IP limit for all MCP endpoint requests. |
| `tools_per_minute` | `tool_calls_per_minute`, `mcp_tool_calls_per_minute` | `20`, or `false` when the endpoint counts [each caller](#limits-per-caller) | Additional per-client-IP limit for `tools/call`. `false` turns it off. |
| `allow_unauthenticated` | `mcp_allow_unauthenticated` | `false` | Acknowledges an intentionally open endpoint. |
| `protocol_versions` | `mcp_protocol_versions` | `'2026-07-28'` | String or array of the revisions to serve. `'2024-11-05'` is served only when named; hosted refuses it. |
| `authenticator` | `mcp_authenticator` | none | Object that responds to `call(token, env)`. Otto's `#inspect` output shows it as `[REDACTED]`. |
| `hosted` | `mcp_hosted` | `false` | Requires the settings in [Hosted endpoints](#hosted-endpoints). |
| `resource_uri` | `mcp_resource_uri` | none | Canonical URI of the endpoint: https, with no fragment, or http for `localhost`, `127.0.0.1` or `[::1]` when not hosted. Needs `authenticator` and `authorization_servers`. |
| `authorization_servers` | `mcp_authorization_servers` | none | Array of authorization server URLs: https, with no query or fragment, or http for `localhost`, `127.0.0.1` or `[::1]` when not hosted. Needs `resource_uri`. A token's issuer must be one of them. |
| `scopes_supported` | `mcp_scopes_supported` | none | Scopes named in the `401` challenge and the metadata document. Needs `authenticator`. |
| `implied_scopes` | `mcp_implied_scopes` | none | Hash of a scope to the scopes it implies. See [Scope hierarchies](#scope-hierarchies). Needs `authenticator`. |
| `allowed_origins` | `mcp_allowed_origins` | `[]` | Array of origins a browser may call from, compared without case or a default port. Every endpoint answers `403` to a request whose `Origin` is not listed; a request without `Origin` passes. |
| `request_state_secret` | `mcp_request_state_secret` | generated per process | String of at least 32 bytes. Required when hosted. |
| `server_info` | `mcp_server_info` | Otto's name and version | Hash with `name` and `version`, and optionally `title`. |
| `instructions` | `mcp_instructions` | none | Guidance for the model, returned by `server/discover`. |
| `cache_ttl_ms` | `mcp_cache_ttl_ms` | `0` | `ttlMs` of `server/discover` and list results. |
| `caller_rate_limits` | `mcp_caller_rate_limits` | `{ requests_per_minute: 120, tool_calls_per_minute: 20 }` with an authenticator | Limits per verified caller, and optionally per tenant. `false` turns them off; hosted refuses it. See [Limits per caller](#limits-per-caller). |
| `rate_limit_counter` | `mcp_rate_limit_counter` | the store of `Rack::Attack.cache` when it has one | Object that responds to `call(key, period_seconds)` and returns the new count. A failure refuses the request with `503`. Needs `authenticator`. Otto's `#inspect` output shows it as `[REDACTED]`. |
| `refused_tokens_per_minute` | `mcp_refused_tokens_per_minute` | `30` | Tokens an IP address may have refused in a minute before its requests with a credential get `429` for 60 seconds without reaching the authenticator. `false` turns it off. Counts in the store of `Rack::Attack.cache`, and only with `enable_rate_limiting`. See [Rate limiting and validation](#rate-limiting-and-validation). |
| `max_body_bytes` | `mcp_max_body_bytes` | `1048576` | Largest request body read. `false` turns the limit off; hosted refuses it. |
| `audit` | `mcp_audit` | none | Object that responds to `call(entry)`, given each [audit](#audit-log) entry. Otto's `#inspect` output shows it as `[REDACTED]`. |
| `input_request_origins` | `mcp_input_request_origins` | none | Array of `http://` or `https://` origins, a host and an optional port, that an input request URL may point to. `[]` admits none. Needed on a hosted endpoint that sends input requests. |

Limits must be positive integers. Endpoint paths must be strings beginning with
`/`; tokens must be non-blank strings; and all flags must be exactly `true` or
`false`. Invalid values fail at boot with `ArgumentError`. So does a `nil` for
any option from `protocol_versions` down: omit the option to leave it unset.

`mcp_enabled`, `mcp_http`, and `mcp_stdio` are constructor-only gating options:

| Constructor option | Effect |
| --- | --- |
| `mcp_enabled: true` | Creates the MCP server and enables its HTTP endpoint. |
| `mcp_http: false` | Does not register the HTTP endpoint or its middleware. It is useful only with another MCP gate such as `mcp_enabled: true`. |
| `mcp_stdio: true` | Creates the MCP server, but Otto does not provide an stdio transport. Because HTTP is enabled by default, also set `mcp_http: false` to avoid enabling HTTP. |

`enable_mcp!` always enables HTTP and rejects these gating options. It is strict:
unknown keys, including common near-misses such as `auth_token:`, raise
`ArgumentError`. The `Otto.new` constructor ignores unknown non-MCP options but
rejects unknown `mcp_`-prefixed options.

## Rate limiting and validation

Rate limits count in fixed 60-second periods. `tools_per_minute` is additional
to `requests_per_minute`, not a replacement.

The limits per IP address count every request before the caller is known. A
hosted MCP client usually reaches the endpoint from a few shared addresses, so
every caller behind one address shares them, and one caller can use up the
others'. An endpoint that counts [each caller](#limits-per-caller), which
needs an authenticator and a counter, therefore defaults to `600` requests a
minute per address, five times the default request limit per caller, and to
`tools_per_minute: false`: tool calls are counted per caller and tenant only.
An endpoint that cannot count callers keeps `60` and `20`, so its tool calls
are always limited. Set `requests_per_minute` to what the busiest address
needs, or set `enable_rate_limiting: false` and limit addresses in front of
Otto.

A limit that high would let one address make the authenticator verify `600`
made-up tokens a minute, which is costly when it introspects each one. So an
address whose tokens the authenticator refused, or raised on,
`refused_tokens_per_minute` times in a minute, `30` by default, gets `429`
with `Retry-After: 60` for its next requests that present a credential, for
60 seconds, and the authenticator does not run for them. A credential the
authenticator accepted in the last five minutes still passes, so a caller
whose token works is not held off by a neighbour's bad ones. A request
without a credential is not counted or refused. The count is kept with
`Rack::Attack::Fail2Ban` in the store of `Rack::Attack.cache`, which holds
only digests of addresses and accepted credentials; without a store, or when
the store cannot be reached, the requests go to the authenticator. Each full
address is counted apart, by the hash IP privacy computes before masking,
so callers in one masked range do not share the count. Callers of a hosted
client behind one address do: a new or refreshed token from that address
waits out a ban one of them caused. Raise the limit, or set it to `false`,
where that matters more than the authenticator's cost.

A `POST` with `Content-Type: application/json` to an MCP endpoint's path is
left out of Otto's general throttle of 100 requests a minute per address,
whatever the path, so the MCP limits are the ones that apply to it. Every MCP
message is such a request. The general throttle still counts other methods,
other content types and the application's other paths. Rack::Attack
throttles are process-wide and know only the path, so the exemption also
applies to a JSON `POST` to that path served by another application in the
same process.

The guards run in this order:

1. Rate limiting per IP address, in `Rack::Attack`
2. Origin validation
3. The [body limit](#request-body-size)
4. The limit on refused tokens per IP address, then authentication
5. The request [limits per caller](#limits-per-caller)
6. JSON-schema validation
7. The tool call limits per caller, once the body names `tools/call`

Otto pins the Origin check and the body limit outside any middleware the
application adds, whether before or after enabling MCP, so a body is never
read past the limit, even by `enable_request_validation!`.

Therefore, a malformed request without a valid token receives `401` instead of
a validation response. Set either feature to `false` only when you accept the
resulting exposure.

### Limits per caller

The limits per IP address cannot tell callers apart when many of them reach
the endpoint from a few addresses, and they do not apply to a caller that
changes address. An endpoint with an authenticator therefore also counts each
verified caller. The specification lists "Rate limit tool invocations" among
what servers **MUST** do in the
[tool security considerations](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/docs/specification/2026-07-28/server/tools.mdx).

```ruby
otto.enable_mcp!(
  authenticator: verifier,
  caller_rate_limits: { requests_per_minute: 120, tool_calls_per_minute: 20, tenant_tool_calls_per_minute: 200 },
  rate_limit_counter: ->(key, period) { RateCounter.increment(key, expires_in: period) },
)
```

| Limit | Counts |
| --- | --- |
| `requests_per_minute` | Every request of one caller. Default `120`. |
| `tool_calls_per_minute` | The `tools/call` requests of one caller. Default `20`. |
| `tenant_requests_per_minute` | Every request of the callers that share a tenant. Unset by default. |
| `tenant_tool_calls_per_minute` | The `tools/call` requests of the callers that share a tenant. Unset by default. |

- **The caller is the authenticator's.** A caller is the issuer, subject and
  tenant of its `Otto::MCP::Auth::Context`, and a tenant is the issuer and
  tenant. The client ID is left out: a client can choose its own, for example
  by publishing a client ID metadata document, and one person with several
  client IDs is one caller. The address, the headers and `clientInfo` do not
  change which count a request goes to either. A caller whose context has no
  tenant is not counted under a tenant.
- **When.** The request limits are charged once a request has passed
  authentication, before its body is read, so a request with the wrong content
  type, a body that is not JSON or not UTF-8, a number that is not finite, or
  an envelope that fails validation is counted too. The tool call limits are
  charged once the body names `tools/call`, under either revision. A request
  the authenticator refused is not counted.
- **Refusal.** A request over a limit gets `429` with a `Retry-After` header
  and the JSON-RPC error code `429`, with `retry_after`, `limit` and `period`
  in `data`. A refusal by a request limit is sent before the body is read and
  follows the [ids rule](#ids-before-the-body-is-read): no `id` under
  `2026-07-28`, and an empty body under `2024-11-05`. One by a tool call
  limit returns the request's `id`. Otto logs
  `MCP call refused: caller rate limit` with the limit's name and the client
  ID. No handler runs.
- **Periods.** Each limit counts in fixed 60-second periods that start at
  multiples of 60 seconds since the epoch, as `Rack::Attack` counts, and
  `Retry-After` is the time left in the current one.
- **Keys.** Each key names the endpoint path and the limit, and ends with an
  HMAC-SHA-256 of the caller or tenant under a key derived from
  `request_state_secret:`, so the store never contains a subject or tenant
  name and cannot be searched for one. Without `request_state_secret:` the
  digest is a plain SHA-256: a pseudonym that anyone who can read the store
  and guess identifiers can reverse. A hosted endpoint always has the secret.
- **A limit is applied in every process only when the count is shared.**
  `rate_limit_counter:` takes an object that responds to
  `call(key, period_seconds)`, increments the count for that key in the
  current period, and returns the new count as an Integer, in one operation
  of a store every process reads. Otto never reads a count apart from
  incrementing it. Without `rate_limit_counter:`, Otto calls the `increment`
  of `Rack::Attack.cache.store` itself, in the keys and periods
  `Rack::Attack` uses, when `Rack::Attack` is loaded and its cache has a
  store, or will have one from Otto's rate limiting `cache_store:`. The
  store's `increment` must create a missing key and return the new count.
- **A counter that fails refuses the request.** When the counter raises, or
  returns anything but an Integer, the request gets `503` with
  `Retry-After: 10` and the JSON-RPC error code `503`
  (`Service Unavailable`), with the request's `id` when the body has been
  read. Otherwise it follows the [ids rule](#ids-before-the-body-is-read).
  Otto logs `MCP rate limit counter failed` with the exception class and not
  its message, which can name the store's address. No handler runs, on any
  endpoint. `Rack::Attack.cache.count` is not used because it counts
  `1` when the store's `increment` answers `nil`, which the Redis and Dalli
  proxies of rack-attack 6.8.0 do when the store cannot be reached, and the
  limits would then stop applying without a sign.
- **Without a counter.** Outside the hosted profile, an endpoint with an
  authenticator and no counter logs a warning at boot and does not limit
  callers. A hosted endpoint without one does not boot.
- **Off.** `caller_rate_limits: false` turns the limits off without the
  warning. A hosted endpoint refuses it. An endpoint with static tokens or
  without authentication has no verified caller and no limits per caller.

The limits count requests, not what they do. A tenant's quota of invitations
or deliveries is a business rule for the application.

### Request body size

`max_body_bytes:` is the largest request body the endpoint reads, by default
1 MiB (`1048576`). A request whose `Content-Length` is larger gets `413` before
its body is read. A request with no `Content-Length`, such as a chunked one,
is read up to one byte past the limit and gets `413` when there is more. The
check runs before authentication, so a caller without a token cannot make the
endpoint read more either. The `413` has the JSON-RPC error code `413`
(`Content Too Large`) and no `id`, or an empty body, by the
[ids rule](#ids-before-the-body-is-read), and Otto logs
`MCP request body too large`.

The `tools/call` throttle in `Rack::Attack` runs before Otto. It reads at most
one byte past the limit to find the method, and does not parse or count a
longer body. The body is read once, by whichever of the two comes first, and
put back as a rewindable buffer for everything after it, since Rack 3 does
not require `rack.input` to rewind. A body the throttle found too long is refused
with `413` by the body limit.

`max_body_bytes: false` turns the limit off. A hosted endpoint refuses it. A
limit at the proxy in front of the application still saves the connection
and the transfer.

An invalid-arguments result names each violation without its value, and each
is cut to 256 characters, since a violation can name a property the caller
chose.

MCP guards match the configured endpoint exactly, using Otto's normalized path.
A sibling such as `/admin` beside an endpoint at `/a` is not challenged,
validated, or counted. A configured trailing slash is accepted with or without
the trailing slash.

When Otto is mounted under a Rack path prefix, mount `Rack::Attack` inside the
same `map` block so it receives the same `PATH_INFO` that Otto routes:

```ruby
# config.ru
map '/api' do
  use Rack::Attack
  run otto # An endpoint at /_mcp is reached at POST /api/_mcp.
end
```

`Rack::Attack` configuration is process-global. Separate Otto applications in
the same process get independent MCP counters when their endpoint paths differ.
Applications that share the same endpoint path also share its throttle
configuration and counters; use distinct endpoint paths when isolation matters.
Tools, resources, authenticators and tokens are never shared: each request is
dispatched to the MCP server of the Otto application that routed it.

If general Otto rate limiting is also enabled, its `Rack::Attack` responder
replaces MCP's JSON-RPC-specific `429` response. Do not rely on the MCP error
body in that combined configuration.

## Errors and limits

Responses that are the same under both revisions are below. The `401`s, the
Origin `403`, the `413`, the `429` of the limits per IP address, the `429`
and `503` of the caller request limits, and the `400` for a content type
other than JSON are sent before the body is read, and under `2024-11-05`
they have an empty body, so only their HTTP status applies there (see
[ids before the body is read](#ids-before-the-body-is-read)).

| Situation | HTTP status and JSON-RPC code |
| --- | --- |
| Missing or invalid static token | `401`, `401` (`Unauthorized`) |
| Missing or invalid token, with an authenticator | `401`, `401` (`Unauthorized`), and a `WWW-Authenticate` challenge |
| Caller lacks a scope the tool or resource requires | `403`, `403` (`Forbidden`), and an `insufficient_scope` challenge |
| `Origin` not allowed | `403`, `403` (`Forbidden`) |
| Invalid JSON, a body that is not UTF-8 or has a number that is not finite, an invalid request envelope, HTTP method, or content type | `400`, `-32700` or `-32600` |
| A request `id` that is not a String or an Integer, `null` included | `400`, `-32600`; the `id` is not returned |
| Invalid method parameters | `400`, `-32602` |
| Unknown tool | `400`, `-32602` |
| `params` that is not an object, `null` included | `400`, `-32600` with `enable_validation`, otherwise `-32602` |
| `arguments` of a `tools/call` that is not an object, `null` and `false` included | `400`, `-32602`; the handler does not run |
| The authenticator raises | `500`, from Otto's error handling, as `Otto::MCP::AuthenticatorError` |
| `Otto::MCP::ToolError` | `200`, a tool result with `isError: true` |
| Tool handler raises `Otto::ForbiddenError`, such as `Otto::Security::AuthorizationError` | `200`, a tool result with `isError: true` whose text is the route's body |
| Resource handler raises `Otto::ForbiddenError` | `403`, `403` (`Forbidden`), the route's body in `data`, and no challenge; the answer to an unregistered resource if the application registered the error as `404` |
| Resource or tool handler raises, or a result fails its output schema | `500`, `-32603`; details are logged, not returned to the client |
| Input request URL not sent | `500`, `-32603`; the reason is logged, the URL is not |
| Request body larger than `max_body_bytes` | `413`, `413` (`Content Too Large`) |
| Too many refused tokens from one IP address | `429`, `429`, and `Retry-After: 60` |
| MCP rate limit per IP address exceeded | `429`, `429` unless general Otto rate limiting overrides the response body |
| Caller rate limit exceeded | `429`, `429`, and a `Retry-After` header |
| The caller rate limit counter fails | `503`, `503` (`Service Unavailable`), and `Retry-After: 10` |

Responses that differ:

| Situation | `2024-11-05` | `2026-07-28` |
| --- | --- | --- |
| Unknown protocol method | `400`, `-32601` | `404`, `-32601` |
| Unknown resource | `404`, `-32002` | `400`, `-32602` |
| Header missing or different from the body | not checked | `400`, `-32020` |
| Client lacks a capability the call needs | not applicable | `400`, `-32021` |
| Protocol version not served | not checked | `400`, `-32022` |
| `requestState` not issued for this caller and call | not applicable | `400`, `-32602` |
| `GET` or `DELETE`, on an endpoint that serves the revision | `404` | `405` |
| Arguments that fail a declared tool's input schema | `400`, `-32602`, the violations in `data` | `200`, a tool result with `isError: true` |

The codes for an unknown tool and an unknown resource are the ones each
revision gives in its `server/tools.mdx` and `server/resources.mdx` pages.

The JSON-RPC codes `401`, `403`, `413`, `429` and `503` are Otto's own. They mirror the HTTP status
and are outside the range JSON-RPC reserves, which is where the
[specification's error code policy](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/docs/specification/2026-07-28/basic/index.mdx)
asks for new codes: "New error codes for purposes not defined by this
specification **SHOULD** be allocated outside the JSON-RPC reserved range
(`-32768` to `-32000`)". A client acts on the HTTP status and the
`WWW-Authenticate` header. The static-token `401` and the `429` of the limits
per IP address use these codes too, whenever they have a body.

Otto provides HTTP transport only. It does not implement an stdio transport.
See [Not implemented](#not-implemented) for the parts of `2026-07-28` it
leaves out.

## Specification sources

Statements in this guide about what MCP requires quote revision `2026-07-28`
of the specification as published in the
[modelcontextprotocol repository](https://github.com/modelcontextprotocol/modelcontextprotocol/tree/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/docs/specification/2026-07-28)
at commit `bd5bc16`. The quotations from revision `2024-11-05`, in
[Origin validation](#origin-validation),
[ids before the body is read](#ids-before-the-body-is-read) and the checks of
a declared tool's arguments, come from the same commit. The specification names its
[TypeScript schema](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/bd5bc16fb0b4eee9e0a1994ffaa1d67f213865ac/schema/2026-07-28/schema.ts)
as the source of truth for protocol messages. Everything else in this guide
describes what Otto does.
