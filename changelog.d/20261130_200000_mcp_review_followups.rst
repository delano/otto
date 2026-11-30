Added
-----

- ``refused_tokens_per_minute:`` limits the tokens an IP address may have
  refused, ``30`` a minute by default. Once an address reaches it, its
  requests that present a credential get ``429`` and ``Retry-After: 60`` for
  60 seconds without reaching the authenticator, so a flood of made-up tokens
  within the limit of ``600`` requests a minute per address cannot make an
  authenticator introspect each one. It counts with
  ``Rack::Attack::Fail2Ban`` in the store of ``Rack::Attack.cache``.
  ``false`` turns it off.

Documentation
-------------

- ``docs/migrating/v2.14.0.md`` lists the limit on refused tokens as item
  55, and item 52 says how a tool's and a resource's refusal are answered.
