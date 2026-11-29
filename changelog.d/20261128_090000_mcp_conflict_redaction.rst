Security
--------

- The ``ArgumentError`` raised for two spellings of one MCP option with
  different values, such as ``auth_tokens:`` and ``mcp_auth_tokens:``, no
  longer prints the values of ``auth_tokens`` or ``authenticator``. It
  printed both token lists in full, and the message can reach a boot log or
  an error tracker.
