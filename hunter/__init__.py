"""hunter — a scope-first assistant for authorized bug bounty testing.

The whole tool is built around one rule: nothing touches a target unless the
program authorizes it (scope gate, fail-closed) and the hunter approves it
(per-check). It respects program rate limits and required headers, uses only
free, well-known tools, and treats everything fetched from the web as data.
"""

__version__ = "0.1.0"
