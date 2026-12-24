# Knowledge Base Authoring Guide

Logwatch ships 50 offline error-matching rules in `src/logwatch/data/common_errors.yaml` and lets you add your own via `extra_kb_path`. All KB files are loaded with `yaml.safe_load` and validated at startup.

## Entry format

```yaml
- id: redis_connection
  match: "redis\\.exceptions\\.ConnectionError|Redis connection to .* failed|Error connecting to Redis"
  exceptions: []
  http_status: []
  errno: []
  causes:
    - cause: "Redis server is stopped, unreachable, or listening on a different address/port"
      likelihood: high
      verify: "Check whether Redis is running and reachable at the configured host and port"
      evidence_checks: ["port_listening"]
    - cause: "Network ACL, firewall, or max-clients limit rejected the connection"
      likelihood: medium
      verify: "Inspect Redis connectivity logs and active client count"
  examples:
    - "redis.exceptions.ConnectionError: Error connecting to Redis localhost:6379"
    - "Error: Redis connection to 127.0.0.1:6379 failed"
  near_misses:
    - "INFO Redis cache hit rate 94%"
    - "INFO connected to Redis cluster"
```

- `id`: unique lowercase slug (`[a-z0-9][a-z0-9_-]*`).
- Conditions: at least one of `match` (regex), `exceptions`, `http_status`, or `errno`.
- Regex safety: max 200 characters, valid syntax, no nested unbounded repeats (e.g., `(a+)+`). Matching runs case-insensitively on the first 2,000 characters.
- `causes`: 1–5 items, ordered from highest to lowest `likelihood` (`high`, `medium`, `low`).
- `evidence_checks` (optional): only IDs from the fixed set: `port_listening`, `port_in_use`, `env_var_set`, `disk_free`, `memory_pressure`, `recent_git_change`.

## Rules for causes and verify steps

- State ranked hypotheses, never one certain cause.
- Every `verify` step must be **read-only** (inspect, check, compare, look at). Never suggest commands that delete, restart, install, kill, or modify anything.
- Do not invent product-specific flags, file paths, config keys, or version numbers. If unsure, keep the guidance generic.
- Never put real secrets, real hostnames, or real company names in `examples` or `near_misses`.

## `examples` and `near_misses`

Both fields are optional at runtime (ignored during matching) and capped at 300 characters per string. For bundled rules, `tests/test_kb_bundled.py` enforces:

1. At least 2 `examples` and 2 `near_misses` per entry.
2. Each example must return its own entry as the **unique top match** (strictly higher specificity than the runner-up; ties broken only by file order fail).
3. Each `near_miss` must **not** match its own entry. Use realistic look-alikes (for example, `"INFO keyboard shortcut registered"` for `python_key_error`, `"user 10060 logged in"` for `timeout`, `"WinError 50"` for `permission_denied`).

When two rules collide, narrow the broader pattern rather than reordering the file.

## Adding custom rules via `extra_kb_path`

Point `extra_kb_path` in `config.yaml` to your YAML file:

```yaml
extra_kb_path: "C:\\path\\to\\team_errors.yaml"
```

- Entries are appended to the bundled KB.
- Duplicate `id` values raise `KnowledgeBaseError` naming the conflicting ID.
- Missing or unreadable files exit `1` with a one-line error (no traceback).
- Changing either file changes `kb.version` (SHA-256) and invalidates cached explanations.

## Running the KB tests

```powershell
.venv\Scripts\python -m pytest tests/test_rules.py tests/test_kb_bundled.py -v
```

`tests/test_kb_bundled.py` also verifies bundled KB load time (`< 0.5 s`) and matching speed (`1,000` calls on a 2,000-character input in `< 1.0 s`).

## Known limitations

- **Error context for `timeout`**: To avoid false positives on harmless log lines like `"Starting server with timeout=30"` or `"Request completed before the timeout"`, the `timeout` rule requires error context (`timed out`, `timeout after/exceeded/waiting/error/connecting/reading`, `read timeout`, `connect timeout`, `deadline exceeded`, `ETIMEDOUT`, `WSAETIMEDOUT`, or `WinError 10060\b`). A bare error message containing only the word `"timeout"` without an exception class or context phrase may not match.
- **Word-bounded codes**: Windows error codes require their `WinError` prefix and word boundary (e.g., `WinError 10060\b`, `WinError 5\b`) so bare IDs, ports, or longer codes like `WinError 50` do not match.
