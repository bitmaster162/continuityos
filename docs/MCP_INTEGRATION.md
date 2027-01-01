# MCP Integration Guide

## What is MCP?

Model Context Protocol (MCP) is an open protocol for connecting AI assistants to external tools and context providers. ContinuityOS ships an MCP stdio server. The authoritative tool inventory is the server's live `tools/list` response; do not pin documentation to a fixed tool count.

## Recommended v0.10 connection flow

Use the product connector first:

```bash
cos connect --status
cos connect claude --dry-run
cos connect claude --yes

# Cursor uses the same managed flow:
cos connect cursor --dry-run
cos connect cursor --yes
```

The managed flow:

- resolves the exact ContinuityOS memory DB;
- previews the client config before writing;
- preserves unrelated config keys;
- records rollback state and backs up an existing config;
- detects config drift between preview and write;
- verifies MCP `initialize` after the write;
- automatically rolls back if verification fails.

Use `cos connect <client> --rollback` to revert the last managed Claude/Cursor change when the config has not drifted since the write.

## Hermes Agent

Hermes is guidance-only in v0.10; ContinuityOS does not silently edit its config format.

```bash
cos connect hermes
```

The command prints the exact `hermes mcp add ...` command for the resolved ContinuityOS server and DB.

Manual fallback:

```bash
hermes mcp add continuityos \
  --command "python" \
  --args "/path/to/mcp_bridge.py"
```

Or add to `config.yaml`:

```yaml
mcp_servers:
  continuityos:
    command: python
    args:
      - /path/to/mcp_bridge.py
    enabled: true
```

After adding, restart Hermes or run `/reset`.

## Claude Desktop

Recommended:

```bash
cos connect claude --dry-run
cos connect claude --yes
```

Manual fallback uses the `mcpServers` object in `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "continuityos": {
      "command": "python",
      "args": ["/path/to/mcp_bridge.py"]
    }
  }
}
```

## Cursor

Recommended:

```bash
cos connect cursor --dry-run
cos connect cursor --yes
```

Manual fallback for `.cursor/mcp.json` also uses `mcpServers`:

```json
{
  "mcpServers": {
    "continuityos": {
      "command": "python",
      "args": ["/path/to/mcp_bridge.py"]
    }
  }
}
```

## Generic MCP client

```bash
cos connect generic-mcp
```

ContinuityOS prints a version-correct `mcpServers` snippet instead of guessing a client-specific config path.

## Available tools

Ask the running server:

```text
initialize
-> tools/list
```

The `tools/list` response is the source of truth for the installed version. Core capabilities include durable memory/recall plus continuity operations such as checkpoint, handoff, doctor, frontier management and governance-related checks; exact names may evolve between releases.

### Reading GateBroker execution receipts (v2)

For the same intended action and trusted broker, pin request_id, request_key and
preflight_hash from a validated PREFLIGHTED or REUSED preflight_exec response.
Keep that record across reconnects. Never replace it from HELD or an execution
reply. Pass only request_id to execute_preflight. A successful tools/call can
still carry HELD or a failed process. Check the inner JSON text and compare
identity and hash against the pinned record before attributing a result.

Require continuityos.gate.execution-receipt.v2 in execution_receipt_schema.
Missing or mismatched binding, unsupported schema or contradictory fields mean
unknown. HELD has no executed field and no verified terminal result. CACHED
repeats a prior terminal outcome, including failures. Never count it as a new
run. For TERMINAL and CACHED, executed mirrors process_exit_receipt_confirmed.
A marker alone does not confirm an exit. Only execution_completed with a
confirmed integer exit_code of zero denotes process success. A nonzero code
is execution_failed even when executed is true. All cases retain UNKNOWN_EFFECT.
Verify external outcomes separately. Do not infer automatic retry permission or
transport idempotency.

For a trusted preflight response and the corresponding JSON-RPC reply, the
optional Python reader has no I/O and never invokes the broker.

```python
from continuityos.gate.execution_receipt import ExpectedPreflight, read_mcp

# Before execution, keep this immutable snapshot with the original operation.
expected = ExpectedPreflight.capture(request_id, preflight_reply)
# After receiving the response, use the separately tracked JSON-RPC id.
observation = read_mcp(expected, rpc_id, rpc_reply)
process_ok = observation.outcome == "EXIT_ZERO"
fresh_process_ok = process_ok and observation.source == "TERMINAL"
```

A capture error stops the request. On reuse, supply the saved snapshot as
`previous=expected`. If that snapshot is unavailable after a restart, pass
`None` to the reader and leave the operation unresolved. No observation grants
permission to retry or establishes an external effect.

## Cross-platform bridge fallback

`mcp_bridge.py` auto-detects the environment and launches the MCP server:

```bash
python mcp_bridge.py
```

The bridge passes `--db` to point at the selected memory database.

## Verification

Managed `cos connect` performs MCP initialization verification automatically after a config write.

For a manual setup, you can probe the bridge directly:

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' | \
  python mcp_bridge.py
```

A successful response contains a JSON-RPC result object for request id `1`.
