# MCP Server Guide

Ancalagon includes a zero-configuration **Model Context Protocol (MCP)** server speaking **JSON-RPC 2.0 over stdio**, letting automated workflows and MCP-compatible IDE assistants run safe BAS validations, verify Raksa L1-L7 posture, inspect detection gaps, and audit the cryptographic run ledger.

---

## Launching the MCP Server

```bash
ancalagon mcp
# Or point Ancalagon to a custom Raksa staging directory:
ancalagon mcp --bin-dir /opt/raksa/bin
```

Protocol details:
- **Transport:** Line-delimited JSON-RPC 2.0 on stdin/stdout (logs and errors stay isolated inside tool results).
- **Memory Safety:** Maximum inbound request line capped at **2 MiB** (`mcphub.MaxLineBytes`).
- **Negotiated Protocol:** Defaults to `2025-03-26` (echoes client `protocolVersion` during `initialize`).

### Example Generic Stdio Client Configuration

```json
{
  "mcpServers": {
    "ancalagon": {
      "command": "ancalagon",
      "args": ["mcp", "--bin-dir", "/path/to/raksa/bin"]
    }
  }
}
```

(If you installed the short CLI alias, `"command": "bhaya"` works identically.)

---

## Exposed Tools (14 Tools)

### 1. `ancalagon_doctor`
Inspects installed Raksa L1-L7 binaries (`ready`, `missing`, `error`), versions, paths, and SHA-256 checksums.
- **Arguments:** `bin_dir` (optional string)

### 2. `ancalagon_list_scenarios`
Lists embedded and optional custom YAML scenarios across L1-L7.
- **Arguments:** `layer` (optional string), `mode` (optional `positive` | `benign_control`), `query` (optional keyword), `custom_path` (optional string)

### 3. `ancalagon_describe_scenario`
Returns full metadata, MITRE ATT&CK & D3FEND tags, safety rationale, driver configuration, and expected rule IDs for one scenario.
- **Arguments:** `scenario_id` (**required** string), `custom_path` (optional string)

### 4. `ancalagon_check_scope`
Evaluates fail-closed safety guardrails for a URL or sandbox path before any test executes. Blocks public hosts, directory traversal, and cloud metadata IPs even when `allow_lab=true`.
- **Arguments:** `target` (**required** string), `allow_lab` (optional boolean)

### 5. `ancalagon_run_scenario`
Executes one scenario by ID inside a self-cleaning temporary sandbox and checks the corresponding Raksa tool.
- **Arguments:** `scenario_id` (**required** string), `bin_dir` (optional string), `custom_path` (optional string), `save_history` (optional boolean, default `false`)

### 6. `ancalagon_run_campaign`
Runs a campaign preset (`full`, `quick`, `evasion`, `web-waf`, `devsecops`, `host`, `killchain`, `benign`, or `l1`..`l7`) and caches the resulting Scorecard in the active session.
- **Arguments:** `campaign` (optional string, default `quick`), `bin_dir` (optional string), `custom_path` (optional string), `concurrency` (optional integer), `save_history` (optional boolean)

### 7. `ancalagon_verify_raksa`
Runs closed-loop verification against the Raksa suite (defaults to `full`) and persists the hash-chained run record (`save_history` defaults to `true`).
- **Arguments:** `campaign` (optional string, default `full`), `bin_dir` (optional string), `custom_path` (optional string), `concurrency` (optional integer), `save_history` (optional boolean)

### 8. `ancalagon_scorecard`
Returns the latest cached Scorecard formatted as `json`, `markdown`, or `table` (or automatically executes `quick` when `run_if_empty: true`).
- **Arguments:** `format` (optional `json` | `markdown` | `table`), `run_if_empty` (optional boolean), `bin_dir` (optional string)

### 9. `ancalagon_gap_report`
Lists structured `GapItem` detections (`blind_spot`, `false_positive`, `slow_detection`, `tool_missing`) mapped directly to owning `luminariadev/raksa-*` repositories.
- **Arguments:** `campaign` (optional string), `bin_dir` (optional string), `format` (optional `json` | `markdown` | `table`)

### 10. `ancalagon_verify_history`
Validates SHA-256 `prev_hash`/`entry_hash` integrity over `~/.ancalagon/sim-runs.ndjson` and returns recent runs.
- **Arguments:** `history_path` (optional string), `limit` (optional integer, default `10`)

### 11. `ancalagon_attack_matrix`
Aggregates all scenarios into a MITRE ATT&CK coverage matrix or ATT&CK Navigator v4.5 JSON layer joined with active Scorecard statuses.
- **Arguments:** `format` (optional `json` | `table` | `markdown` | `navigator`), `custom_path` (optional string), `use_cached_scorecard` (optional boolean, default `true`)

### 12. `ancalagon_export_sarif`
Exports cached or live BAS gap findings in OASIS SARIF 2.1.0 format for GitHub Code Scanning or L7 suite aggregation.
- **Arguments:** `campaign` (optional string), `bin_dir` (optional string), `custom_path` (optional string)

### 13. `ancalagon_advisor_ask`
Queries Ancalagon's strictly read-only Purple Advisor (`local`, `ollama`, or `byok`) grounded in active Scorecard, ATT&CK matrix, and history telemetry.
- **Arguments:** `prompt` (**required** string), `mode` (optional `local` | `ollama` | `byok`), `model` (optional string), `endpoint` (optional URL)

### 14. `ancalagon_diff_scorecards`
Compares a baseline JSON Scorecard against a head JSON Scorecard (or cached active Scorecard) to report TPR/FPR deltas and regressions.
- **Arguments:** `base_path` (**required** string), `head_path` (optional string), `format` (optional `json` | `markdown` | `table`)

---

## Quick Smoke Test via Shell

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n' | ancalagon mcp
```
