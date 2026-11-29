# Architecture

Ancalagon is a single static Go binary (`CGO_ENABLED=0`) with one external dependency (`gopkg.in/yaml.v3`) for deterministic scenario parsing. All 62 built-in L1-L7 YAML scenarios and the Apple Liquid Glass Web UI assets are compiled directly into the executable via `go:embed`.

---

## Repository Package Map

| Path | Responsibility |
|---|---|
| `cmd/ancalagon/main.go` | CLI entrypoint (`list`, `describe`, `run`, `campaign`, `verify`, `scorecard`, `gaps`, `diff`, `attack-matrix`, `ui`, `tui`, `doctor`, `history`, `mcp`, `init`, `version`, `help`) and deterministic exit codes (`0`, `1`, `2`) |
| `scenarios/` | Embedded L1-L7 YAML scenario packs (`l1_network.yaml` .. `l7_orchestrator.yaml`, 62 total scenarios) exposed via `embed.FS` |
| `internal/schema` | Data contracts (`Scenario`, `ScenarioOutcome`, `GapItem`, `LayerStat`, `Scorecard`, `DoctorToolStatus`), Raksa catalog, and grading math |
| `internal/safety` | Fail-closed sandbox path guard (`ValidateSandboxPath`) and URL/lab scope enforcer (`ValidateTargetURL`, `CheckScope`) |
| `internal/scenarios` | YAML loader, safety invariant checks (`non_destructive && sandbox_only`), keyword/layer filter, and campaign resolver (`full`, `quick`, `evasion`, etc.) |
| `internal/sandbox` | Isolated per-scenario temp workspace lifecycle, loopback HTTP server, and runtime synthetic artifact generators (`synth_*`) |
| `internal/verifier` | Binary resolution (`doctor`), 15 Raksa CLI drivers, expectation evaluator (`PASS`, `BLIND_SPOT`, `FALSE_POSITIVE`, `SLOW_DETECTION`, `TOOL_MISSING`, `TOOL_ERROR`), and worker pool |
| `internal/store` | Thread-safe append, query, and SHA-256 hash-chain verifier over `~/.ancalagon/sim-runs.ndjson` |
| `internal/report` | Renderers for terminal `table`, `json`, `markdown`, offline dark glass `html`, OASIS `sarif` 2.1.0, ATT&CK Matrix / Navigator v4.5 (`attack.go`), and regression `diff` (`diff.go`) |
| `internal/advisor` | Read-only BYOK Purple Advisor supporting Offline Deterministic, Local Ollama, and external BYOK API modes |
| `internal/tui` | Interactive Rounded TrueColor terminal workbench (`ancalagon tui`) with Simple/Pro menus and Advisor prompt |
| `internal/webui` | Embedded zero-dependency Apple Liquid Glass UI (`index.html`, `styles.css`, `app.js`) with Simple, Pro, Guide, and Ask Purple Advisor |
| `internal/server` | Hardened loopback HTTP server (`127.0.0.1:18792`, `100/100` CSP, bearer/cookie redirect auth, anti-CSRF guard, SSE telemetry) |
| `internal/mcphub` | Bounded 2 MiB stdio JSON-RPC 2.0 MCP server exposing 14 tools and caching the active Scorecard |
| `desktop/` | Pure-Rust `Tauri v2` (`#![forbid(unsafe_code)]`) native desktop shell wrapping `ancalagon ui` as an isolated loopback sidecar |

---

## Closed-Loop Execution Lifecycle

Every single scenario flows through five atomic stages inside `verifier`:

```text
  Scenario YAML
       |
       v
  [1. Preflight Guard] ---> Fails closed if safety flags or scope are violated
       |
       v
  [2. Sandbox Warmup] ----> Creates isolated temp dir (+ 127.0.0.1 HTTP listener if L3)
       |
       v
  [3. Runtime Synthesis] -> Generates clean or attack-patterned sample inside temp dir
       |
       v
  [4. Raksa Oracle Run] --> Invokes raksa-* binary with JSON flags & measures latency
       |
       v
  [5. Oracle Grading] ----> Compares triggered rule_ids against ExpectedRules / ExpectClean
       |                    Guarantees temp dir cleanup via defer before returning
       v
  ScenarioOutcome + optional GapItem -> Scorecard + SHA-256 sim-runs.ndjson
```

---

## Scorecard Grading Formula

`schema.GradeScorecard(detectionPct, fprPct, toolErrors)` calculates letter grades objectively:

- **F**: Missing Raksa binaries/errors (`toolErrors > 0` without full pass) or detection rate `< 50.0%` or false positive rate `> 25.0%`
- **A+**: `detectionPct >= 98.0%` AND `fprPct == 0.0%` AND `toolErrors == 0`
- **A**: `detectionPct >= 90.0%` AND `fprPct <= 5.0%`
- **B**: `detectionPct >= 80.0%` AND `fprPct <= 10.0%`
- **C**: `detectionPct >= 65.0%`
- **D**: Below C thresholds while above F floor

---

## Tamper-Evident History Ledger (`sim-runs.ndjson`)

Each NDJSON line records:

```json
{"seq":1,"timestamp":"2026-11-28T12:00:00Z","campaign":"full","grade":"A+","detection_rate_pct":100,"false_positive_rate_pct":0,"total_scenarios":37,"gap_count":0,"prev_hash":"genesis","entry_hash":"..."}
```

`entry_hash` is the hex SHA-256 digest of `seq|timestamp|campaign|grade|detection_rate|false_positive_rate|total_scenarios|gap_count|prev_hash`. Modifying, deleting, or reordering any entry breaks chain validation in `ancalagon history --verify`.
