# Changelog

All notable changes to `ancalagon` (alias `bhaya`, Authorized BAS & Closed-Loop Purple Team Validation Suite for Raksa L1-L7) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-11-29

### Added
- **Interactive Rounded TrueColor TUI (`ancalagon tui`, `internal/tui`)**: Zero-dependency terminal Purple Team workbench starting in a beginner-friendly **Simple Quick Menu** (`[1] /verify`, `[2] /quick`, `[3] /gaps`, `[4] /ask`, `[5] /pro`, `[6] /guide`, `[0] /quit`) with instant switching to **Pro Mode** (`/matrix`, `/doctor`, `/run <id>`, `/history`, `/ui`). Respects `--no-color`, `--color`, and `NO_COLOR`.
- **Read-Only BYOK Purple Advisor (`internal/advisor`)**: Grounded telemetry Q&A supporting **Local Offline Deterministic** (zero API keys required), **Local Ollama** (`ANCALAGON_OLLAMA_URL`), and **External BYOK** (`ANCALAGON_AI_ENDPOINT` + `ANCALAGON_AI_API_KEY`) across CLI/TUI `/ask`, Glass Web UI `Ask Purple Advisor` panel, REST `/api/v1/advisor/{config,chat}`, and MCP tool `ancalagon_advisor_ask`. Blocks metadata IPs, internal domains, and embedded URL credentials.
- **Scorecard Regression Diff (`ancalagon diff`, `internal/report/diff.go`)**: Compares baseline vs head JSON Scorecards across TPR, FPR, latency, regressions, and improvements in `table`, `json`, or `markdown` with CI `--fail-on-regression` (`exit 2`).
- **Pure-Rust Tauri v2 Desktop Workbench (`desktop/`)**: Native 1440x900 OS window (`#![forbid(unsafe_code)]`) launching `ancalagon ui` as an isolated loopback sidecar (`--token-env ANCALAGON_DESKTOP_TOKEN`) with `HttpOnly; SameSite=Strict` cookie redirect (`GET /?token=`) and anti-CSRF POST origin validation.
- **14-Tool MCP Hub (`internal/mcphub`) & Reusable GitHub Action (`action.yml`)**: Expanded MCP hub with `ancalagon_advisor_ask` and `ancalagon_diff_scorecards`, plus root composite `action.yml` exporting `grade`, `detection-rate`, `false-positive-rate`, `gap-count`, and formatted SARIF/Scorecard artifacts.

## [0.2.0] - 2026-11-28

### Added
- **62 Embedded BAS Scenarios (`scenarios/`)**: Expanded from 37 to **62 scenarios** across Layers 1-7 (**53 positive attack & evasion scenarios** + **9 benign negative controls**), covering UDP sweeps, FTP cleartext baselines, CIS SSH forwarding/crypto controls (`ANC-L2-BENIGN-SSH`), Docker Compose capabilities & literal secret env (`HOST-205`), WAF obfuscated SQLi evasion, Prototype Pollution (`WEB-304`), SSTI/JNDI (`WEB-307`), NoSQL (`WEB-308`), XXE (`WEB-309`), CRLF (`WEB-310`), wildcard CORS/Cookie audits (`WEB-101..104`), PEM keys (`PIPE-003`), database URIs (`PIPE-004`), GHA expression injection (`PIPE-402`), GitLab CI DinD (`PIPE-405/407`), GCP Terraform (`PIPE-305`), SVG droppers (`IOC-209`), 4-layer nested ZIP bombs (`IOC-403`), password sprays (`SIEM-003`), HTTP 5xx spikes (`SIEM-103`), multi-host lateral movement (`SIEM-203`), benign flat ZIPs (`ANC-L5-BENIGN-ZIP`), and clean orchestrator baselines (`ANC-L7-BENIGN`).
- **Evasion Campaign Preset (`campaign evasion`)**: Dedicated stress-test preset targeting obfuscation, WAF bypass mutations, archive depth nesting, and CI/CD supply-chain attacks.
- **Embedded Apple Liquid Glass Web UI (`ancalagon ui`, `internal/webui`, `internal/server`)**: Loopback-only HTTP server (`127.0.0.1:18792`) with bearer/cookie auth (`--no-auth` opt-out), `100/100 (A+)` strict CSP (zero inline scripts/styles), live SSE updates, Dark Glass & Light Glass themes, **Simple Mode**, **Pro Mode** (MITRE ATT&CK Heatmap, 62-row Scenario Explorer, Exports, History Ledger), and built-in **Guide**.
- **SARIF 2.1.0 & MITRE ATT&CK Matrix / Navigator Export (`internal/report/sarif.go`, `attack.go`, `ancalagon attack-matrix`)**: Export BAS findings to OASIS SARIF `2.1.0` and MITRE ATT&CK Navigator v4.5 layers (`table`, `json`, `markdown`, `navigator`).
- **12-Tool MCP Hub (`internal/mcphub`)**: Added `ancalagon_attack_matrix` and `ancalagon_export_sarif`.

## [0.1.0] - 2026-11-28

### Added
- **Core Go BAS Orchestrator (`cmd/ancalagon`, optional alias `bhaya`)**: Static single-binary CLI supporting `list`, `describe`, `run`, `campaign`, `verify`, `scorecard`, `gaps`, `doctor`, `history`, `mcp`, `init`, and `version`.
- **Fail-Closed Scope Guard (`internal/safety`)**: Enforces ephemeral sandbox containment, path-traversal blocking, and loopback-only HTTP validation defaults (`127.0.0.1` / `localhost` / `::1`) while blocking cloud metadata and external hosts.
- **36 Embedded MITRE ATT&CK YAML Scenarios (`scenarios/`, `internal/scenarios`)**:
  - 30 positive simulation scenarios across Layers 1-7 (`raksa-netguard`, `raksa-hostguard`, `raksa-webshield`, `raksa-pipeguard`, `raksa-iocscan`, `raksa-siem`, `raksa`).
  - 6 benign negative control scenarios (one per L1-L6) to benchmark **False Positive Rate (FPR)** alongside **Detection Rate (TPR)** and **Latency (MTTD)**.
- **Isolated Ephemeral Sandbox & Runtime Artifact Generators (`internal/sandbox`)**: Generates benign/synthetic verification artifacts in memory/temp sandboxes (standard EICAR verification strings, harmless MZ magic masquerade headers, benign PDF markers, harmless Zip-Slip test archives, synthetic logs, weak/hardened configs, and loopback HTTP servers) with guaranteed cleanup.
- **Closed-Loop Raksa Verifier & Gap Analyzer (`internal/verifier`)**: Invokes Raksa L1-L7 tools concurrently, parses Schema v1 JSON findings, classifies outcomes (`PASS`, `BLIND_SPOT`, `FALSE_POSITIVE`, `SLOW_DETECTION`, `TOOL_MISSING`, `TOOL_ERROR`), and produces actionable `GapReport` items linked directly to target Raksa repositories.
- **Tamper-Evident History Ledger & Reporters (`internal/store`, `internal/report`)**: SHA-256 hash-chained `sim-runs.ndjson` ledger plus `table`, `json`, `markdown`, and standalone offline dark glass `html` Scorecard reports.
- **10-Tool Stdio MCP Hub (`internal/mcphub`)**: Exposes `ancalagon_doctor`, `ancalagon_list_scenarios`, `ancalagon_describe_scenario`, `ancalagon_check_scope`, `ancalagon_run_scenario`, `ancalagon_run_campaign`, `ancalagon_verify_raksa`, `ancalagon_scorecard`, `ancalagon_gap_report`, and `ancalagon_verify_history`.
- **Documentation, Container & CI/CD**: Beginner guide, Safety/Ethics guide, Scenario Authoring guide, Raksa Closed-Loop guide, Architecture & MCP docs, non-root distroless `Dockerfile`, SHA-256 install scripts (`install.sh` / `install.ps1` with optional `bhaya` alias), and GitHub Actions CI + 6-platform Release workflows.
