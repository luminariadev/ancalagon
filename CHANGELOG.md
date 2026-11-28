# Changelog

All notable changes to `ancalagon` (alias `bhaya`, Authorized BAS & Closed-Loop Purple Team Validation Suite for Raksa L1-L7) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
