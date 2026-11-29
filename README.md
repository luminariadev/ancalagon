<div align="center">

# ancalagon

### Authorized Breach & Attack Simulation (BAS) & Closed-Loop Purple Team Validation Suite (Layer 1 to Layer 7)

Unifying non-destructive L1-L7 attack verification paired with the **Raksa Security Suite** (**62 calibrated scenarios | Rounded TrueColor TUI | Apple Liquid Glass Web UI | Tauri v2 Desktop | Read-Only BYOK Purple Advisor | 14 MCP tools | Short CLI alias `bhaya`**).

[![CI](https://github.com/luminariadev/ancalagon/actions/workflows/ci.yml/badge.svg)](https://github.com/luminariadev/ancalagon/actions/workflows/ci.yml)
[![Release](https://github.com/luminariadev/ancalagon/actions/workflows/release.yml/badge.svg)](https://github.com/luminariadev/ancalagon/actions/workflows/release.yml)
[![Release Tag](https://img.shields.io/github/v/tag/luminariadev/ancalagon?label=tag)](https://github.com/luminariadev/ancalagon/tags)
[![GitHub Release](https://img.shields.io/github/v/release/luminariadev/ancalagon)](https://github.com/luminariadev/ancalagon/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/go-1.24%2B-00ADD8.svg)](go.mod)
[![M8ven Score](https://m8ven.ai/badge/mcp/luminariadev/ancalagon)](https://m8ven.ai/mcp/luminariadev/ancalagon)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/luminariadev/ancalagon/badge)](https://scorecard.dev/viewer/?uri=github.com/luminariadev/ancalagon)
[![Scenarios](https://img.shields.io/badge/scenarios-62%20(L1--L7)-10b981.svg)](docs/SCENARIO_AUTHORING.md)
[![MCP Tools](https://img.shields.io/badge/MCP-14%20tools-6f42c1.svg)](docs/MCP_GUIDE.md)
[![TUI](https://img.shields.io/badge/TUI-Rounded%20TrueColor-38bdf8.svg)](docs/ARCHITECTURE.md)
[![Web UI](https://img.shields.io/badge/Web%20UI-Apple%20Liquid%20Glass-0ea5e9.svg)](docs/ARCHITECTURE.md)
[![Desktop](https://img.shields.io/badge/Desktop-Tauri%20v2-1f6feb.svg)](desktop/README.md)
[![Advisor](https://img.shields.io/badge/Advisor-BYOK%20Read--Only-10b981.svg)](docs/ARCHITECTURE.md)
[![SARIF](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](docs/RAKSA_INTEGRATION.md)
[![CLI Alias](https://img.shields.io/badge/alias-bhaya-38bdf8.svg)](docs/GETTING_STARTED.md)

</div>

<p align="center">
  <img src="docs/images/ancalagon-simple-dark.png" alt="Ancalagon Simple Mode - Apple Liquid Glass Dark Theme" width="960">
</p>

<p align="center">
  <img src="docs/images/ancalagon-pro-dark.png" alt="Ancalagon Pro Mode - MITRE ATT&CK Heatmap and Scenario Explorer" width="470">
  &nbsp;
  <img src="docs/images/ancalagon-guide-light.png" alt="Ancalagon Built-In User Guide - Light Glass Theme" width="470">
</p>

---

**`ancalagon`** (optional short Nusantara CLI alias: **`bhaya`**) is the dedicated **Authorized Breach & Attack Simulation (BAS) and Closed-Loop Purple Team Validation Suite** for all seven layers of the **Raksa Security Suite**.

> **Short CLI alias (`bhaya`):** Both `ancalagon` and `bhaya` share the exact same static binary, flags, safety locks, and MCP hub (`bhaya verify --campaign full`). Installers support `--alias bhaya` / `-Alias bhaya` out of the box.

## Why Ancalagon?

Security scanners and SIEM rules look reassuring when every dashboard stays green, yet teams rarely know if those rules actually catch obfuscated attack patterns or spam operators on harmless traffic.

Ancalagon closes that loop automatically:

1. **Preflight & Fail-Closed Scope Guard:** Validates that targets stay strictly inside ephemeral temp sandboxes (`ValidateSandboxPath`) or loopback listeners (`ValidateTargetURL`), blocking path traversal, public hosts, and cloud metadata IPs (`169.254.0.0/16`, `metadata.google.internal`).
2. **Runtime Sandbox Synthesis:** Builds clean or attack-patterned fixtures strictly at runtime inside an isolated temp workspace, leaving zero raw malware binaries or secret literals committed inside source control.
3. **Closed-Loop Raksa Oracle Execution (L1-L7):** Runs the matching **Raksa** binary (`raksa-netguard`, `raksa-hostguard`, `raksa-webshield`, `raksa-pipeguard`, `raksa-iocscan`, `raksa-siem`, `raksa`) directly against the simulated artifact.
4. **Scorecard, ATT&CK Heatmap, SARIF 2.1.0 & Gap Reports:** Measures **True Positive Rate (TPR)**, **False Positive Rate (FPR)** across benign controls, and **Mean Latency (ms)**, routing any `BLIND_SPOT` or `FALSE_POSITIVE` straight to the owning `luminariadev/raksa-*` repository.
5. **Interactive Interfaces Everywhere (`tui`, `ui`, & `desktop/`)**: Choose between the **Rounded TrueColor TUI (`ancalagon tui`)** with Simple/Pro menus, the embedded **Apple Liquid Glass Web UI (`ancalagon ui`)** under strict `100/100` CSP, or the pure-Rust **Tauri v2 Desktop App (`desktop/`)**.
6. **Read-Only BYOK Purple Advisor (`internal/advisor`) & Reusable CI Gate (`action.yml`)**: Grounded telemetry Q&A across Offline Deterministic, Local Ollama, and external BYOK APIs (plus `ancalagon diff` regression detection).

---

## 60-Second Quickstart

### Build from source (Go 1.24+)

```bash
git clone https://github.com/luminariadev/ancalagon.git
cd ancalagon
CGO_ENABLED=0 go build -trimpath -o ancalagon ./cmd/ancalagon
./ancalagon doctor
```

Optional short alias symlink/copy:

```bash
# Linux / macOS
ln -sf "$(pwd)/ancalagon" ~/.local/bin/bhaya

# Windows PowerShell
Copy-Item .\ancalagon.exe "$env:LOCALAPPDATA\Programs\ancalagon\bhaya.exe"
```

### Run Verification & Launch Liquid Glass UI

```bash
# 1. Check installed Raksa L1-L7 tools
ancalagon doctor

# 2. Run the full 62-scenario suite across L1-L7
ancalagon verify --campaign full

# 3. Export ATT&CK Navigator v4.5 layer and SARIF 2.1.0 CI report
ancalagon attack-matrix --format navigator --output coverage.navigator.json
ancalagon verify --campaign full --format sarif --output scorecard.sarif

# 4. Launch embedded Apple Liquid Glass Web UI or Interactive TUI
ancalagon ui
ancalagon tui

# 5. Compare two Scorecards for regressions in CI
ancalagon diff baseline.json head.json --fail-on-regression
```

See [Getting Started](docs/GETTING_STARTED.md) for a beginner-friendly walkthrough and SHA-256 installer scripts.

---

## Layer 1-7 Raksa Coverage Matrix (`62 Scenarios`)

Ancalagon `v0.3.0` ships **62 embedded scenarios** (**53 positive attack & evasion simulations** + **9 benign negative controls**) mapped to **MITRE ATT&CK** and **MITRE D3FEND**:

| Layer | Raksa Tool | Binary | Language | Total Scenarios | Positive | Benign Control |
|---|---|---|---|---:|---:|---:|
| L1 Network | [raksa-netguard](https://github.com/luminariadev/raksa-netguard) | `raksa-netguard` | Go | 8 | 7 | 1 |
| L2 Host | [raksa-hostguard](https://github.com/luminariadev/raksa-hostguard) | `raksa-hostguard` | Rust | 10 | 8 | 2 |
| L3 Web / WAF | [raksa-webshield](https://github.com/luminariadev/raksa-webshield) | `raksa-webshield` | Go + TS | 14 | 13 | 1 |
| L4 DevSecOps | [raksa-pipeguard](https://github.com/luminariadev/raksa-pipeguard) | `raksa-pipeguard` | Go | 11 | 10 | 1 |
| L5 Malware / IoC | [raksa-iocscan](https://github.com/luminariadev/raksa-iocscan) | `raksa-iocscan` | Python | 8 | 6 | 2 |
| L6 SIEM | [raksa-siem](https://github.com/luminariadev/raksa-siem) | `raksa-siem` | Go + Python | 8 | 7 | 1 |
| L7 Suite / Policy | [raksa](https://github.com/luminariadev/raksa) | `raksa` | Go + Rust | 3 | 2 | 1 |
| **Total (L1-L7)** | **Raksa Suite** | **7 tools** | **Multi-lang** | **62** | **53** | **9** |

---

## Campaign Presets

| Preset | Scope | When to Use |
|---|---|---|
| `full` | All 62 scenarios across L1-L7 | Release readiness, full Purple Team audit |
| `quick` | Fast L1-L7 positive smoke sample (7 scenarios) | Local iteration and PR CI checks |
| `evasion` | WAF bypass mutations, obfuscation, archive nesting, CI supply chain | Stress-testing normalizers and evasion resilience |
| `web-waf` | Layer 3 (`raksa-webshield`) scenarios | Testing SQLi, XSS, SSTI, NoSQL, XXE, CRLF, CORS/Cookies |
| `devsecops` | Layer 4 (`raksa-pipeguard`) scenarios | Testing secrets, GitHub/GitLab CI, K8s, AWS & GCP Terraform |
| `host` | Layer 2 + Layer 5 (`raksa-hostguard`, `raksa-iocscan`) | Host hardening, SSH, Docker, FIM, YARA/IoC/Archive rules |
| `killchain` | Multi-layer positive SIEM + L7 `raksa` scenarios | Cross-host lateral movement & kill-chain telemetry check |
| `benign` | All 9 benign control scenarios | Measuring False Positive Rate (`0.0%` target) |
| `l1` .. `l7` | Single Raksa defense layer | Tuning rules inside one Raksa repo |

---

## CLI Commands & Exit Codes

| Command | Purpose |
|---|---|
| `ancalagon doctor` | Check availability, versions & SHA-256 digests of Raksa L1-L7 binaries |
| `ancalagon list` | Filter embedded or `--custom` scenarios (`--layer`, `--mode`, `--query`) |
| `ancalagon describe <id>` | Inspect MITRE mappings, driver config, safety rationale, and expected rules |
| `ancalagon run <id>` | Execute a single scenario inside an isolated sandbox and verify Raksa |
| `ancalagon campaign <name>` | Execute any campaign preset (`quick`, `evasion`, `web-waf`, `devsecops`, `host`, `l1..l7`) |
| `ancalagon verify` | Execute full closed-loop L1-L7 verification and record hash-chained history |
| `ancalagon scorecard` | Render live or `--input` JSON in `table`, `json`, `markdown`, `html`, or `sarif` |
| `ancalagon gaps` | List `BLIND_SPOT`, `FALSE_POSITIVE`, `SLOW_DETECTION`, and `TOOL_MISSING` items per Raksa repo |
| `ancalagon diff` | Compare baseline vs head Scorecard JSON files (`--fail-on-regression`) |
| `ancalagon attack-matrix` | Export MITRE ATT&CK matrix (`table`, `json`, `markdown`, `navigator` v4.5) |
| `ancalagon ui` | Start embedded Apple Liquid Glass Web UI (`127.0.0.1:18792`, `100/100` CSP, Purple Advisor) |
| `ancalagon tui` | Launch interactive Rounded TrueColor terminal workbench (`Simple` + `Pro` + `Advisor`) |
| `ancalagon history` | Inspect and cryptographically verify `~/.ancalagon/sim-runs.ndjson` (`--verify`) |
| `ancalagon mcp` | Launch the 14-tool stdio JSON-RPC 2.0 MCP server |
| `ancalagon init` | Create a starter non-destructive custom YAML scenario file (`ancalagon.custom.yaml`) |

**Deterministic Exit Codes:**
- `0` - All checks passed cleanly
- `1` - Usage error, blocked safety guardrail, malformed scenario/report, or tamper failure
- `2` - Open detection gaps or regressions exceeded CI threshold (`--fail-on-gap`, `--max-gaps`, or `--fail-on-regression`)

---

## Model Context Protocol (MCP) Server

Ancalagon ships a native stdio JSON-RPC 2.0 MCP server (`ancalagon mcp`) bounded at **2 MiB per request** exposing **14 agent tools**:

`ancalagon_doctor`, `ancalagon_list_scenarios`, `ancalagon_describe_scenario`, `ancalagon_check_scope`, `ancalagon_run_scenario`, `ancalagon_run_campaign`, `ancalagon_verify_raksa`, `ancalagon_scorecard`, `ancalagon_gap_report`, `ancalagon_verify_history`, `ancalagon_attack_matrix`, `ancalagon_export_sarif`, `ancalagon_advisor_ask`, and `ancalagon_diff_scorecards`.

See [MCP Integration Guide](docs/MCP_GUIDE.md) for setup and schemas.

---

## Documentation Index

- [Getting Started](docs/GETTING_STARTED.md) - Zero-to-first-scorecard guide for beginners & Purple Teams
- [Desktop App (Tauri v2)](desktop/README.md) - Pure-Rust desktop shell with isolated loopback sidecar
- [Safety & Ethics Guardrails](docs/SAFETY_AND_ETHICS.md) - Fail-closed sandbox isolation & loopback enforcement
- [Scenario Authoring Guide](docs/SCENARIO_AUTHORING.md) - Custom YAML packs, drivers, and benign controls
- [Raksa Integration Guide](docs/RAKSA_INTEGRATION.md) - Exact L1-L7 CLI invocation contracts and reusable GitHub Action (`action.yml`)
- [Architecture](docs/ARCHITECTURE.md) - Package structure, Glass Web UI, TUI, BYOK Advisor, and hash-chained ledger
- [MCP Guide](docs/MCP_GUIDE.md) - Stdio JSON-RPC 2.0 setup and 14-tool schema reference
- [Security Policy](SECURITY.md) | [Contributing](CONTRIBUTING.md) | [Changelog](CHANGELOG.md) | [License (Apache-2.0)](LICENSE)
