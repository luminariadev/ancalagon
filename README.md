# Ancalagon

**Authorized Breach & Attack Simulation (BAS) and Closed-Loop Purple Team Validation Suite (Layer 1 to Layer 7)** paired with the **Raksa Security Suite**.

> **Optional short CLI alias:** If `ancalagon` feels long to type interactively, our installers and build docs support a short Nusantara alias **`bhaya`** (`bhaya verify --campaign full`). Both names invoke the exact same binary and share identical flags, schemas, and safety locks.

---

## Why Ancalagon?

Security scanners and SIEM rules look reassuring when every dashboard stays green, yet teams rarely know if those rules actually fire on realistic attack patterns or spam operators on harmless traffic.

Ancalagon solves that blind spot with **Closed-Loop Purple Team Validation**:

1. **Preflight & Fail-Closed Scope Guard:** Validates that targets stay strictly inside temporary sandboxes (`ValidateSandboxPath`) or loopback endpoints (`ValidateTargetURL`), blocking traversal, public hosts, and cloud metadata IPs (`169.254.0.0/16`, `metadata.google.internal`).
2. **Ephemeral Sandbox & Runtime Synthesis:** Generates clean or attack-patterned test fixtures inside an isolated temporary workspace on demand, leaving zero raw malware binaries or leaked credentials committed inside the repository.
3. **Closed-Loop Raksa Execution (L1-L7):** Invokes the matching **Raksa** defensive binary (`raksa-netguard`, `raksa-hostguard`, `raksa-webshield`, `raksa-pipeguard`, `raksa-iocscan`, `raksa-siem`, `raksa`) directly against the simulated event.
4. **Objective Scorecard & Gap Report:** Measures **True Positive Rate (Detection Rate %)**, **False Positive Rate (on benign controls)**, and **Detection Latency (ms)**, pinpointing any `BLIND_SPOT`, `FALSE_POSITIVE`, `SLOW_DETECTION`, or `TOOL_MISSING` straight to the owning `luminariadev/raksa-*` repository.
5. **Guaranteed Cleanup & Tamper-Evident Ledger:** Cleans every ephemeral sandbox directory via `defer` and appends run metrics to a SHA-256 hash-chained ledger (`~/.ancalagon/sim-runs.ndjson`).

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

### Run your first verification

```bash
# 1. Check which Raksa L1-L7 binaries are installed
ancalagon doctor

# 2. Browse the 37 embedded MITRE ATT&CK L1-L7 scenarios
ancalagon list

# 3. Run a fast closed-loop verification across all layers
ancalagon campaign quick

# 4. Run the full 37-scenario suite and generate an offline Glass Scorecard
ancalagon verify --campaign full --format html --output scorecard.html

# 5. Enforce a CI Purple Team gate (exits 2 if open detection gaps exist)
ancalagon gaps --fail-on-gap
```

For a step-by-step walkthrough written for newcomers and practitioners alike, see [Getting Started](docs/GETTING_STARTED.md).

---

## Layer 1-7 Raksa Coverage Matrix

Ancalagon ships **37 embedded scenarios** (**31 positive simulations** + **6 benign negative controls** to test false-positive hygiene) mapped to **MITRE ATT&CK** and **MITRE D3FEND**:

| Layer | Raksa Tool | Binary | Language | Embedded Scenarios | Positive | Benign Control |
|---|---|---|---|---:|---:|---:|
| L1 Network | [raksa-netguard](https://github.com/luminariadev/raksa-netguard) | `raksa-netguard` | Go | 6 | 5 | 1 |
| L2 Host | [raksa-hostguard](https://github.com/luminariadev/raksa-hostguard) | `raksa-hostguard` | Rust | 6 | 5 | 1 |
| L3 Web / WAF | [raksa-webshield](https://github.com/luminariadev/raksa-webshield) | `raksa-webshield` | Go + TS | 7 | 6 | 1 |
| L4 DevSecOps | [raksa-pipeguard](https://github.com/luminariadev/raksa-pipeguard) | `raksa-pipeguard` | Go | 6 | 5 | 1 |
| L5 Malware / IoC | [raksa-iocscan](https://github.com/luminariadev/raksa-iocscan) | `raksa-iocscan` | Python | 5 | 4 | 1 |
| L6 SIEM | [raksa-siem](https://github.com/luminariadev/raksa-siem) | `raksa-siem` | Go + Python | 5 | 4 | 1 |
| L7 Suite / Policy | [raksa](https://github.com/luminariadev/raksa) | `raksa` | Go + Rust | 2 | 2 | 0 |
| **Total (L1-L7)** | **Raksa Suite** | **7 tools** | **Multi-lang** | **37** | **31** | **6** |

---

## Campaign Presets

| Preset | Scope | When to Use |
|---|---|---|
| `full` | All 37 scenarios across L1-L7 | Release readiness, full Purple Team audit |
| `quick` | Fast L1-L7 positive + benign smoke sample | Local iteration and PR CI checks |
| `web-waf` | Layer 3 (`raksa-webshield`) scenarios | Testing SQLi, XSS, SSRF, path traversal, security headers |
| `devsecops` | Layer 4 (`raksa-pipeguard`) scenarios | Testing CI workflows, secrets, K8s, Terraform rules |
| `host` | Layer 2 + Layer 5 (`raksa-hostguard`, `raksa-iocscan`) | Host hardening, SSH, Docker, FIM, YARA/IoC rules |
| `killchain` | Multi-layer positive attack simulations + L6 SIEM + L7 `raksa` | End-to-end telemetry correlation check |
| `benign` | All 6 benign control scenarios | Measuring False Positive Rate (`0.0%` target) |
| `l1` .. `l7` | Single Raksa defense layer (`netguard`, `hostguard`, etc.) | Developing or tuning rules in one Raksa repo |

---

## CLI Commands & Exit Codes

| Command | Purpose |
|---|---|
| `ancalagon doctor` | Check readiness, binary paths, versions, and SHA-256 digests of Raksa L1-L7 tools |
| `ancalagon list` | Filter embedded or `--custom` scenarios (`--layer`, `--mode`, `--query`) |
| `ancalagon describe <id>` | Inspect MITRE mappings, driver config, safety rationale, and expected rules |
| `ancalagon run <id>` | Execute a single scenario inside an isolated sandbox and verify Raksa |
| `ancalagon campaign <name>` | Execute any campaign preset (`quick`, `web-waf`, `devsecops`, `host`, `l1..l7`) |
| `ancalagon verify` | Execute full closed-loop L1-L7 verification and record hash-chained history |
| `ancalagon scorecard` | Render a live run or saved JSON `--input` into `table`, `json`, `markdown`, or offline `html` |
| `ancalagon gaps` | List `BLIND_SPOT`, `FALSE_POSITIVE`, `SLOW_DETECTION`, and `TOOL_MISSING` items per Raksa repo |
| `ancalagon history` | Inspect and cryptographically verify `~/.ancalagon/sim-runs.ndjson` (`--verify`) |
| `ancalagon mcp` | Launch the 10-tool stdio JSON-RPC 2.0 MCP server |
| `ancalagon init` | Create a starter non-destructive custom YAML scenario file (`ancalagon.custom.yaml`) |

**Deterministic Exit Codes:**
- `0` - All checks passed (or gap count stays within `--max-gaps` without `--fail-on-gap`)
- `1` - Usage error, blocked safety guardrail, malformed scenario/report, or tamper failure
- `2` - Open detection gaps exceeded CI threshold (`--fail-on-gap` or `--max-gaps N`)

---

## Model Context Protocol (MCP) Server

Ancalagon ships a native stdio JSON-RPC 2.0 MCP server (`ancalagon mcp`) bounded at **2 MiB per request** exposing **10 agent tools**:

`ancalagon_doctor`, `ancalagon_list_scenarios`, `ancalagon_describe_scenario`, `ancalagon_check_scope`, `ancalagon_run_scenario`, `ancalagon_run_campaign`, `ancalagon_verify_raksa`, `ancalagon_scorecard`, `ancalagon_gap_report`, `ancalagon_verify_history`.

See [MCP Integration Guide](docs/MCP_GUIDE.md) for setup and tool contracts.

---

## Documentation Index

- [Getting Started](docs/GETTING_STARTED.md) - Zero-to-first-scorecard guide for beginners & Purple Teams
- [Safety & Ethics Guardrails](docs/SAFETY_AND_ETHICS.md) - Fail-closed sandbox isolation & loopback enforcement
- [Scenario Authoring Guide](docs/SCENARIO_AUTHORING.md) - Custom YAML packs, drivers, and benign controls
- [Raksa Integration Guide](docs/RAKSA_INTEGRATION.md) - Exact L1-L7 CLI invocation contracts and closed-loop patching workflow
- [Architecture](docs/ARCHITECTURE.md) - Package structure, worker pool, scoring math, and hash-chained ledger
- [MCP Guide](docs/MCP_GUIDE.md) - Stdio JSON-RPC 2.0 setup and 10-tool schema reference
- [Security Policy](SECURITY.md) | [Contributing](CONTRIBUTING.md) | [Changelog](CHANGELOG.md) | [License (Apache-2.0)](LICENSE)
