# Getting Started with Ancalagon

Welcome! This guide walks you from installation to your first closed-loop **Purple Team Scorecard** across all seven layers of the **Raksa Security Suite**, without assuming prior experience with Breach & Attack Simulation (BAS) frameworks.

---

## What Happens When You Run Ancalagon?

Think of Ancalagon as an **automated fire drill** for your security tools:

1. **You pick a test (`scenario` or `campaign`)** such as *"hardcoded credential in repository"* (`ANC-L4-001`) or *"clean Terraform config must stay silent"* (`ANC-L4-BENIGN`).
2. **Ancalagon creates a temporary sandbox folder** inside your OS temp directory and synthesizes a harmless test artifact right at runtime.
3. **Ancalagon invokes the matching Raksa tool** (for L4, `raksa-pipeguard`) against that sandbox artifact.
4. **Ancalagon checks the answer:**
   - Positive scenario caught with the right rule ID? Marked **`PASS`**.
   - Positive scenario missed by Raksa? Marked **`BLIND_SPOT`** and linked directly to the Raksa repo that needs tuning.
   - Harmless benign scenario flagged as an attack? Marked **`FALSE_POSITIVE`**.
5. **Ancalagon deletes the temporary sandbox** automatically and grades the overall posture (`A+` down to `F`).

---

## 1. Installation Options

### Option A: Release Installer Scripts (SHA-256 Verified)

**Linux / macOS:**

```bash
curl -fsSLO https://raw.githubusercontent.com/luminariadev/ancalagon/main/scripts/install.sh
chmod +x install.sh
./install.sh --version v0.3.0 --alias bhaya
```

**Windows (PowerShell):**

```powershell
Invoke-WebRequest -UseBasicParsing -Uri https://raw.githubusercontent.com/luminariadev/ancalagon/main/scripts/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Version v0.3.0 -Alias bhaya
```

Passing `--alias bhaya` (or `-Alias bhaya`) installs an identical `bhaya` short command alongside `ancalagon`.

### Option B: Build Static Binary from Source

Requirements: **Go 1.24 or newer** (pure Go standard library + `yaml.v3`, no C compiler required).

```bash
git clone https://github.com/luminariadev/ancalagon.git
cd ancalagon
CGO_ENABLED=0 go build -trimpath -o ancalagon ./cmd/ancalagon
./ancalagon version
```

### Option C: Distroless Container Image

```bash
docker build -t ancalagon:local .
docker run --rm ancalagon:local list
```

---

## 2. Check Which Raksa Tools Are Installed (`doctor`)

Before simulating attacks, ask Ancalagon which Raksa L1-L7 binaries it can find on `PATH`, in `~/.raksa/bin`, or inside a custom `--bin-dir`:

```bash
ancalagon doctor
# or if your Raksa binaries live in a staging directory:
ancalagon doctor --bin-dir /opt/raksa/bin
```

Each layer displays `[ready  ]` (with version and SHA-256 prefix) or `[missing]` (with the repository name where you can install that tool). Scenarios targeting missing binaries report `TOOL_MISSING` instead of falsely crashing the entire campaign.

---

## 3. Browse and Inspect Scenarios

List all 62 built-in scenarios:

```bash
ancalagon list
```

Filter by defense layer (`l1`..`l7`), mode (`positive` or `benign_control`), or keyword:

```bash
ancalagon list --layer l3
ancalagon list --mode benign_control
ancalagon list --query ssh
```

Read the full metadata, MITRE ATT&CK ID, safety rationale, and expected rules for one scenario:

```bash
ancalagon describe ANC-L3-001
```

---

## 4. Run Your First Simulation & Campaign

Start with one individual scenario:

```bash
ancalagon run ANC-L4-001
```

Then run the fast cross-layer smoke campaign:

```bash
ancalagon campaign quick
```

Finally, verify the entire L1-L7 Raksa suite and save a self-contained dark Glassmorphism HTML report (works 100% offline, open it in any browser):

```bash
ancalagon verify --campaign full --format html --output scorecard.html
```

Need machine-readable artifacts for dashboards, SARIF Code Scanning, ATT&CK Navigator, interactive visual review, or terminal TUI?

```bash
ancalagon verify --campaign evasion
ancalagon verify --campaign full --format json --output scorecard.json
ancalagon scorecard --input scorecard.json --format sarif --output scorecard.sarif
ancalagon attack-matrix --input scorecard.json --format navigator --output coverage.navigator.json
ancalagon diff prev-scorecard.json scorecard.json --fail-on-regression
ancalagon tui --input scorecard.json
ancalagon ui --input scorecard.json
```

---

## 5. Understand Gap Reports and Exit Codes

If any scenario misses an expected rule or fires on a benign control, inspect the focused remediation list:

```bash
ancalagon gaps --input scorecard.json
```

Use `--fail-on-gap` (or `--max-gaps 0`) in CI so builds fail with exit code **`2`** when a detection blind spot appears:

```bash
ancalagon verify --campaign devsecops --fail-on-gap
```

---

## 6. Inspect the Tamper-Evident History Ledger

Every `run`, `campaign`, and `verify` command (unless `--no-history` is passed) appends a SHA-256 hash-chained record into `~/.ancalagon/sim-runs.ndjson`. Verify that no past scores were altered:

```bash
ancalagon history --verify
```

---

## Next Steps

- Review [Safety & Ethics Guardrails](SAFETY_AND_ETHICS.md) before authoring custom scenarios.
- Follow [Scenario Authoring Guide](SCENARIO_AUTHORING.md) to add organization-specific checks via `ancalagon init`.
- See [MCP Guide](MCP_GUIDE.md) to connect Ancalagon to MCP-compatible coding assistants.
