# Raksa Integration Guide

Ancalagon is purpose-built as the **offensive validation counterpart** to all seven layers of the **Raksa Security Suite**. Instead of stopping after firing simulated patterns, Ancalagon invokes each real Raksa binary and parses its structured JSON output to confirm detection.

---

## Binary Discovery Order (`doctor` and `verify`)

For every Raksa binary (`raksa-netguard`, `raksa-hostguard`, `raksa-webshield`, `raksa-pipeguard`, `raksa-iocscan`, `raksa-siem`, `raksa`), `verifier.ResolveBinary` checks:

1. Custom `--bin-dir` directory (when provided on CLI or MCP call)
2. User Raksa bin folder (`~/.raksa/bin`)
3. System `PATH` via `exec.LookPath`

On Windows hosts, `.exe` suffixes are checked automatically alongside bare executable names.

---

## Exact Raksa CLI Contracts Invoked by Ancalagon

| Layer | Binary | Repository | Command Flags Used by Driver |
|---|---|---|---|
| L1 | `raksa-netguard` | `luminariadev/raksa-netguard` | `analyze --log <file> --log-format ufw --format json` and `policy-check --policy <yaml> --format json` |
| L2 | `raksa-hostguard` | `luminariadev/raksa-hostguard` | `audit-ssh --path <file> --format json`, `audit-docker --path <path> --format json`, `audit-host --sysctl <f> --sudoers <f> --format json`, `fim init --path <dir> --out <baseline> --format json` + `fim check --baseline <baseline> --format json` |
| L3 | `raksa-webshield` | `luminariadev/raksa-webshield` | `inspect-request --input <str> --format json`, `audit-headers --allow-private --url <loopback-url> --format json`, `audit-workspace --path <dir> --format json` |
| L4 | `raksa-pipeguard` | `luminariadev/raksa-pipeguard` | `scan-repo --path <dir> --format json --fail-on none` |
| L5 | `raksa-iocscan` | `luminariadev/raksa-iocscan` | `scan --path <dir> --format json --fail-on none` |
| L6 | `raksa-siem` | `luminariadev/raksa-siem` | `analyze <path> --output json --fail-on critical` and `correlate <dir> --format raksa --output json --fail-on critical` |
| L7 | `raksa` | `luminariadev/raksa` | `scan --from-reports <dir> [--policy <yaml>] --format json --fail-on none --no-history` |

---

## Closed-Loop Engineering Workflow

Use this five-step loop whenever developing new rules inside any `raksa-*` repository:

```text
[1] Build local Raksa binaries into a staging directory (e.g. ~/.raksa/bin)
       |
[2] Run: ancalagon verify --campaign full --bin-dir ~/.raksa/bin
       |
[3] Inspect Gaps: ancalagon gaps
       |-- Each GapItem names exact TargetRaksaRepo, MissingRules / UnexpectedRules
       |
[4] Fix the rule regex, YARA signature, or correlator threshold in that Raksa repo
       |
[5] Re-run: ancalagon verify --campaign full --fail-on-gap
       `-- Grade A+ (exit 0) proves both true positive recall AND zero benign regression
```

---

## Continuous Integration Gate Example

Run targeted layer validation inside a Raksa repository pull request or release workflow:

```yaml
# Reusable Purple Team Gate inside any luminariadev/raksa-* GitHub workflow
- name: Run Ancalagon Purple Team Gate
  uses: luminariadev/ancalagon@v0.3.0
  with:
    campaign: l4
    bin-dir: ./bin
    format: sarif
    output: bas-scorecard.sarif
    fail-on-gap: "true"
```

Or run the CLI directly inside custom CI runners:

```bash
# Example: inside raksa-pipeguard CI after building ./raksa-pipeguard
ancalagon verify \
  --campaign l4 \
  --bin-dir ./bin \
  --no-history \
  --fail-on-gap \
  --format markdown \
  --output pipeguard-bas-scorecard.md
ancalagon diff prev-scorecard.json current-scorecard.json --fail-on-regression
```

Exit code `2` signals a regression cleanly without masking missing detections behind green unit mocks.
