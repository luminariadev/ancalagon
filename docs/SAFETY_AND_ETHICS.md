# Safety and Ethics Guardrails

Ancalagon is built exclusively for **authorized defensive validation**, **Purple Team engineering**, and **continuous regression testing** of the Raksa Security Suite. It enforces **fail-closed safety locks** at parse time, preflight time, runtime, and cleanup time.

---

## Core Design Principles

1. **No Weaponized Exploits:** Ancalagon never ships exploit payloads, shellcode droppers, password crackers, brute-force network dialers, or Denial-of-Service packet generators.
2. **Non-Destructive Scenarios Only:** Every YAML scenario must explicitly declare both `safety.non_destructive: true` and `safety.sandbox_only: true` with a non-empty `safety.rationale`. The scenario loader (`internal/scenarios/loader.go`) rejects any scenario missing either boolean at load time.
3. **Ephemeral Sandbox Containment:** Every generated artifact lives inside a unique temporary directory created per scenario execution and deleted via `defer` immediately after Raksa evaluates it.
4. **Zero Raw Malware or Live Credentials in Git:** Scenarios invoke runtime generator keys (`action: synth_*`) implemented in `internal/sandbox/generators.go`. Dummy strings are assembled purely in memory at execution time inside the temp sandbox so security scanners inspecting the Ancalagon repository itself stay at zero findings and host antivirus tools never quarantine repository clones.
5. **Loopback-Only Live HTTP Targets:** Live HTTP target probes (`webshield_loopback_http`) bind an in-process ephemeral `127.0.0.1` server returning intentionally permissive response headers and immediately close the listener after `raksa-webshield audit-headers` exits.

---

## Technical Enforcement Points

### 1. Path Containment (`safety.ValidateSandboxPath`)

Before writing any simulated fixture inside a sandbox directory:

- Rejects empty paths and null bytes (`\x00`).
- Blocks any Windows or POSIX absolute path (leading `/`, leading `\`, drive letters containing `:`, UNC prefixes, or `filepath.IsAbs`).
- Blocks any `..` directory traversal segment anywhere in the path.
- Verifies `filepath.Rel(baseDir, resolved)` remains strictly anchored inside `baseDir`.

### 2. URL Scope Guard (`safety.ValidateTargetURL` and `safety.CheckScope`)

All URL validations are **fail-closed**:

- Only `http://` and `https://` schemes are allowed. Embedded credentials (`user:pass@host`) are rejected.
- Cloud metadata hostnames (`metadata.google.internal`, any `*.internal`) and link-local ranges (`169.254.0.0/16`, IPv6 link-local unicast/multicast) are **unconditionally blocked**, even when `allow_lab=true`.
- By default (`allow_lab=false`), only loopback targets (`localhost`, `127.0.0.1`, `[::1]`) are accepted.
- Public internet hostnames and routable IP addresses are **permanently blocked**.

### 3. Bounded MCP Transport (`mcphub.MaxLineBytes`)

`ancalagon mcp` caps incoming JSON-RPC requests at **2 MiB per line**, draining oversized lines cleanly and returning standard JSON-RPC errors without crashing or allocating unbounded buffers.

### 4. Tamper-Evident Audit Trail (`internal/store`)

Simulation runs are written to `~/.ancalagon/sim-runs.ndjson` with sequential numbers (`seq`), prior record digest (`prev_hash`), and SHA-256 record digest (`entry_hash`). Running `ancalagon history --verify` (or MCP tool `ancalagon_verify_history`) detects any post-hoc deletion, reordering, or tampering.

---

## Responsible Usage Notice

Only run Ancalagon against hosts, pipelines, repositories, and lab environments you own or hold explicit written permission to assess. If you discover a safety bypass or unintended side effect, please follow the reporting instructions in [SECURITY.md](../SECURITY.md).
