# Security Policy

`ancalagon` (alias `bhaya`) is strictly an **Authorized Breach & Attack Simulation (BAS) and Detection Validation** suite for verifying the Raksa Security Suite (`raksa` L1-L7) and authorized lab defenses.

## Safe-by-Design Architecture Boundaries

1. **Fail-Closed Scope Guard (`internal/safety`)**:
   - File-system and repository simulations execute strictly inside ephemeral, auto-cleaned temporary sandbox directories and reject path traversal (`..`).
   - HTTP/header probes are restricted to loopback (`127.0.0.1`, `localhost`, `::1`) unless an explicit authorized lab override is supplied by the operator. Public internet targets, RFC 1918 third-party hosts, and cloud metadata IPs (`169.254.169.254`) are blocked by default.
   - No weaponized exploits, live C2 channels, credential stealers, or destructive payloads are distributed in this repository. All verification artifacts (EICAR test strings, dummy key strings, minimal PE/ZIP headers) are non-executable and synthesized solely in temp sandboxes.
2. **Bounded Execution & Cleanups**:
   - Subprocesses execute with strict context timeouts (`max_concurrency` bounded, default 4).
   - Every scenario teardown (`defer sandbox.Cleanup()`) deletes temporary artifacts even on error.
3. **Hardened Reporting & MCP Transport**:
   - HTML scorecards contain zero external CDNs or untrusted script injection (`html/template` escaping).
   - `ancalagon mcp` enforces a 2 MiB line cap on stdio JSON-RPC 2.0 frames.

## Reporting a Vulnerability

If you discover a security issue (such as a sandbox escape, scope guard bypass, or command-injection bug in `ancalagon`), please report it privately to the maintainer (`luminariadev`) via GitHub Security Advisories before public disclosure.
