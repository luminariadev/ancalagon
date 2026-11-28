# Contributing to `ancalagon`

Thank you for helping improve defensive detection validation across the Raksa Security Suite.

## Contribution Rules

1. **Authorized Simulation Only**:
   - Pull requests must only add safe, deterministic, non-destructive detection validation scenarios (`Preflight -> Warmup -> Detonate -> Verify -> Cleanup`).
   - Never commit real credentials, active malware binaries, weaponized exploits, or unguarded network stress scripts.
2. **Dual Calibration (Positive + Benign Control)**:
   - Whenever adding a new detection rule scenario, verify whether a corresponding benign negative control (`mode: benign_control`, `expect_clean: true`) should also be calibrated so False Positive Rate (`FPR`) stays visible.
3. **Code Quality & Hygiene**:
   - All Go code must pass `gofmt -l`, `go vet ./...`, and `go test -race -count=1 ./...`.
   - Use LF (`\n`) line endings across all files.

See [docs/SCENARIO_AUTHORING.md](docs/SCENARIO_AUTHORING.md) for the YAML scenario format guide.
