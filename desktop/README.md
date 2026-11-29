# Ancalagon Desktop App (`Tauri v2`)

`desktop/` wraps the embedded **Ancalagon Apple Liquid Glass Purple Workbench** inside a lightweight native OS window via `Tauri v2` (`#![forbid(unsafe_code)]`), launching `ancalagon ui` automatically as an isolated loopback sidecar (`localhost:<ephemeral-port>`) protected with a per-session random `HttpOnly; SameSite=Strict` token.

## Prerequisites

1. `ancalagon` Go binary on `PATH` (or set `ANCALAGON_BIN=/path/to/ancalagon`).
2. Rust toolchain (`rustup` / `cargo`, edition `2021`) and OS WebView dependencies per Tauri v2 (`WebView2` on Windows, `webkit2gtk-4.1` on Linux, Xcode WebKit on macOS).
3. Tauri CLI:

```bash
cargo install tauri-cli --version "^2" --locked
```

## Build & Run

```bash
# Run in desktop mode with Raksa L1-L7 binaries directory
cd desktop/src-tauri
ANCALAGON_BIN_DIR="$HOME/.raksa/bin" cargo tauri dev

# Or build native installer (.msi / .AppImage / .dmg)
cargo tauri build
```

## Sidecar Environment Overrides

| Variable | Purpose |
| :--- | :--- |
| `ANCALAGON_BIN` | Override path to `ancalagon` CLI binary |
| `ANCALAGON_BIN_DIR` | Directory containing compiled Raksa L1-L7 binaries |
| `ANCALAGON_INPUT` | Optional pre-loaded Scorecard JSON file path |
| `ANCALAGON_CUSTOM` | Optional custom BAS scenario YAML file or directory |
