# OpsDock (Rust + Slint)

A lightweight, native macOS SSH/SFTP deployment assistant built with **Rust**, **Slint**, **russh**, **russh-sftp**, **vt100**, and **SQLite + Argon2id + AES-256-GCM**.

## Install (macOS)
1. Download **`OpsDock-<version>-macos-universal.dmg`** (works on both Apple Silicon and Intel Macs) from [GitHub Releases](https://github.com/AryaDeepanshu/ops-dock/releases/latest).
2. Open the `.dmg` and drag **OpsDock** into your **Applications** folder.
3. **First launch (unsigned app notice):** Because OpsDock is currently ad-hoc signed without an Apple Developer ID certificate, macOS Gatekeeper may show *"cannot be verified"* or *"is damaged"* on first open. Clear the quarantine flag once in Terminal:
   ```bash
   xattr -cr /Applications/OpsDock.app
   ```
   *(Alternatively, go to **System Settings → Privacy & Security → Open Anyway**.)*
4. **Updating later:** Click **Check updates → Download & Install** inside OpsDock's sidebar footer. Future updates install cleanly and keep your encrypted `vault.db` intact.

## Key Improvements Over Electron Version
- **Minimal resource footprint**: Native binary with Slint UI + custom GPU/CPU-rasterized VT100 terminal (no Chromium, no Node.js runtime).
- **Zero external database requirement**: Embedded SQLite (`rusqlite` bundled) stored internally at `~/Library/Application Support/com.opsdock.app/vault.db` (no PostgreSQL installation or daemon needed; automatically migrates existing `com.deployment-assistant.app` vaults).
- **Encrypted internal secret storage**:
  - App storage directory restricted to `0700` and `vault.db` restricted to `0600` (owner-only).
  - Master password key derivation via **Argon2id** (64 MiB, 3 iterations) with a 32-byte random salt.
  - All server credentials encrypted with **AES-256-GCM** using unique 96-bit random nonces and row-bound AAD (`server:<id>`).
  - Session key wrapped in `Zeroizing<[u8; 32]>` and wiped from memory on lock or exit.
  - SQLite `PRAGMA secure_delete = ON` overwrites deleted records.

## Features
- **Master Password Lock / Unlock** (first-run setup + instant vault lock button)
- **Projects & Server Manager** (grouped collapsible projects, color badges, search, copy IP, add/edit/delete, password or private key auth with native file picker)
- **Native SSH Terminal** (multiple tabs, VT100/xterm-256color parsing, 5,000-line scrollback, mouse text selection + Cmd+C/V copy/paste, Cmd+F search, Clear / Ctrl+C / Ctrl+Z, TOFU host-key verification with mismatch warning modal)
- **Per-Server Command Playbook** (groups & steps, run individual step or full group, reorder up/down, edit/delete, execution history logging)
- **Dual-Pane SFTP Browser** (local ↔ remote file navigation, search, sort, upload/download batches with progress bar & cancel, create folder, rename, delete, saved folder mappings, and local/SSH mapping playbook steps)

## Build & Run
```bash
cargo build --release
cargo run --release
```

## Package & Release Updates
- Build macOS `.app` bundle + distributable `.zip` locally:
  ```bash
  ./scripts/bundle-macos.sh --zip
  ```
- Build Universal (`arm64` + `x86_64`) + `.zip` + `.dmg`:
  ```bash
  rustup target add aarch64-apple-darwin x86_64-apple-darwin
  ./scripts/bundle-macos.sh --universal --zip --dmg
  ```
- **Publish an update for all end users**:
  1. Bump `version` in `Cargo.toml` (e.g. `0.2.1`) and commit.
  2. Push a matching tag: `git tag v0.2.1 && git push origin main --tags`.
  3. GitHub Actions builds the Universal `.zip` / `.dmg` release assets automatically. OpsDock checks GitHub Releases in the background and lets users click **Download & Install** in-app (preserving `vault.db`).
