# Vesper Vault — offline password manager for Windows

Tauri 2 (Rust) + React + TypeScript. Everything stays on this computer: the app has no network permission.

## Run it (development)

```powershell
cd app
npm install          # first time only
npm run tauri dev    # opens the real desktop window with hot reload
```

Opening `http://127.0.0.1:1420` in a normal browser (`npm run dev`) shows the UI with **fake sample data and no
encryption** (mock backend, password `demo`, PIN `1234`). That mode is for design work only.

## Build the installer (.msi / setup .exe)

```powershell
cd app
npm run tauri build
```

Output: `src-tauri/target/release/bundle/msi/*.msi` and `.../nsis/*-setup.exe`. Install it like any program;
uninstall from Settings → Apps.

## Tests

```powershell
npm test                          # frontend unit tests (generator, strength, CSV import/export, health, markdown…)
npm run typecheck
cd src-tauri; cargo test          # crypto, vault file format, tamper detection, backups, lockout
```

## How the security works

| Piece | Implementation |
|---|---|
| Key derivation | Argon2id, 64 MiB, 3 passes, 4 lanes (≈0.6 s per unlock) |
| Encryption | AES-256-GCM; random 256-bit data key; header is authenticated, so it cannot be edited |
| Master password | Never stored. Wrong password = decryption fails |
| Key file | SHA-256 of the file is mixed into the key — both are required |
| Recovery key | 160-bit key in a second key slot; resetting the password needs it |
| Saving | Temp file → flush → read back and verify → atomic replace; previous version kept in `<name>-backups/` |
| Lockout | 15 wrong attempts with any method → all unlocking blocked for 30 min, then master password required |
| Quick unlock | PIN / Windows Hello only after a manual lock while the app is running |
| Auto-lock | Inactivity (default 30 min) → full lock. Also Windows lock / sleep / minimise (configurable) |
| Clipboard | Excluded from Win+V history and cloud clipboard; cleared after 30 s unless you copied something else |
| Screen capture | Window shows black in screenshots / screen sharing (`WDA_EXCLUDEFROMCAPTURE`) |
| Network | No HTTP plugin; CSP allows only the app itself. Website links open in your normal browser |

## Files

- Vault: `%APPDATA%\com.localvault.app\vaults\personal.vault` (or wherever you choose)
- Settings (not secret: theme, font, timers): `%APPDATA%\com.localvault.app\config.json`
- Lockout counter: `%APPDATA%\com.localvault.app\security.json`
