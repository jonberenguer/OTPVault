# 🔐 OTP Vault — Electron Desktop App

Fully offline TOTP authenticator. Secrets encrypted at rest with AES-256-GCM.
Master password never stored — only held in memory while the vault is unlocked.

## Setup (one time)

```bash
# 1. Install Electron (only dev dependency)
npm install

# 2. Download fonts for offline use (requires internet once)
node download-fonts.js

# 3. Run
npm start
```

`download-fonts.js` fetches JetBrains Mono and Syne from Google Fonts, encodes
them as base64, and writes `fonts.js`. After that the app makes zero network
requests — ever.

If you skip step 2 the app still works but uses your system's fallback fonts.

## Build a distributable

```bash
npm run build:mac     # → dist/OTP Vault-*.dmg   (arm64 + x64)
npm run build:win     # → dist/OTP Vault Setup *.exe
npm run build:linux   # → dist/OTP Vault-*.AppImage
npm run build:all     # all three
```

Add icons to `assets/` before building:
- `icon.png`  512×512 (Linux + fallback)
- `icon.icns` (macOS)
- `icon.ico`  (Windows)

## Data storage

| Platform | Path |
|----------|------|
| macOS    | `~/Library/Application Support/otp-vault/otp-accounts.json` |
| Windows  | `%APPDATA%\otp-vault\otp-accounts.json` |
| Linux    | `~/.config/otp-vault/otp-accounts.json` |

## Security

| Property | Detail |
|----------|--------|
| Encryption | AES-256-GCM (authenticated) |
| Key derivation | PBKDF2-SHA256 — 200 000 iterations, 16-byte random salt per secret |
| Verifier | HMAC-SHA256 of a fixed sentinel — detects wrong password vs tampered file |
| Timing | `crypto.timingSafeEqual` — constant-time comparison |
| Password storage | Never written to disk, localStorage, or any persistence layer |
| Node integration | Disabled in renderer (`contextIsolation: true`) |
| Network | Zero outbound requests at runtime |

## File map

```
otp-vault/
├── main.js            Electron main process — all crypto, TOTP, IPC
├── preload.js         Context bridge (window.vault + window.win)
├── index.html         UI — lock screen, vault, cards, modal
├── download-fonts.js  One-time font fetcher → writes fonts.js
├── fonts.js           Generated — base64 woff2 @font-face rules (gitignore this)
├── assets/            App icons
└── package.json       Electron + electron-builder config
```

## Fonts

- **JetBrains Mono** — OTP digits and secret inputs
- **Syne** — UI labels, headings, buttons

Both are SIL Open Font License 1.1 — free to bundle.
