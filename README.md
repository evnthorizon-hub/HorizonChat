# HorizonChat

[![Latest Release](https://img.shields.io/badge/release-v1.0.0-7c3aed?style=flat-square)](https://github.com/evnthorizon-hub/HorizonChat/releases/tag/v1.0.0)
[![Android](https://img.shields.io/badge/Android-API%2024%2B%20(Target%2036)-3ddc84?style=flat-square&logo=android&logoColor=white)](https://github.com/evnthorizon-hub/HorizonChat/releases/download/v1.0.0/HorizonChat-v1.0.0-release.apk)
[![E2EE](https://img.shields.io/badge/E2EE-X3DH%20%2B%20Double%20Ratchet-6366f1?style=flat-square)](#security-and-e2ee)
[![Frontend](https://img.shields.io/badge/Frontend-React%2019%20%7C%20TypeScript%20%7C%20Capacitor%208-38bdf8?style=flat-square)](#technology-stack)
[![Backend](https://img.shields.io/badge/Backend-FastAPI%20%7C%20SQLite%20WAL-10b981?style=flat-square)](#technology-stack)

**HorizonChat** is a login-free, anonymous 1-to-1 end-to-end encrypted (E2EE) real-time messaging application for Web, PWA, and Android (Capacitor).

It is designed for private, invite-only conversations without accounts, phone numbers, or email addresses. Cryptographic identities and message encryption keys are generated and stored locally on each device, while the backend acts strictly as an encrypted relay and synchronization layer that never has access to message plaintext or private keys.

---

## Table of Contents

- [Key Features](#key-features)
- [Latest Release & Android APK Download](#latest-release--android-apk-download)
- [Technology Stack](#technology-stack)
- [Architecture Overview](#architecture-overview)
- [Security and E2EE](#security-and-e2ee)
- [Prerequisites](#prerequisites)
- [Local Development Setup](#local-development-setup)
- [Environment Configuration](#environment-configuration)
- [Running Tests & Production Builds](#running-tests--production-builds)
- [Project Limitations](#project-limitations)
- [Contributing](#contributing)

---

## Key Features

### Privacy & End-to-End Encryption
- **Anonymous Device Sessions:** No registration, email, or phone number required—sessions initialize locally with a random display name, customizable SVG avatar, and SHA-256-hashed bearer token on the server.
- **E2EE v2 (X3DH + Double Ratchet):** Per-message forward secrecy and post-compromise recovery using X25519, Ed25519, HKDF-SHA256, and AES-256-GCM, with per-attachment random AES-256-GCM file keys.
- **Contact Verification:** Two-party 60-digit Safety Numbers (`HC-SN-v2`) and SHA-256 public-key fingerprints with Trust-On-First-Use (TOFU) pinning and explicit key-change alerts that pause messaging until reviewed.
- **Multi-Device Linking (up to 4 devices):** Link companion devices via QR/pairing code with Ed25519-signed device certificate chains, encrypted multi-target fanout (`e2ee:v2:m:`), encrypted recent-history transfer, and device revocation.
- **Optional Private Server Access Key:** Gate new session creation and device linking behind a shared `HORIZON_SERVER_ACCESS_KEY` for invite-only self-hosted deployments.

### Real-Time Messaging & Media
- **1-to-1 Invite Rooms:** Create private rooms and invite a peer via room code, direct `?join=<code>` link, or scannable QR code (strictly capped at 2 participants per room).
- **Rich Encrypted Media:**
  - Encrypted images (`PNG`, `JPEG`, `WEBP`, `GIF`, up to 2 MB raw)
  - Encrypted voice notes with live waveform playback (`WEBM`, `OGG`, `WAV`, `MP4`, `MPEG`, up to 5 MB raw)
  - Encrypted GIFs (built-in offline open-source GIFs + keyless Wikimedia Commons search, up to 3 MB raw)
  - Encrypted stickers (bundled offline Google Noto Animated WebP, Microsoft Fluent 3D PNG, and HorizonChat Originals with favorites & search, up to 512 KB raw)
- **Full Unicode Emoji Keyboard:** 9 standard Unicode categories, fast search, skin-tone selector & long-press 6-tone variations, and persisted recent/frequently used lists.
- **Interactive Messaging Controls:** Quoted replies, emoji reactions, live typing indicators, online presence, and Sent / Delivered / Read receipts.
- **Authorized Message & Conversation Deletion:** Supports **Delete for me** (hides only on the user's own devices) and **Delete for everyone** (sender-only with confirmation dialog and `"This message was deleted"` tombstone), plus per-user conversation deletion synchronized across linked devices.

### Persistence, Navigation & Mobile UX
- **Persistent Chat History:** Conversations, sequence-paginated history (`after_seq` / `before_seq`), offline snapshots, and encrypted local IndexedDB decryption caches survive browser refreshes, reconnects, and app restarts.
- **Web & Android Navigation:** Browser History API Back/Forward navigation (`/?room=<id>`), per-room unsent draft persistence, Home navigation, and native Android hardware Back button handling (`@capacitor/app`).
- **Responsive Mobile & Desktop UI:** Single-pane mobile layout (chat list vs. active conversation) down to 320px viewports, viewport-bounded native `<dialog>` modals and `[popover]` menus, and a full split-pane desktop layout.
- **Content-Free Offline Notifications:** Optional Firebase Cloud Messaging (FCM HTTP v1) for Android and VAPID Web Push (`RFC 8030 / 8292 / 8291`) for browsers/PWAs sending generic `"New message"` alerts with zero message content.
- **1-to-1 Voice Calling, In-Call Screen Sharing & Call History:** WebRTC DTLS-SRTP voice calls with authenticated signaling, native Android `MediaProjection` screen sharing with single-owner enforcement and zero-backlog viewer Pause/Resume synchronization, and persistent deduplicated call-history entries inside chat timelines.

---

## Latest Release & Android APK Download

| Field | Value |
| :--- | :--- |
| **Latest Version** | **v1.0.0** (`versionCode: 8`) |
| **Release Page** | https://github.com/evnthorizon-hub/HorizonChat/releases/tag/v1.0.0 |
| **Android APK Direct Download** | https://github.com/evnthorizon-hub/HorizonChat/releases/download/v1.0.0/HorizonChat-v1.0.0-release.apk |
| **Package ID** | `com.horizonchat.app` |
| **Android Compatibility** | Android 7.0+ (`minSdkVersion 24`, `targetSdkVersion 36`) |
| **APK Signing** | Signed release APK (APK Signature Scheme v2 & v3, cert SHA-256 `786acd5892f1b9d74d3ec9e7c08344100b5b72bf63f1079d96e0df62274f4863`) |
| **APK SHA-256** | `3812E79F206D348D93F6616A8D3FA7E5BAC6C8D1584ED7942956A699A725FA48` |

### Verifying the Downloaded APK Checksum

- **Windows (PowerShell):**
  ```powershell
  Get-FileHash -Algorithm SHA256 .\HorizonChat-v1.0.0-release.apk
  ```
- **Linux / macOS:**
  ```bash
  sha256sum HorizonChat-v1.0.0-release.apk
  ```

Compare the output against `3812E79F206D348D93F6616A8D3FA7E5BAC6C8D1584ED7942956A699A725FA48` before installing.

> **Note:** APK binaries are published exclusively as GitHub Release assets and are ignored by Git (`*.apk`, `releases/`).

---

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend UI** | React 19, TypeScript 5.7, Vite 6, Tailwind CSS v4, Lucide React |
| **Client Cryptography** | Web Crypto API (AES-256-GCM, ECDH P-256, HKDF, SHA-256/512), `@noble/curves` (X25519 / Ed25519), `@noble/hashes` (SHA-256 / SHA-512 / HMAC / HKDF) |
| **Client Storage** | IndexedDB (encrypted Signal session, identity, outbox, and decrypted message cache), `localStorage` (UI preferences & metadata snapshots) |
| **Mobile Wrapper** | Capacitor 8 (`@capacitor/core`, `@capacitor/android`, `@capacitor/app`, `@capacitor/push-notifications`), Android Gradle (compileSdk/targetSdk 36) |
| **Media & Identity Assets** | `emoji-picker-react` (Unicode data), `@dicebear/*` SVG avatar collections, `qrcode`, bundled open-source Noto Animated & Microsoft Fluent 3D assets |
| **Backend Relay** | Python 3, FastAPI (`>=0.115.0`), Uvicorn (`>=0.32.0`), Pydantic (`>=2.10.0`), `cryptography` (`>=44.0.0`), SQLite (WAL mode) |
| **Testing** | Vitest 3, Testing Library (`@testing-library/react`), `fake-indexeddb`, jsdom, Pytest, `pytest-asyncio`, HTTPX |
| **Production Templates** | Caddy (`Caddyfile` with CSP/HSTS/reverse proxy), `systemd` (`horizonchat.service`) |

---

## Architecture Overview

```text
+--------------------------------------------------+         HTTPS (REST) & WSS (Real-Time)         +---------------------------------------------+
|  Web / PWA / Android Capacitor Client            | <--------------------------------------------> |  FastAPI Relay Backend (Single Worker)      |
|                                                  |                                                |                                             |
|  - React 19 + TypeScript UI                      |   REST: /api/session, /api/rooms,              |  - Session & Room Authorization             |
|  - E2EE v2 Engine (X3DH + Double Ratchet)        |         /api/rooms/{id}/messages,              |  - Envelope Structure & Key Validation      |
|  - E2EE v1 Legacy Compatibility (ECDH P-256)     |         /api/rooms/{id}/media,                 |  - Sliding-Window Rate Limiter              |
|  - IndexedDB (AES-GCM encrypted local stores)    |         /api/session/prekey-bundle,            |  - In-Memory WebSocket Room Manager         |
|  - History API + Capacitor Hardware Back         |         /api/devices/link/*                    |  - Content-Free Push Dispatch (FCM / VAPID) |
|                                                  |   WS:   /ws/{room_id}                          |  - SQLite Database (WAL Mode, Ciphertext)   |
+--------------------------------------------------+                                                +---------------------------------------------+
```

### Repository Structure

```text
HorizonChat/
├── backend/
│   ├── main.py                # FastAPI REST API, WebSocket relay, envelope validation, push dispatch
│   ├── database.py            # SQLite WAL persistence (users, devices, prekeys, rooms, messages, deletions)
│   ├── requirements.txt       # Python runtime and test dependencies
│   └── tests/
│       └── test_backend.py    # Backend API, WebSocket, E2EE validation, deletion & push tests
├── frontend/
│   ├── src/
│   │   ├── App.tsx            # Core application shell, messaging, WebSocket sync, modals & navigation
│   │   ├── api.ts             # REST/WS client and local snapshot persistence helpers
│   │   ├── signalProtocol.ts  # E2EE v2 (X3DH, Double Ratchet, Safety Number, multi-device fanout)
│   │   ├── crypto.ts          # E2EE v1 ECDH P-256, TOFU key trust, media validation helpers
│   │   ├── navigation.ts      # History API state management & URL helpers
│   │   ├── avatars.tsx        # SVG avatar collections & badge component
│   │   ├── gifProvider.ts     # Bundled open-source GIFs & keyless Wikimedia Commons search
│   │   ├── stickers.ts        # Bundled offline sticker pack catalog
│   │   ├── components/
│   │   │   ├── ComposerMediaPicker.tsx  # Emoji keyboard, GIF picker, and Sticker picker
│   │   │   ├── InviteModal.tsx          # Room invite code, link & QR dialog
│   │   │   └── ProfileModal.tsx         # Identity customization, linked devices & Web Push settings
│   │   └── test/              # Frontend unit & integration tests (App, crypto, navigation)
│   ├── android/               # Capacitor Android Gradle project (com.horizonchat.app)
│   ├── public/                # PWA manifest, service worker, icons, bundled GIFs & stickers
│   ├── capacitor.config.json  # Capacitor app configuration
│   ├── package.json           # Frontend dependencies and npm scripts
│   └── vite.config.ts         # Vite build, dev proxy, and Vitest configuration
├── .env.example               # Documented production/development environment variable template
├── Caddyfile                  # Production reverse-proxy & security-headers template
├── horizonchat.service        # Linux systemd unit template
└── Start_HorizonChat.bat      # Windows one-click local dev launcher
```

---

## Security and E2EE

> **Important Security Notice:** HorizonChat's cryptographic implementation is built using standard primitives (`@noble/curves`, `@noble/hashes`, Web Crypto API), automated tests, and strict envelope validation, but **it has not undergone an independent third-party security audit**. Evaluate your threat model accordingly before relying on it for high-risk or life-critical communications.

### Cryptographic Design
- **E2EE v2 (Default — Signal-Style X3DH + Double Ratchet):**
  - Each device generates a 64-byte identity key (`X25519_pub || Ed25519_pub`), an Ed25519-signed X25519 Signed PreKey, and a pool of One-Time PreKeys uploaded to the relay and replenished automatically when supply drops (`prekeys_low`).
  - Message keys are derived via HMAC-SHA256 chain ratchets and HKDF-SHA256 (`HorizonChat-DR-MSG-v2`) into AES-256-GCM keys + 12-byte IVs bound to structured AAD (room ID, sender/recipient IDs, content type, identity keys, and ratchet header).
  - Media attachments (images, voice notes, GIFs, stickers) are encrypted client-side with per-attachment random 256-bit AES-GCM keys, SHA-256 integrity hashes, and bound AAD before upload.
  - **2-Party Safety Number (`HC-SN-v2`):** Deterministic 60-digit verification number computed over a 106-byte party buffer using 5,200 iterations of SHA-512.
  - **Multi-Device Support:** Companion devices (up to 4 active devices per anonymous identity) are authorized via Ed25519-signed certificate chains, receive per-device encrypted fanout payloads (`e2ee:v2:m:`), and can be cryptographically revoked.
- **Legacy E2EE v1 & Downgrade Protection:**
  - Static ECDH P-256 + HKDF-SHA256 + AES-256-GCM (`e2ee:v1:`) is supported for backward compatibility when `HORIZON_ALLOW_LEGACY_V1_SEND=true`, and can be disabled server-side in greenfield production deployments.
  - Once a peer is observed on E2EE v2, the client pins `minProtocolVersion = 2` and rejects downgrade attempts to v1.
- **Local Key & Cache Protection:**
  - Private keys, Double Ratchet state, outbox entries, and cached decrypted history are stored locally in IndexedDB encrypted under a per-device storage key.
- **Server-Side Hardening:**
  - Session bearer tokens are stored as SHA-256 hashes in SQLite (`database.py`), never in plaintext.
  - WebSocket tokens are passed via `Sec-WebSocket-Protocol` (`horizonchat, bearer.<token>`) rather than URL query parameters.
  - Enforces strict CORS/Origin checks (wildcard `*` rejected), optional `HORIZON_TRUSTED_HOSTS` and `HORIZON_TRUSTED_PROXIES`, sliding-window rate limiting, HTTP body caps (8 MB), and strict ciphertext/base64 envelope validation (`e2ee:v1:`, `e2ee:v2:`, `e2ee:v2:m:`).

### What the Server Can Still See (Metadata)
While the server cannot decrypt message text or media attachments, the relay necessarily observes metadata required for routing and synchronization:
- Anonymous user/device IDs, display names, avatar IDs, and public keys / PreKey bundles
- Room membership, room invite codes, and online presence / typing events
- Message timestamps, sequence numbers, reply references (`reply_to_id`), message types (`text`, `image`, `voice`, `gif`, `sticker`), emoji reactions, delivery/read timestamps, and deletion tombstones

---

## Prerequisites

- **Python:** 3.11+ recommended (verified locally on Python `3.14.7`) with `venv` and `pip`
- **Node.js & npm:** Node.js 20+ recommended (verified locally on Node `v24.16.0` and npm `11.13.0`)
- **Git** (for cloning and contributing)
- **Optional (Android builds only):** Android Studio / Android SDK (API 36, Build-Tools) and JDK 21 for Capacitor Android Gradle builds

---

## Local Development Setup

### 1. Clone the Repository

```bash
git clone https://github.com/evnthorizon-hub/HorizonChat.git
cd HorizonChat
```

### 2. Set Up & Start the Backend (FastAPI)

**Linux / macOS:**
```bash
python3 -m venv backend/.venv
source backend/.venv/bin/activate
pip install -r backend/requirements.txt
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

**Windows (PowerShell):**
```powershell
python -m venv backend\.venv
.\backend\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
.\backend\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Verify the backend health endpoint: `http://127.0.0.1:8000/api/health`

### 3. Set Up & Start the Frontend (Vite + React)

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

*(On Windows PowerShell where script execution policies restrict `npm.ps1`, use `npm.cmd install` and `npm.cmd run dev`.)*

Open **http://localhost:5173** in your browser. Vite automatically proxies `/api/*` and `/ws/*` requests to `http://127.0.0.1:8000` (configurable via `VITE_BACKEND_ORIGIN`).

### One-Click Local Launch (Windows)

After installing Python (`backend\.venv`) and Node (`frontend\node_modules`) dependencies once, Windows users can launch both servers together by running:

```bat
Start_HorizonChat.bat
```

### Building the Android App Locally (Optional)

```bash
cd frontend
npm run build
npx cap sync android
cd android
./gradlew assembleDebug   # or ./gradlew assembleRelease (requires release signing config)
```

Release builds require signing credentials configured outside the repository via `HORIZON_ANDROID_SIGNING_PROPERTIES`, `HORIZON_ANDROID_KEYSTORE_*` environment variables, or a local `android-signing.properties` file (see `frontend/android/app/build.gradle`). Never commit keystores or signing properties files.

---

## Environment Configuration

HorizonChat ships with a documented template in [`.env.example`](.env.example). Copy it to `.env` (for local development) or `/etc/horizonchat/horizonchat.env` (for production `systemd` deployments) and customize as needed—never commit real `.env` files or secrets.

| Variable | Scope | Description |
| :--- | :--- | :--- |
| `HORIZON_ENV` | Backend | Set to `production` to disable `/docs`, `/redoc`, and `/openapi.json` and enforce strict WebSocket Origin validation. |
| `HORIZON_ALLOWED_ORIGINS` | Backend | Comma-separated allowed CORS & WebSocket origins (include `https://localhost,capacitor://localhost` for Android APK clients; `*` is rejected). |
| `HORIZON_SERVER_ACCESS_KEY` | Backend | Optional shared server access key read from the server environment to gate new sessions (`POST /api/session`) and device linking (`POST /api/devices/link/init`). |
| `HORIZON_TRUSTED_HOSTS` | Backend | Optional comma-separated list of allowed `Host` header hostnames. |
| `HORIZON_TRUSTED_PROXIES` | Backend | Optional comma-separated reverse-proxy IPs/CIDRs (e.g., `127.0.0.1,::1`) trusted for `X-Forwarded-For` / `X-Real-IP`. |
| `HORIZON_REQUIRE_WS_ORIGIN` | Backend | Enforces `Origin` header presence on WebSocket handshakes (automatically `true` in production). |
| `HORIZON_DB_PATH` | Backend | Path to the persistent SQLite database file (defaults to `backend/horizonchat.db` locally; use a path outside the repo in production). |
| `HORIZON_SESSION_TTL_SECONDS` | Backend | Anonymous session token lifetime in seconds (default `2592000` = 30 days). |
| `HORIZON_E2EE_V2_ENABLED` | Backend | Enables E2EE v2 (X3DH + Double Ratchet) envelopes (`true` by default). |
| `HORIZON_ALLOW_LEGACY_V1_SEND` | Backend | Allows legacy E2EE v1 sends; set to `false` in greenfield production to require v2 for new messages. |
| `HORIZON_FCM_SERVICE_ACCOUNT_PATH` / `_JSON` | Backend | Optional Firebase service account key path or JSON for content-free Android FCM push alerts. |
| `HORIZON_PUSH_COOLDOWN_SECONDS` | Backend | Minimum cooldown between offline push alerts per device (default `2.0`). |
| `HORIZON_VAPID_PUBLIC_KEY` / `_PRIVATE_KEY` / `_SUBJECT` / `_KEYS_PATH` | Backend | Optional VAPID configuration for content-free PWA Web Push alerts. |
| `VITE_API_BASE_URL` / `VITE_WS_BASE_URL` | Frontend | Optional build-time API and WebSocket origins for split-origin or Capacitor APK builds (leave empty for same-origin web deployments). |
| `VITE_BACKEND_ORIGIN` | Frontend | Optional local Vite dev/preview proxy target (default `http://127.0.0.1:8000`). |

### Private Server Access Key & Rotation

For private, invite-only deployments, configure `HORIZON_SERVER_ACCESS_KEY` strictly in the server environment file (for example `/etc/horizonchat/horizonchat.env`, permissions `0640`, owned by `root:horizonchat`), which is loaded by [`horizonchat.service`](horizonchat.service):

```dotenv
HORIZON_SERVER_ACCESS_KEY=CHANGE_ME_PRIVATE_SERVER_ACCESS_KEY
```

After setting or rotating the key on the server, restart the backend service (`sudo systemctl restart horizonchat`).

- **Server-Side Enforcement:** The backend validates the `X-Horizon-Access-Key` header in constant time (`secrets.compare_digest`) for new session creation (`POST /api/session`) and device-link initialization (`POST /api/devices/link/init`). `GET /api/health` exposes only a boolean `access_key_required` flag and never reveals the key.
- **No APK Rebuild on Rotation:** Web and Android clients prompt for the access key dynamically at runtime and persist it in local client storage; the key is never embedded into the frontend bundle or Android APK. Existing authenticated Bearer sessions remain valid across key rotation, while new devices or fresh sessions authenticate with the updated key.
- **Secret Hygiene:** Keep real `.env` files, local key files (such as `%LOCALAPPDATA%\HorizonChat\secrets\server-access-key.txt`), SSH keys, push credentials, and Android release keystores outside the Git repository. Never commit production keys or server configuration files.

---

## Running Tests & Production Builds

- **Frontend unit & integration tests (Vitest):**
  ```bash
  cd frontend
  npm test
  ```
- **Frontend production build (TypeScript check + Vite bundle):**
  ```bash
  cd frontend
  npm run build
  ```
- **Backend tests (Pytest):**
  ```bash
  # From repository root with backend/.venv active
  pytest backend/tests/test_backend.py -q
  ```

---

## Project Limitations

- **No Independent Security Audit:** The E2EE protocol implementation (`signalProtocol.ts`, `crypto.ts`) has not been audited by an external cryptography or security firm.
- **1-to-1 Channels Only:** Rooms are strictly limited to 2 participants; group chats are not supported.
- **Single-Worker Backend Architecture:** The FastAPI relay uses in-memory WebSocket connection tracking, in-memory rate-limit buckets, and SQLite WAL storage, so production deployments must run with `--workers 1` (see [`horizonchat.service`](horizonchat.service)).
- **Local-Only Identity & Recovery:** Because there are no accounts or server-side key backups, clearing browser/app storage without another linked device permanently removes local encryption keys and decrypted history.
- **Visible Server Metadata:** Routing metadata (room membership, timestamps, reactions, message types, and online status) is visible to the relay server.
- **Repository License:** Bundled third-party media assets carry documented open-source licenses in [`frontend/public/stickers/LICENSE.md`](frontend/public/stickers/LICENSE.md); a top-level repository `LICENSE` file has not yet been added.

---

## Contributing

Contributions, bug reports, and security feedback are welcome:

1. Fork the repository and create a feature or bugfix branch from `main`.
2. Keep changes focused and preserve E2EE guarantees—never send plaintext messages or private keys to the server.
3. Add or update automated tests covering your changes (`frontend/src/test/` and/or `backend/tests/test_backend.py`).
4. Verify all checks pass before opening a pull request:
   - `cd frontend && npm test && npm run build`
   - `pytest backend/tests/test_backend.py -q`
5. Ensure no `.env` files, keystores, signing properties, databases, or APK binaries are included in your commits.
6. Open a pull request describing the motivation, changes, and verification steps.
