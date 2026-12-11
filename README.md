# webssh

> [English](README.md) · [Українська](README.uk.md)

A self-hosted web SSH client built for teams that need browser-based terminal access to a shared host without handing out SSH keys. Users sign in with their own web accounts (with TOTP 2FA) and get a full interactive PTY right in the browser — while the target SSH username, private key, and passphrase remain strictly server-side.

## Features

### Terminal & Mobile Experience
- **Full interactive PTY** powered by xterm.js 6 over binary WebSocket frames (no UTF-8 chunk corruption on multibyte characters).
- **Resilient reconnect (detach/reattach):** if a connection drops (mobile network switch, backgrounded tab, Wi-Fi hiccup), the server keeps the PTY alive for `DETACH_GRACE_MS` (default 120s), buffers missed output in a ring buffer (`REPLAY_BUFFER_BYTES`, default 256 KiB), and replays it automatically when the client reconnects.
- **Mobile-first ergonomics:** `visualViewport`-aware layout, touch keybar (`Esc`, `Tab`, sticky `Ctrl`, arrows, `^C`), custom momentum touch-scrolling, long-press context menu, and adjustable font size (`Ctrl+Shift+=` / `Ctrl+Shift+-`).
- **In-browser tools:** terminal search (`Ctrl+Shift+F`), clickable URLs, client-side session log download (never stored on the server), 4 Catppuccin themes (Mocha, Macchiato, Frappé, Latte), and 3 UI languages (English, Ukrainian, Russian).
- **Zero-bundler frontend:** vanilla ES modules + xterm.js served directly from `node_modules` with `Cache-Control: no-cache` + ETag.

### Administration & Auditing
- **Users management:** paginated user list, creation with generated one-time or manual passwords, password reset, TOTP reset, and reversible deactivation (accounts are never hard-deleted so audit history stays intact; the last active admin cannot be disabled).
- **Live sessions monitor:** view all active and detached terminal sessions (user, state, timestamps, traffic, IP) and terminate any session on the spot.
- **SSH host configuration:** configure host, port, SSH user, OpenSSH/PEM private key (paste or file upload), and optional passphrase. Built-in **Test connection** probe runs from inside the container with the exact configured key.
- **Audit log:** filterable by actor, action prefix, and outcome; paginated; automatically pruned by `AUDIT_RETENTION_DAYS`. Terminal contents are never logged (to avoid capturing `sudo` passwords).

### Security Architecture
- **2FA (TOTP):** mandatory for admins (`TOTP_REQUIRED_FOR_ADMIN=1`), optional for regular users via `/account`. Includes built-in zero-dependency SVG QR code generation, replay protection per time step, and 10 single-use recovery codes (SHA-256 hashed).
- **Secrets at rest:** user passwords use bcrypt (cost 12); TOTP secrets and SSH passphrases are encrypted with AES-256-GCM bound to row/column AAD; the SSH private key lives on disk with `0600` permissions and is never returned by any API.
- **Zero-downtime key rotation:** encrypted blobs carry a version and `keyId`; rotate `ENCRYPTION_KEY` live with `ENCRYPTION_KEY_PREVIOUS` and `npm run rotate-key`.
- **Hardened transport & web layer:** `httpOnly` + `Secure` + `__Host-` session cookies, `X-CSRF-Token` on all mutating API requests, strict `Origin` validation on WebSocket upgrade (anti-CSWSH), strict CSP (`default-src 'none'`), IP rate limiting + exponential account lockout, optional `IP_ALLOWLIST`, TOFU + strict SSH host-key verification, and read-only container rootfs with `cap_drop: ALL`.

## Requirements

- Docker and Docker Compose v2
- An external HTTPS reverse proxy (Nginx, Nginx Proxy Manager, Traefik, Caddy, Cloudflare Tunnel, etc.) with WebSocket support for `/ws/*`

Node.js is not required on the host — everything runs in a single container.

## Installation

### 1. Clone and configure environment

```bash
git clone https://github.com/scatari69/webssh.git
cd webssh
cp .env.example .env
```

Generate the two required secrets and add them to `.env`:

```bash
openssl rand -base64 48   # -> SESSION_SECRET
openssl rand -base64 32   # -> ENCRYPTION_KEY (exactly 32 bytes decoded)
```

Set the public address and reverse proxy settings in `.env`:

```ini
PORT=3000
BIND_HOST=127.0.0.1
TRUSTED_PROXIES=
TRUST_PROXY_HOPS=1
PUBLIC_ORIGIN=https://webssh.example.com
```

> If your reverse proxy runs on another host/network, set `BIND_HOST=0.0.0.0` (or the VPN/LAN interface IP) and lock `TRUSTED_PROXIES` to the exact IP/CIDR of your proxy — direct requests from any other IP will be rejected with `403`.
>
> `PUBLIC_ORIGIN` must match the exact URL users open in their browser (scheme, host, and non-default port). It is checked against the `Origin` header on WebSocket upgrade.
>
> All secrets can also be mounted as files via `<NAME>_FILE` (Docker secrets), which is preferred in production over plain environment variables.

### 2. Prepare data directories

SQLite data (`./data`) and the SSH private key (`./keys`) are bind-mounted from the project directory. The container runs as unprivileged UID `10001`, so create and grant ownership once:

```bash
mkdir -p data keys
sudo chown -R 10001:10001 data keys
sudo chmod 700 data keys
```

### 3. Start the container

```bash
docker compose up -d --build
```

Verify health:

```bash
docker compose ps
curl http://127.0.0.1:3000/api/health   # {"status":"ok"}
```

### 4. Configure your reverse proxy

Forward HTTPS traffic to `http://<docker-host>:3000` and ensure:
- `X-Forwarded-For` and `X-Forwarded-Proto` headers are passed through;
- WebSocket upgrade headers (`Upgrade`, `Connection`) are enabled for `/ws/*`;
- `TRUST_PROXY_HOPS` in `.env` matches the exact number of proxies in front of the app (e.g. `1` for Nginx, `2` for Cloudflare -> Nginx).

### 5. First login & SSH host setup

On first boot, an initial administrator account (`ADMIN_INITIAL_USERNAME`, default `admin`) is created. If `ADMIN_INITIAL_PASSWORD` was left empty, a random password is generated and printed **once** to the container logs:

```bash
docker compose logs app | grep -A4 'Создан администратор'
```

1. Open `https://webssh.example.com/login`, sign in as `admin`, scan the QR code to enroll TOTP, and save your 10 recovery codes.
2. Open `/admin` -> **SSH Host**, enter the target host, port, SSH username, and private key (OpenSSH or classic PEM; convert PKCS#8 with `ssh-keygen -p -f key -m PEM`).
   - Note: `127.0.0.1` inside the container refers to the container itself — to reach the Docker host, use its LAN IP or the Docker bridge gateway IP.
3. Click **Test connection** to verify reachability and key authentication from inside the container, then save.
4. Create regular user accounts in `/admin` -> **Users**.

## Operations

### Updating

```bash
git pull
docker compose up -d --build
docker image prune -f
```

### Backups

Stop the container briefly so SQLite is copied cleanly, and always back up `.env` (without `ENCRYPTION_KEY`, encrypted DB fields cannot be decrypted):

```bash
docker compose stop app
tar czf webssh-backup-$(date +%F).tar.gz data keys .env
docker compose start app
```

### Zero-downtime `ENCRYPTION_KEY` rotation

1. Move your current `ENCRYPTION_KEY` / `ENCRYPTION_KEY_ID` to `ENCRYPTION_KEY_PREVIOUS` / `ENCRYPTION_KEY_PREVIOUS_ID`.
2. Set a new `ENCRYPTION_KEY` and increment `ENCRYPTION_KEY_ID` (e.g. `1` -> `2`), then restart `app`.
3. Re-encrypt all stored TOTP secrets and the SSH passphrase atomically:
   ```bash
   docker compose exec app npm run rotate-key
   ```
4. Remove `ENCRYPTION_KEY_PREVIOUS` and `ENCRYPTION_KEY_PREVIOUS_ID` and restart `app`.

### Development & Testing

```bash
# Live reload in Docker (mounts source code)
docker compose -f docker-compose.yml -f docker-compose.dev.yml up

# Unit & integration tests
docker compose run --rm app npm test
# Or locally with Node >= 20:
cd server && npm ci && npm test
```

> Do not rename `docker-compose.dev.yml` to `docker-compose.override.yml`: Compose loads overrides automatically, which would set `NODE_ENV=development` in production and disable `Secure` / `__Host-` session cookies.

## Ideas for Further Development

1. **Multiple SSH hosts & access policies** — manage a catalog of target servers and bind specific users or groups to specific hosts instead of a single shared host.
2. **Per-user SSH identity (SSH CA certificates)** — issue short-lived SSH certificates per web user so the target OS natively isolates and logs actions by individual user.
3. **Passkeys / WebAuthn** — support hardware security keys (YubiKey) and platform authenticators alongside or in place of password + TOTP.
4. **Integrated SFTP file transfer** — lightweight upload/download drawer over the same SSH connection for moving files beyond the 64 KiB terminal paste limit.
5. **Audit log export & external alerting** — export filtered audit logs as CSV/JSON and send webhook notifications on critical events (SSH host key mismatch, admin password reset, repeated lockouts).
6. **Multi-tab / split-pane workspace** — open multiple terminal tabs within one browser window (bounded by `MAX_SESSIONS_PER_USER`).
7. **Opt-in session recording (asciicast v2)** — optional compliance recording with an explicit on-screen indicator when enabled.

## License

Non-commercial use, modification, and redistribution are permitted (including for organizations). Commercial use or embedding into other products/services requires written permission from the copyright holder. See [LICENSE](LICENSE) for full terms.
