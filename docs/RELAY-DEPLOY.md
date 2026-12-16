# AppLock by Biplop Relay — deployment

The AppLock by Biplop relay is the cloud rendezvous between the web
app (PWA) and paired
Windows devices. Devices connect **outbound** to it (SignalR over
WSS); no inbound ports or port forwarding on any PC. The relay holds
accounts, device registry, presence, and audit — never a device
master password, and it cannot unlock a PC by itself (unlock
passwords transit inside ECDSA-signed, 60-second command envelopes
and are verified only by the local Windows service, with lockout).

This guide covers the **self-hosted** ASP.NET relay. For the
completely free, no-card default (Cloudflare Workers, already
deployed for production), see [CLOUDFLARE-RELAY.md](CLOUDFLARE-RELAY.md).

## Requirements

- **HTTPS is mandatory in production.** Session cookies, pairing
  codes, device credentials, and unlock passwords all transit this
  connection. Terminate TLS at a reverse proxy (Caddy, nginx) or the
  platform (Fly.io), and only expose the relay through it.
- **Exactly one relay instance** per data directory. State is a JSON
  file (`relay-data.json`) plus the command-signing key
  (`signing-key.pem`) in the data directory — deliberately simple for
  single-admin/family/team scale; there is no multi-instance mode.
- Back up the data directory. Losing `signing-key.pem` (or rotating
  it) means paired agents reject commands until re-paired.

## Option A — Docker Compose on a small VPS

```bash
git clone <this-repo> && cd SecureAppLockerbybiplop
docker compose up -d --build
curl http://127.0.0.1:8080/healthz   # {"status":"ok","needsSetup":true}
```

Compose binds `127.0.0.1:8080` only. Put Caddy in front for
automatic HTTPS, e.g. `Caddyfile`:

```
relay.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Then set `RELAY_TRUST_PROXY: "true"` in `docker-compose.yml` (the
relay port is then reachable only through the proxy, so trusting
`X-Forwarded-For`/`X-Forwarded-Proto` is safe) and
`docker compose up -d` again.

## Option B — Fly.io (or similar container platform)

```bash
fly launch --dockerfile SecureAppLocker.Relay/Dockerfile --no-deploy
fly volumes create relay_data --size 1
# fly.toml: mount relay_data at /data, internal_port 8080, force_https
fly secrets set RELAY_TRUST_PROXY=true
fly deploy
```

The platform terminates TLS and routes only to the container port,
so `RELAY_TRUST_PROXY=true` is correct there.

## Option C — local development (no Docker)

```bash
dotnet run --project SecureAppLocker.Relay
# http://localhost:5000 (or ASPNETCORE_URLS); data in
# SecureAppLocker.Relay/bin/.../data unless RELAY_DATA_DIR is set.
```

Plain HTTP is acceptable only on localhost for development. The
session cookie's `Secure` flag follows the request scheme, so behind
a TLS proxy (with `RELAY_TRUST_PROXY=true`) cookies are Secure-only.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `ASPNETCORE_URLS` | `http://+:8080` in Docker | Listen address/port |
| `RELAY_DATA_DIR` | `<app>/data` (`/data` in Docker) | State + signing key directory |
| `RELAY_TRUST_PROXY` | unset (off) | `true` = trust `X-Forwarded-*` (only behind your proxy) |
| `RELAY_SIGNING_KEY_PEM` | unset | Pin the ECDSA command-signing key (PEM, `\n`-escaped) instead of `signing-key.pem` |

## First admin + pairing a PC

1. Open the relay URL. First visit asks you to **create the admin
   account** (username + password ≥ 10 chars). There is no public
   sign-up after that; the admin creates all other users.
2. In the web app: **Pair device** → choose the user the PC belongs
   to and their permissions (view / lock / unlock) → **Generate
   pairing code** (one-time, 10-minute expiry).
3. On the Windows PC (Remote Agent service installed/running):
   Manager → Protection → **Remote Access** → enter the relay address
   (`https://relay.example.com`) and the code → **Pair this PC**.
4. The PC appears in the web app device list within a few seconds,
   with live locked/unlocked/offline status. Lock is one tap;
   Unlock asks for that PC's master password + duration.

## User management

Admin → **Users**: create users (role Admin/User), disable, reset
passwords (signs them out everywhere), delete. Per-device assignment
and permissions live under each device card's **Manage** section.
Admins see and control every device; users only see devices assigned
to them, with the permissions granted. **Activity** shows the audit
log (admin: everything; users: their own actions).

Revoking: device card → Manage → **Unpair device** kills the device
credential immediately and tells the agent to clear its pairing.
Re-pairing is just a fresh code.

## Security notes

- Account passwords: PBKDF2-HMAC-SHA256, 600k iterations. Sessions,
  device credentials, pairing codes: stored as SHA-256 hashes only.
- Login and pairing are rate-limited per IP (10 / 5 min); the local
  service lockout also applies to remote unlock attempts.
- Commands are ECDSA P-256 signed by the relay key agents pin at
  pairing, expire in ≤ 60 s, and carry single-use nonces (replay
  cache on the agent). Offline devices fail fast; unlocks are never
  queued.
- A compromised relay database alone cannot forge commands (no
  signing key) or unlock PCs (no master passwords). A fully
  compromised relay host could send lock commands and observe unlock
  passwords in transit — hence HTTPS + a host you control, and the
  planned payload-encryption-to-device-key hardening in DESIGN.md.
