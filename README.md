# LDAP Config Web Interface

A lightweight, mobile-responsive web dashboard for managing an LDAPv3 directory and host network/TLS settings (NTP, DNS, and CA certificates).

Built with **Python 3 + Flask + ldap3** on the backend and vanilla **HTML/CSS/JS** on the frontend (no Node build step required, ideal for ARM64 devices like Armbian/Debian Bookworm).

## Features

- **Group-based Login (RBAC)**: Authenticates users via direct LDAP bind and verifies membership in a configurable admin group (e.g., `cn=ldap-admins,ou=groups,dc=example,dc=local`).
- **Users Management**: List, search, add, edit (`cn`, `givenName`, `sn`, `mail`, `uidNumber`, `gidNumber`, `homeDirectory`, `loginShell`, `description`), reset passwords, and delete users.
- **Service Accounts Management**: Dedicated OU view to list, search, add, edit, rotate passwords, and delete service accounts.
- **Groups Management**: List, search, add, edit, manage members, and delete `groupOfNames`, `groupOfUniqueNames`, and `posixGroup` groups.
- **Directory Browser (Raw LDAP Control)**: Browse the full directory tree, add/edit/delete arbitrary OUs and entries via JSON attribute editing.
- **LDAP Features & Overlays**: View RootDSE capabilities (`supportedExtension`, `supportedControl`, `supportedFeatures`, `supportedSASLMechanisms`, `namingContexts`) and inspect `cn=config` overlays when `config_bind_dn` is configured.
- **NTP Servers**: Manage NTP server lists for `systemd-timesyncd` or `chrony` with strict validation and optional host OS apply.
- **DNS Servers**: Manage DNS nameserver IPs and search domains for `systemd-resolved` or `resolv.conf` with optional host OS apply.
- **CA Certificates**: Upload or paste PEM X.509 CA certificates, inspect metadata (subject, issuer, expiration, SHA-256 fingerprint), set the active LDAP TLS CA, and optionally install system-wide via `update-ca-certificates`.
- **Audit Log**: Records logins, denials, directory edits, password resets, and system changes in `data/audit.jsonl`.
- **Mock Mode**: Built-in in-memory directory backend (`mode: "mock"`) for offline testing and demos without a live LDAP server.
- **Security**: CSRF tokens on all mutating endpoints, `HttpOnly`/`SameSite=Lax` sessions, per-IP login rate limiting, redacted password fields in API responses.
- **Responsive UI**: Works cleanly on desktop and mobile with a collapsible navigation drawer and custom SVG icon.

## Quick Start (Local / Mock Mode)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp config.example.json config.json
# For local testing without an LDAP server:
export LDAP_UI_MODE=mock
export LDAP_UI_MOCK_ADMIN_PASSWORD='ChangeMe123!'
python3 app.py
```

Open `http://localhost:8443` and sign in with:
- **Username**: `admin`
- **Password**: `ChangeMe123!` (or the value of `LDAP_UI_MOCK_ADMIN_PASSWORD`)

> Note: `alice` (`AlicePass123!`) is seeded in mock mode **without** membership in `cn=ldap-admins,...` so you can verify group-based access denial (HTTP 403).

## Production / Live LDAP Configuration

Edit `config.json` (or pass environment variables) to connect to your LDAP server:

| Env Variable | Config Path | Description |
| --- | --- | --- |
| `LDAP_UI_MODE` | `mode` | `ldap` (default) or `mock` |
| `LDAP_UI_SECRET_KEY` | `secret_key` | Strong random hex key for Flask sessions |
| `LDAP_URI` | `ldap.uri` | e.g., `ldaps://ldap.example.local:636` |
| `LDAP_BASE_DN` | `ldap.base_dn` | Base DN, e.g., `dc=example,dc=local` |
| `LDAP_BIND_DN` | `ldap.bind_dn` | Service bind DN for directory searches |
| `LDAP_BIND_PASSWORD` | `ldap.bind_password` | Service bind password |
| `LDAP_ADMIN_GROUP_DN` | `ldap.admin_group_dn` | Required group DN for web UI login |
| `LDAP_UI_APPLY_SYSTEM` | `system.apply_changes` | `true` to write NTP/DNS/CA files and reload services on host |

> Set `system.apply_changes: false` (default) if running unprivileged or inside a container without host systemd access. Changes are still validated, persisted in `config.json`, and previewed.

## Docker Image

Published on Docker Hub: [hub.docker.com/r/otihoith/ldap-config-web-interface](https://hub.docker.com/r/otihoith/ldap-config-web-interface)

### Pull the Image

```bash
docker pull otihoith/ldap-config-web-interface:latest
```

### Run with Docker

```bash
cp config.example.json config.json
docker run -d \
  --name ldap-config-ui \
  --restart unless-stopped \
  -p 8443:8443 \
  -v "$(pwd)/config.json:/app/config.json" \
  -v "$(pwd)/data:/app/data" \
  otihoith/ldap-config-web-interface:latest
```

### Run with Docker Compose

```bash
cp config.example.json config.json
docker compose pull
docker compose up -d
```

To build locally instead of pulling from Docker Hub, run:

```bash
docker compose up -d --build
```

## Deploying to `charles-nano-2-desktop`

A systemd unit and deploy script are included:

```bash
chmod +x deploy/deploy.sh
./deploy/deploy.sh charles-nano-2-desktop
```

## Running Tests

```bash
.venv/bin/pytest -v
```
