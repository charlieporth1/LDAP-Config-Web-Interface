# AI Changelog

## 2026-12-25 — Initial Implementation

### Added
- **Backend (`app.py`, `backend/`)**:
  - `backend/config.py`: JSON configuration loader/saver with environment variable overrides, atomic writes (`chmod 600`), secret redaction, and JSONL audit log helpers.
  - `backend/ldap_client.py`:
    - `LiveLDAPBackend` powered by `ldap3` supporting LDAPS/StartTLS, custom CA certs, group-gated bind authentication, CRUD for users/service accounts/groups, password modification (extended op + SSHA fallback), raw DN entry management, RootDSE capability inspection, and `cn=config` overlay inspection.
    - `MockDirectoryBackend` in-memory directory for offline testing and demos (seeded with `admin` in `ldap-admins`, non-admin `alice`, sample service account `svc-grafana`, and sample groups).
  - `backend/system_ops.py`: Validation, rendering, and optional host application for NTP (`systemd-timesyncd` / `chrony`), DNS (`systemd-resolved` / `resolv.conf`), and PEM CA certificate inspection/storage/system installation.
  - `app.py`: Flask REST API serving the dashboard and static UI with CSRF protection, session cookies, and per-IP login rate limiting.
- **Frontend (`static/`)**:
  - `static/index.html`, `static/styles.css`, `static/app.js`, `static/icon.svg`, `static/favicon.ico`: Dark-themed, mobile-responsive single-page dashboard covering Login, Dashboard, Users, Service Accounts, Groups, Directory Browser, LDAP Features, NTP Servers, DNS Servers, CA Certificates, Audit Log, and Settings. Includes a multi-resolution `.ico` favicon (16/32/48/64px) served at `/favicon.ico`.
- **Deployment & Config**:
  - `requirements.txt`, `config.example.json`, `.gitignore`
  - `Dockerfile`, `docker-compose.yml`
  - `deploy/ldap-config-ui.service`, `deploy/deploy.sh`
- **Tests**:
  - `tests/test_app.py`: Automated pytest suite covering auth/RBAC, CSRF enforcement, users/service accounts/groups/passwords CRUD, raw directory browser, LDAP features, NTP/DNS validation, CA upload rejection, and audit log recording.
- **Documentation**:
  - `README.md`, `AI-Changelog.md`

### Deployment Status (`charles-nano-2-desktop`)
- Host `charles-nano-2-desktop` is reachable on Tailscale (`100.87.29.115`) running `Armbian 26.11.10 bookworm`.
- Automated SSH deployment was blocked by remote PAM access control: `/usr/local/lib/security/pam_host_acl.py failed: exit code 13` (`Connection closed by 100.87.29.115 port 22`).
- Ready to deploy via `./deploy/deploy.sh charles-nano-2-desktop` once credentials/host ACL access is resolved.

### Updated
- Added Docker Hub reference (`https://hub.docker.com/r/otihoith/ldap-config-web-interface`) and `docker pull` / `docker run` / `docker compose pull` instructions to `README.md`.
- Set `image: otihoith/ldap-config-web-interface:latest` in `docker-compose.yml`.
