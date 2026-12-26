"""LDAP Config Web Interface - Flask application entrypoint."""

from __future__ import annotations

import secrets
import time
from collections import defaultdict
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import Flask, jsonify, request, send_from_directory, session

from backend.config import append_audit, load_config, read_audit, redact_config, save_config
from backend.ldap_client import DirectoryError, get_backend, reset_mock_backend
from backend.system_ops import (
    apply_dns_config,
    apply_ntp_config,
    delete_stored_ca,
    list_stored_cas,
    save_ca_certificate,
    validate_dns_servers,
    validate_domains,
    validate_ntp_servers,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="/static")
_initial_cfg = load_config()
app.config["SECRET_KEY"] = _initial_cfg["secret_key"]
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(_initial_cfg.get("session_cookie_secure", False))
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB max upload (CA certs)

# Simple in-memory login rate limiter (per IP)
_login_attempts: dict[str, list[float]] = defaultdict(list)
_RATE_WINDOW_SEC = 300
_RATE_MAX_ATTEMPTS = 12


def _check_rate_limit(ip: str) -> bool:
    now = time.time()
    recent = [t for t in _login_attempts[ip] if now - t < _RATE_WINDOW_SEC]
    _login_attempts[ip] = recent
    return len(recent) < _RATE_MAX_ATTEMPTS


def _record_login_failure(ip: str) -> None:
    _login_attempts[ip].append(time.time())


def _current_actor() -> str:
    user = session.get("user")
    if isinstance(user, dict):
        return user.get("uid") or user.get("dn") or "unknown"
    return "anonymous"


def _ensure_csrf_token() -> str:
    tok = session.get("csrf_token")
    if not tok:
        tok = secrets.token_urlsafe(24)
        session["csrf_token"] = tok
    return tok


def require_auth(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if not session.get("user"):
            return jsonify({"error": "Authentication required."}), 401
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            expected = session.get("csrf_token")
            supplied = request.headers.get("X-CSRF-Token")
            if not expected or not supplied or not secrets.compare_digest(expected, supplied):
                return jsonify({"error": "Invalid or missing CSRF token."}), 403
        return fn(*args, **kwargs)

    return wrapper


@app.errorhandler(DirectoryError)
def handle_directory_error(exc: DirectoryError) -> Any:
    return jsonify({"error": str(exc)}), exc.status_code


@app.errorhandler(ValueError)
def handle_value_error(exc: ValueError) -> Any:
    return jsonify({"error": str(exc)}), 400


@app.get("/")
def index() -> Any:
    return send_from_directory(STATIC_DIR, "index.html")


@app.get("/favicon.ico")
def favicon() -> Any:
    return send_from_directory(STATIC_DIR, "favicon.ico", mimetype="image/x-icon")


@app.get("/api/health")
def health() -> Any:
    cfg = load_config()
    return jsonify({"ok": True, "mode": cfg.get("mode", "ldap")})


# ---------------------------------------------------------------------------
# Authentication (group-gated)
# ---------------------------------------------------------------------------


@app.get("/api/auth/me")
def auth_me() -> Any:
    cfg = load_config()
    user = session.get("user")
    if not user:
        return jsonify(
            {
                "authenticated": False,
                "mode": cfg.get("mode", "ldap"),
                "admin_group_dn": cfg["ldap"].get("admin_group_dn", ""),
            }
        )
    return jsonify(
        {
            "authenticated": True,
            "user": user,
            "csrf_token": _ensure_csrf_token(),
            "mode": cfg.get("mode", "ldap"),
            "admin_group_dn": cfg["ldap"].get("admin_group_dn", ""),
        }
    )


@app.post("/api/auth/login")
def auth_login() -> Any:
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()
    if not _check_rate_limit(ip):
        return jsonify({"error": "Too many failed login attempts. Try again later."}), 429

    payload = request.get_json(silent=True) or {}
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""
    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    cfg = load_config()
    backend = get_backend(cfg)
    try:
        user = backend.authenticate(username, password)
    except DirectoryError as exc:
        _record_login_failure(ip)
        append_audit(username, "login", cfg["ldap"].get("admin_group_dn", ""), "denied", str(exc))
        raise

    session.clear()
    session["user"] = user
    csrf = _ensure_csrf_token()
    append_audit(user["uid"], "login", user["dn"], "ok", "Authenticated via admin group")
    return jsonify({"authenticated": True, "user": user, "csrf_token": csrf, "mode": cfg.get("mode", "ldap")})


@app.post("/api/auth/logout")
def auth_logout() -> Any:
    actor = _current_actor()
    session.clear()
    append_audit(actor, "logout", "", "ok")
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Dashboard / Status / Audit / Features
# ---------------------------------------------------------------------------


@app.get("/api/dashboard")
@require_auth
def dashboard() -> Any:
    cfg = load_config()
    backend = get_backend(cfg)
    status = backend.status()
    return jsonify(
        {
            "ldap": status,
            "system": {
                "apply_changes": cfg["system"].get("apply_changes", False),
                "ntp_backend": cfg["system"].get("ntp_backend", "timesyncd"),
                "ntp_servers": cfg["system"].get("ntp_servers", []),
                "dns_backend": cfg["system"].get("dns_backend", "resolved"),
                "dns_servers": cfg["system"].get("dns_servers", []),
                "dns_search_domains": cfg["system"].get("dns_search_domains", []),
                "ca_cert_path": cfg["ldap"].get("ca_cert_path", ""),
                "ca_count": len(list_stored_cas()),
            },
            "recent_audit": read_audit(15),
        }
    )


@app.get("/api/features")
@require_auth
def get_features() -> Any:
    cfg = load_config()
    return jsonify(get_backend(cfg).get_features())


@app.get("/api/audit")
@require_auth
def get_audit() -> Any:
    limit = int(request.args.get("limit", 100))
    return jsonify({"entries": read_audit(limit)})


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


@app.get("/api/users")
@require_auth
def list_users() -> Any:
    q = request.args.get("q", "")
    return jsonify({"items": get_backend(load_config()).list_users(q)})


@app.post("/api/users")
@require_auth
def create_user() -> Any:
    data = request.get_json(silent=True) or {}
    entry = get_backend(load_config()).create_user(data)
    append_audit(_current_actor(), "user.create", entry["dn"], "ok")
    return jsonify(entry), 201


@app.put("/api/users/<path:dn>")
@require_auth
def update_user(dn: str) -> Any:
    data = request.get_json(silent=True) or {}
    entry = get_backend(load_config()).update_user(dn, data)
    append_audit(_current_actor(), "user.update", dn, "ok")
    return jsonify(entry)


@app.post("/api/users/<path:dn>/password")
@require_auth
def set_user_password(dn: str) -> Any:
    data = request.get_json(silent=True) or {}
    get_backend(load_config()).set_password(dn, data.get("password") or "")
    append_audit(_current_actor(), "user.password", dn, "ok")
    return jsonify({"ok": True})


@app.delete("/api/users/<path:dn>")
@require_auth
def delete_user(dn: str) -> Any:
    get_backend(load_config()).delete_entry(dn)
    append_audit(_current_actor(), "user.delete", dn, "ok")
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Service Accounts
# ---------------------------------------------------------------------------


@app.get("/api/service-accounts")
@require_auth
def list_service_accounts() -> Any:
    q = request.args.get("q", "")
    return jsonify({"items": get_backend(load_config()).list_service_accounts(q)})


@app.post("/api/service-accounts")
@require_auth
def create_service_account() -> Any:
    data = request.get_json(silent=True) or {}
    entry = get_backend(load_config()).create_service_account(data)
    append_audit(_current_actor(), "service_account.create", entry["dn"], "ok")
    return jsonify(entry), 201


@app.put("/api/service-accounts/<path:dn>")
@require_auth
def update_service_account(dn: str) -> Any:
    data = request.get_json(silent=True) or {}
    entry = get_backend(load_config()).update_service_account(dn, data)
    append_audit(_current_actor(), "service_account.update", dn, "ok")
    return jsonify(entry)


@app.post("/api/service-accounts/<path:dn>/password")
@require_auth
def set_service_account_password(dn: str) -> Any:
    data = request.get_json(silent=True) or {}
    get_backend(load_config()).set_password(dn, data.get("password") or "")
    append_audit(_current_actor(), "service_account.password", dn, "ok")
    return jsonify({"ok": True})


@app.delete("/api/service-accounts/<path:dn>")
@require_auth
def delete_service_account(dn: str) -> Any:
    get_backend(load_config()).delete_entry(dn)
    append_audit(_current_actor(), "service_account.delete", dn, "ok")
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Groups
# ---------------------------------------------------------------------------


@app.get("/api/groups")
@require_auth
def list_groups() -> Any:
    q = request.args.get("q", "")
    return jsonify({"items": get_backend(load_config()).list_groups(q)})


@app.post("/api/groups")
@require_auth
def create_group() -> Any:
    data = request.get_json(silent=True) or {}
    entry = get_backend(load_config()).create_group(data)
    append_audit(_current_actor(), "group.create", entry["dn"], "ok")
    return jsonify(entry), 201


@app.put("/api/groups/<path:dn>")
@require_auth
def update_group(dn: str) -> Any:
    data = request.get_json(silent=True) or {}
    entry = get_backend(load_config()).update_group(dn, data)
    append_audit(_current_actor(), "group.update", dn, "ok")
    return jsonify(entry)


@app.delete("/api/groups/<path:dn>")
@require_auth
def delete_group(dn: str) -> Any:
    get_backend(load_config()).delete_entry(dn)
    append_audit(_current_actor(), "group.delete", dn, "ok")
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Raw Directory Browser (manage / add / edit / remove any LDAP entry)
# ---------------------------------------------------------------------------


@app.get("/api/directory")
@require_auth
def browse_directory() -> Any:
    base_dn = request.args.get("base_dn", "")
    q = request.args.get("q", "")
    return jsonify({"items": get_backend(load_config()).browse(base_dn, q)})


@app.get("/api/directory/entry/<path:dn>")
@require_auth
def get_directory_entry(dn: str) -> Any:
    return jsonify(get_backend(load_config()).get_entry(dn))


@app.post("/api/directory")
@require_auth
def create_directory_entry() -> Any:
    data = request.get_json(silent=True) or {}
    dn = data.get("dn") or ""
    attrs = data.get("attributes") or {}
    entry = get_backend(load_config()).create_raw_entry(dn, attrs)
    append_audit(_current_actor(), "entry.create", entry["dn"], "ok")
    return jsonify(entry), 201


@app.put("/api/directory/entry/<path:dn>")
@require_auth
def update_directory_entry(dn: str) -> Any:
    data = request.get_json(silent=True) or {}
    attrs = data.get("attributes") or {}
    entry = get_backend(load_config()).update_raw_entry(dn, attrs)
    append_audit(_current_actor(), "entry.update", dn, "ok")
    return jsonify(entry)


@app.delete("/api/directory/entry/<path:dn>")
@require_auth
def delete_directory_entry(dn: str) -> Any:
    get_backend(load_config()).delete_entry(dn)
    append_audit(_current_actor(), "entry.delete", dn, "ok")
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# System: NTP, DNS, CA Certificates
# ---------------------------------------------------------------------------


@app.get("/api/system/ntp")
@require_auth
def get_ntp() -> Any:
    cfg = load_config()
    sys_cfg = cfg["system"]
    return jsonify(
        {
            "servers": sys_cfg.get("ntp_servers", []),
            "backend": sys_cfg.get("ntp_backend", "timesyncd"),
            "config_path": sys_cfg.get("ntp_config_path", ""),
            "apply_changes": sys_cfg.get("apply_changes", False),
        }
    )


@app.put("/api/system/ntp")
@require_auth
def update_ntp() -> Any:
    data = request.get_json(silent=True) or {}
    servers = validate_ntp_servers(data.get("servers", []))
    cfg = load_config()
    if data.get("backend") in ("timesyncd", "chrony"):
        cfg["system"]["ntp_backend"] = data["backend"]
    if data.get("config_path"):
        cfg["system"]["ntp_config_path"] = str(data["config_path"]).strip()
    cfg["system"]["ntp_servers"] = servers
    save_config(cfg)
    result = apply_ntp_config(cfg["system"], servers)
    append_audit(_current_actor(), "system.ntp.update", ",".join(servers), "ok", result["message"])
    return jsonify({"servers": servers, **result})


@app.get("/api/system/dns")
@require_auth
def get_dns() -> Any:
    cfg = load_config()
    sys_cfg = cfg["system"]
    return jsonify(
        {
            "servers": sys_cfg.get("dns_servers", []),
            "search_domains": sys_cfg.get("dns_search_domains", []),
            "backend": sys_cfg.get("dns_backend", "resolved"),
            "config_path": sys_cfg.get("dns_config_path", ""),
            "apply_changes": sys_cfg.get("apply_changes", False),
        }
    )


@app.put("/api/system/dns")
@require_auth
def update_dns() -> Any:
    data = request.get_json(silent=True) or {}
    servers = validate_dns_servers(data.get("servers", []))
    domains = validate_domains(data.get("search_domains", []))
    cfg = load_config()
    if data.get("backend") in ("resolved", "resolvconf"):
        cfg["system"]["dns_backend"] = data["backend"]
    if data.get("config_path"):
        cfg["system"]["dns_config_path"] = str(data["config_path"]).strip()
    cfg["system"]["dns_servers"] = servers
    cfg["system"]["dns_search_domains"] = domains
    save_config(cfg)
    result = apply_dns_config(cfg["system"], servers, domains)
    append_audit(_current_actor(), "system.dns.update", ",".join(servers), "ok", result["message"])
    return jsonify({"servers": servers, "search_domains": domains, **result})


@app.get("/api/system/ca")
@require_auth
def get_ca() -> Any:
    cfg = load_config()
    return jsonify(
        {
            "active_ca_path": cfg["ldap"].get("ca_cert_path", ""),
            "tls_verify": cfg["ldap"].get("tls_verify", True),
            "apply_changes": cfg["system"].get("apply_changes", False),
            "certificates": list_stored_cas(),
        }
    )


@app.post("/api/system/ca")
@require_auth
def upload_ca() -> Any:
    pem_bytes: bytes
    filename = "ldap-ui-ca.crt"
    set_active = True

    if request.files.get("file"):
        f = request.files["file"]
        filename = f.filename or filename
        pem_bytes = f.read()
        set_active = request.form.get("set_active", "true").lower() in ("true", "1", "yes")
    else:
        data = request.get_json(silent=True) or {}
        pem_text = data.get("pem") or ""
        filename = data.get("filename") or filename
        set_active = bool(data.get("set_active", True))
        pem_bytes = pem_text.encode("utf-8")

    cfg = load_config()
    info = save_ca_certificate(pem_bytes, cfg["system"], filename=filename)
    if set_active:
        cfg["ldap"]["ca_cert_path"] = info["path"]
        save_config(cfg)
    append_audit(_current_actor(), "system.ca.upload", info["filename"], "ok", info["message"])
    return jsonify({**info, "active_ca_path": cfg["ldap"].get("ca_cert_path", "")}), 201


@app.delete("/api/system/ca/<filename>")
@require_auth
def remove_ca(filename: str) -> Any:
    cfg = load_config()
    deleted = delete_stored_ca(filename)
    if not deleted:
        return jsonify({"error": "Certificate not found."}), 404
    if Path(cfg["ldap"].get("ca_cert_path", "")).name == Path(filename).name:
        cfg["ldap"]["ca_cert_path"] = ""
        save_config(cfg)
    append_audit(_current_actor(), "system.ca.delete", filename, "ok")
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


@app.get("/api/settings")
@require_auth
def get_settings() -> Any:
    return jsonify(redact_config(load_config()))


@app.put("/api/settings")
@require_auth
def update_settings() -> Any:
    data = request.get_json(silent=True) or {}
    cfg = load_config()
    old_mode = cfg.get("mode")

    if data.get("mode") in ("ldap", "mock"):
        cfg["mode"] = data["mode"]

    if isinstance(data.get("ldap"), dict):
        ldap_in = data["ldap"]
        for k in (
            "uri",
            "use_ssl",
            "start_tls",
            "tls_verify",
            "ca_cert_path",
            "base_dn",
            "bind_dn",
            "users_ou",
            "service_accounts_ou",
            "groups_ou",
            "group_object_class",
            "group_member_attr",
            "user_id_attr",
            "admin_group_dn",
            "config_bind_dn",
            "connect_timeout",
        ):
            if k in ldap_in:
                cfg["ldap"][k] = ldap_in[k]
        # Only overwrite secrets if non-empty
        if ldap_in.get("bind_password"):
            cfg["ldap"]["bind_password"] = ldap_in["bind_password"]
        if ldap_in.get("config_bind_password"):
            cfg["ldap"]["config_bind_password"] = ldap_in["config_bind_password"]

    if isinstance(data.get("system"), dict):
        sys_in = data["system"]
        for k in ("apply_changes", "ntp_backend", "ntp_config_path", "dns_backend", "dns_config_path", "ca_install_dir"):
            if k in sys_in:
                cfg["system"][k] = sys_in[k]

    save_config(cfg)
    if cfg.get("mode") != old_mode:
        reset_mock_backend()
    append_audit(_current_actor(), "settings.update", cfg["ldap"].get("uri", ""), "ok")
    return jsonify(redact_config(cfg))


if __name__ == "__main__":
    cfg = load_config()
    app.run(host=cfg.get("host", "0.0.0.0"), port=int(cfg.get("port", 8443)), debug=False)
