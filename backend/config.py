"""Configuration and audit log storage for LDAP Config Web Interface."""

from __future__ import annotations

import copy
import json
import os
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("LDAP_UI_DATA_DIR", BASE_DIR / "data"))
CONFIG_PATH = Path(os.environ.get("LDAP_UI_CONFIG", BASE_DIR / "config.json"))
AUDIT_LOG_PATH = DATA_DIR / "audit.jsonl"
CA_STORAGE_DIR = DATA_DIR / "certs"

_lock = threading.RLock()

DEFAULT_CONFIG: dict[str, Any] = {
    "secret_key": "",
    "mode": "ldap",  # "ldap" or "mock"
    "host": "0.0.0.0",
    "port": 8443,
    "session_cookie_secure": False,
    "ldap": {
        "uri": "ldap://localhost:389",
        "use_ssl": False,
        "start_tls": False,
        "tls_verify": True,
        "ca_cert_path": "",
        "base_dn": "dc=example,dc=local",
        "bind_dn": "cn=admin,dc=example,dc=local",
        "bind_password": "",
        "users_ou": "ou=users,dc=example,dc=local",
        "service_accounts_ou": "ou=service-accounts,dc=example,dc=local",
        "groups_ou": "ou=groups,dc=example,dc=local",
        "group_object_class": "groupOfNames",
        "group_member_attr": "member",
        "user_id_attr": "uid",
        "admin_group_dn": "cn=ldap-admins,ou=groups,dc=example,dc=local",
        "config_bind_dn": "",
        "config_bind_password": "",
        "connect_timeout": 8,
    },
    "system": {
        "apply_changes": False,
        "ntp_backend": "timesyncd",  # "timesyncd" | "chrony"
        "ntp_config_path": "/etc/systemd/timesyncd.conf.d/99-ldap-ui.conf",
        "dns_backend": "resolved",  # "resolved" | "resolvconf"
        "dns_config_path": "/etc/systemd/resolved.conf.d/99-ldap-ui.conf",
        "ca_install_dir": "/usr/local/share/ca-certificates",
        "ntp_servers": ["0.pool.ntp.org", "1.pool.ntp.org"],
        "dns_servers": ["1.1.1.1", "9.9.9.9"],
        "dns_search_domains": ["example.local"],
    },
    "mock_bootstrap": {
        "admin_username": "admin",
        "admin_password": "ChangeMe123!",
    },
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = v
    return result


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    CA_STORAGE_DIR.mkdir(parents=True, exist_ok=True)


def load_config() -> dict[str, Any]:
    """Load config from disk, falling back to defaults and env overrides."""
    ensure_dirs()
    with _lock:
        if CONFIG_PATH.exists():
            with CONFIG_PATH.open("r", encoding="utf-8") as fh:
                raw = json.load(fh)
            cfg = _deep_merge(DEFAULT_CONFIG, raw)
        else:
            cfg = copy.deepcopy(DEFAULT_CONFIG)

        if not cfg.get("secret_key") or cfg["secret_key"].startswith("CHANGE_ME"):
            cfg["secret_key"] = os.environ.get("LDAP_UI_SECRET_KEY") or secrets.token_hex(32)

        # Environment variable overrides
        if os.environ.get("LDAP_UI_MODE"):
            cfg["mode"] = os.environ["LDAP_UI_MODE"].strip().lower()
        if os.environ.get("LDAP_URI"):
            cfg["ldap"]["uri"] = os.environ["LDAP_URI"]
        if os.environ.get("LDAP_BASE_DN"):
            cfg["ldap"]["base_dn"] = os.environ["LDAP_BASE_DN"]
        if os.environ.get("LDAP_BIND_DN"):
            cfg["ldap"]["bind_dn"] = os.environ["LDAP_BIND_DN"]
        if os.environ.get("LDAP_BIND_PASSWORD"):
            cfg["ldap"]["bind_password"] = os.environ["LDAP_BIND_PASSWORD"]
        if os.environ.get("LDAP_ADMIN_GROUP_DN"):
            cfg["ldap"]["admin_group_dn"] = os.environ["LDAP_ADMIN_GROUP_DN"]
        if os.environ.get("LDAP_UI_APPLY_SYSTEM"):
            cfg["system"]["apply_changes"] = os.environ["LDAP_UI_APPLY_SYSTEM"].lower() in (
                "1",
                "true",
                "yes",
            )
        if os.environ.get("LDAP_UI_MOCK_ADMIN_PASSWORD"):
            cfg["mock_bootstrap"]["admin_password"] = os.environ["LDAP_UI_MOCK_ADMIN_PASSWORD"]

        return cfg


def save_config(cfg: dict[str, Any]) -> None:
    """Persist config atomically with restrictive permissions."""
    ensure_dirs()
    with _lock:
        tmp_path = CONFIG_PATH.with_suffix(".json.tmp")
        with tmp_path.open("w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
        os.chmod(tmp_path, 0o600)
        tmp_path.replace(CONFIG_PATH)


def redact_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of config safe to send to the browser."""
    safe = copy.deepcopy(cfg)
    safe.pop("secret_key", None)
    if "ldap" in safe:
        safe["ldap"]["has_bind_password"] = bool(safe["ldap"].get("bind_password"))
        safe["ldap"]["bind_password"] = ""
        safe["ldap"]["has_config_bind_password"] = bool(safe["ldap"].get("config_bind_password"))
        safe["ldap"]["config_bind_password"] = ""
    if "mock_bootstrap" in safe:
        safe["mock_bootstrap"]["admin_password"] = ""
    return safe


def append_audit(actor: str, action: str, target: str = "", status: str = "ok", detail: str = "") -> None:
    """Append a structured audit log entry."""
    ensure_dirs()
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "actor": actor,
        "action": action,
        "target": target,
        "status": status,
        "detail": detail,
    }
    with _lock:
        with AUDIT_LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")


def read_audit(limit: int = 200) -> list[dict[str, Any]]:
    """Return the most recent audit log entries (newest first)."""
    if not AUDIT_LOG_PATH.exists():
        return []
    with _lock:
        lines = AUDIT_LOG_PATH.read_text(encoding="utf-8").splitlines()
    entries: list[dict[str, Any]] = []
    for line in reversed(lines[-max(1, min(limit, 1000)) :]):
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return entries
