"""System configuration helpers for NTP servers, DNS servers, and CA certificates."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import subprocess
from pathlib import Path
from typing import Any

from .config import CA_STORAGE_DIR, ensure_dirs

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def _is_valid_host_or_ip(value: str) -> bool:
    value = value.strip()
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(HOSTNAME_RE.match(value))


def _is_valid_ip(value: str) -> bool:
    value = value.strip()
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_ntp_servers(servers: list[str]) -> list[str]:
    cleaned: list[str] = []
    for raw in servers:
        s = raw.strip()
        if not s:
            continue
        if not _is_valid_host_or_ip(s):
            raise ValueError(f"Invalid NTP server hostname or IP: {s}")
        if s not in cleaned:
            cleaned.append(s)
    return cleaned


def validate_dns_servers(servers: list[str]) -> list[str]:
    cleaned: list[str] = []
    for raw in servers:
        s = raw.strip()
        if not s:
            continue
        if not _is_valid_ip(s):
            raise ValueError(f"Invalid DNS server IP address: {s}")
        if s not in cleaned:
            cleaned.append(s)
    return cleaned


def validate_domains(domains: list[str]) -> list[str]:
    cleaned: list[str] = []
    for raw in domains:
        s = raw.strip().rstrip(".")
        if not s:
            continue
        if not HOSTNAME_RE.match(s):
            raise ValueError(f"Invalid DNS search domain: {s}")
        if s not in cleaned:
            cleaned.append(s)
    return cleaned


def _run_cmd(cmd: list[str]) -> tuple[bool, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
        out = (proc.stdout + "\n" + proc.stderr).strip()
        return proc.returncode == 0, out
    except FileNotFoundError:
        return False, f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return False, f"Command timed out: {' '.join(cmd)}"


def render_ntp_config(backend: str, servers: list[str]) -> str:
    if backend == "chrony":
        return "\n".join(f"server {s} iburst" for s in servers) + ("\n" if servers else "")
    # Default: systemd-timesyncd
    return "[Time]\nNTP=" + " ".join(servers) + "\n"


def apply_ntp_config(system_cfg: dict[str, Any], servers: list[str]) -> dict[str, Any]:
    backend = system_cfg.get("ntp_backend", "timesyncd")
    cfg_path = Path(system_cfg.get("ntp_config_path", "/etc/systemd/timesyncd.conf.d/99-ldap-ui.conf"))
    rendered = render_ntp_config(backend, servers)
    result: dict[str, Any] = {
        "backend": backend,
        "config_path": str(cfg_path),
        "rendered": rendered,
        "applied": False,
        "message": "Saved to app configuration (apply_changes is disabled).",
    }
    if not system_cfg.get("apply_changes", False):
        return result

    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(rendered, encoding="utf-8")
    if backend == "chrony":
        ok, out = _run_cmd(["systemctl", "restart", "chrony"])
    else:
        ok, out = _run_cmd(["systemctl", "restart", "systemd-timesyncd"])
    result["applied"] = ok
    result["message"] = "NTP configuration applied." if ok else f"Wrote config, service reload failed: {out}"
    return result


def render_dns_config(backend: str, servers: list[str], search_domains: list[str]) -> str:
    if backend == "resolvconf":
        lines = [f"nameserver {s}" for s in servers]
        if search_domains:
            lines.append("search " + " ".join(search_domains))
        return "\n".join(lines) + "\n"
    # Default: systemd-resolved
    lines = ["[Resolve]"]
    if servers:
        lines.append("DNS=" + " ".join(servers))
    if search_domains:
        lines.append("Domains=" + " ".join(search_domains))
    return "\n".join(lines) + "\n"


def apply_dns_config(
    system_cfg: dict[str, Any], servers: list[str], search_domains: list[str]
) -> dict[str, Any]:
    backend = system_cfg.get("dns_backend", "resolved")
    cfg_path = Path(system_cfg.get("dns_config_path", "/etc/systemd/resolved.conf.d/99-ldap-ui.conf"))
    rendered = render_dns_config(backend, servers, search_domains)
    result: dict[str, Any] = {
        "backend": backend,
        "config_path": str(cfg_path),
        "rendered": rendered,
        "applied": False,
        "message": "Saved to app configuration (apply_changes is disabled).",
    }
    if not system_cfg.get("apply_changes", False):
        return result

    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(rendered, encoding="utf-8")
    if backend == "resolvconf":
        result["applied"] = True
        result["message"] = f"Wrote {cfg_path}."
    else:
        ok, out = _run_cmd(["systemctl", "restart", "systemd-resolved"])
        result["applied"] = ok
        result["message"] = "DNS configuration applied." if ok else f"Wrote config, service reload failed: {out}"
    return result


def inspect_ca_pem(pem_bytes: bytes) -> dict[str, Any]:
    """Validate and extract metadata from a PEM-encoded X.509 certificate."""
    text = pem_bytes.decode("utf-8", errors="strict").strip()
    if "-----BEGIN CERTIFICATE-----" not in text or "-----END CERTIFICATE-----" not in text:
        raise ValueError("Input does not appear to be a PEM-encoded X.509 certificate.")

    # Prefer cryptography library for rich metadata
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        cert = x509.load_pem_x509_certificate(pem_bytes)
        fp = cert.fingerprint(hashes.SHA256()).hex()
        formatted_fp = ":".join(fp[i : i + 2].upper() for i in range(0, len(fp), 2))
        not_before = getattr(cert, "not_valid_before_utc", cert.not_valid_before).isoformat()
        not_after = getattr(cert, "not_valid_after_utc", cert.not_valid_after).isoformat()
        is_ca = False
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
            is_ca = bool(bc.value.ca)
        except x509.ExtensionNotFound:
            pass
        return {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "serial_number": format(cert.serial_number, "X"),
            "not_before": not_before,
            "not_after": not_after,
            "sha256_fingerprint": formatted_fp,
            "is_ca": is_ca,
        }
    except ImportError:
        fp = hashlib.sha256(pem_bytes).hexdigest().upper()
        return {
            "subject": "Unknown (install cryptography for full inspection)",
            "issuer": "Unknown",
            "serial_number": "",
            "not_before": "",
            "not_after": "",
            "sha256_fingerprint": ":".join(fp[i : i + 2] for i in range(0, len(fp), 2)),
            "is_ca": None,
        }


def save_ca_certificate(
    pem_bytes: bytes, system_cfg: dict[str, Any], filename: str = "ldap-ui-ca.crt"
) -> dict[str, Any]:
    """Validate, store in app data dir, and optionally install system-wide."""
    ensure_dirs()
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", filename or "ldap-ui-ca.crt")
    if not safe_name.endswith((".crt", ".pem")):
        safe_name += ".crt"

    meta = inspect_ca_pem(pem_bytes)
    dest = CA_STORAGE_DIR / safe_name
    dest.write_bytes(pem_bytes)

    installed_system = False
    message = f"Stored CA certificate at {dest}."
    if system_cfg.get("apply_changes", False):
        install_dir = Path(system_cfg.get("ca_install_dir", "/usr/local/share/ca-certificates"))
        install_dir.mkdir(parents=True, exist_ok=True)
        sys_name = safe_name if safe_name.endswith(".crt") else safe_name + ".crt"
        sys_dest = install_dir / sys_name
        sys_dest.write_bytes(pem_bytes)
        ok, out = _run_cmd(["update-ca-certificates"])
        installed_system = ok
        message = (
            f"Installed CA certificate to {sys_dest} and ran update-ca-certificates."
            if ok
            else f"Wrote {sys_dest}, update-ca-certificates failed: {out}"
        )

    return {
        "path": str(dest),
        "filename": safe_name,
        "installed_system": installed_system,
        "message": message,
        **meta,
    }


def list_stored_cas() -> list[dict[str, Any]]:
    ensure_dirs()
    items: list[dict[str, Any]] = []
    for p in sorted(CA_STORAGE_DIR.glob("*")):
        if p.suffix.lower() not in (".crt", ".pem") or not p.is_file():
            continue
        try:
            meta = inspect_ca_pem(p.read_bytes())
        except Exception as exc:
            meta = {"error": str(exc)}
        items.append({"filename": p.name, "path": str(p), "size": p.stat().st_size, **meta})
    return items


def delete_stored_ca(filename: str) -> bool:
    safe_name = Path(filename).name
    target = CA_STORAGE_DIR / safe_name
    if target.exists() and target.is_file() and target.parent == CA_STORAGE_DIR:
        target.unlink()
        return True
    return False
