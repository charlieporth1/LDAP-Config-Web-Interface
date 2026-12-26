"""Automated tests for the LDAP Config Web Interface (mock mode)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

import pytest


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg_path = tmp_path / "config.json"
    data_dir = tmp_path / "data"
    cfg = {
        "secret_key": "test-secret-key-for-pytest-only",
        "mode": "mock",
        "ldap": {
            "base_dn": "dc=example,dc=local",
            "users_ou": "ou=users,dc=example,dc=local",
            "service_accounts_ou": "ou=service-accounts,dc=example,dc=local",
            "groups_ou": "ou=groups,dc=example,dc=local",
            "admin_group_dn": "cn=ldap-admins,ou=groups,dc=example,dc=local",
        },
        "system": {
            "apply_changes": False,
            "ntp_backend": "timesyncd",
            "ntp_servers": ["0.pool.ntp.org"],
            "dns_backend": "resolved",
            "dns_servers": ["1.1.1.1"],
            "dns_search_domains": ["example.local"],
        },
        "mock_bootstrap": {
            "admin_username": "admin",
            "admin_password": "TestAdminPassword!",
        },
    }
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

    monkeypatch.setenv("LDAP_UI_CONFIG", str(cfg_path))
    monkeypatch.setenv("LDAP_UI_DATA_DIR", str(data_dir))
    monkeypatch.setenv("LDAP_UI_MODE", "mock")

    import importlib
    import backend.config as bcfg
    import backend.system_ops as bsys
    import backend.ldap_client as bldap
    import app as app_mod

    importlib.reload(bcfg)
    importlib.reload(bsys)
    bldap.reset_mock_backend()
    importlib.reload(bldap)
    importlib.reload(app_mod)
    app_mod.app.config["TESTING"] = True
    return app_mod.app.test_client()


def login_admin(client) -> str:
    r = client.post("/api/auth/login", json={"username": "admin", "password": "TestAdminPassword!"})
    assert r.status_code == 200, r.get_json()
    return r.get_json()["csrf_token"]


def test_health_and_unauthenticated_blocked(client):
    assert client.get("/api/health").status_code == 200
    assert client.get("/favicon.ico").status_code == 200
    assert client.get("/static/icon.svg").status_code == 200
    assert client.get("/api/users").status_code == 401
    assert client.get("/api/dashboard").status_code == 401


def test_group_based_login_rbac(client):
    # Alice exists in mock mode, NOT a member of ldap-admins
    r = client.post("/api/auth/login", json={"username": "alice", "password": "AlicePass123!"})
    assert r.status_code == 403
    assert "ldap-admins" in r.get_json()["error"]

    # Wrong password rejected
    r = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert r.status_code == 401

    # Admin group member allowed
    csrf = login_admin(client)
    assert csrf


def test_csrf_enforced_on_mutations(client):
    csrf = login_admin(client)
    r = client.post("/api/users", json={"uid": "nocsrf", "cn": "No CSRF"})
    assert r.status_code == 403
    r = client.post("/api/users", json={"uid": "withcsrf", "cn": "With CSRF"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 201


def test_users_service_accounts_groups_passwords(client):
    csrf = login_admin(client)
    hdrs = {"X-CSRF-Token": csrf}

    # Create user
    r = client.post("/api/users", json={"uid": "bob", "cn": "Bob Builder", "mail": "bob@example.local", "password": "BobPassword1!"}, headers=hdrs)
    assert r.status_code == 201
    bob_dn = r.get_json()["dn"]

    # Update user
    r = client.put(f"/api/users/{bob_dn}", json={"mail": "bob.new@example.local"}, headers=hdrs)
    assert r.status_code == 200
    assert r.get_json()["attributes"]["mail"] == ["bob.new@example.local"]

    # Change user password
    r = client.post(f"/api/users/{bob_dn}/password", json={"password": "NewBobPassword2!"}, headers=hdrs)
    assert r.status_code == 200

    # Create service account + password
    r = client.post("/api/service-accounts", json={"uid": "svc-prom", "cn": "Prometheus", "description": "Metrics bind", "password": "SvcPassword1!"}, headers=hdrs)
    assert r.status_code == 201
    svc_dn = r.get_json()["dn"]
    r = client.post(f"/api/service-accounts/{svc_dn}/password", json={"password": "SvcPassword2!"}, headers=hdrs)
    assert r.status_code == 200

    # Create group with bob & svc-prom
    r = client.post("/api/groups", json={"cn": "monitoring", "objectClass": "groupOfNames", "members": [bob_dn, svc_dn]}, headers=hdrs)
    assert r.status_code == 201
    grp_dn = r.get_json()["dn"]
    assert len(r.get_json()["attributes"]["member"]) == 2

    # Promote bob into ldap-admins -> bob can now log in with new password
    admin_grp = "cn=ldap-admins,ou=groups,dc=example,dc=local"
    r = client.put(
        f"/api/groups/{admin_grp}",
        json={"members": ["uid=admin,ou=users,dc=example,dc=local", bob_dn]},
        headers=hdrs,
    )
    assert r.status_code == 200
    r = client.post("/api/auth/login", json={"username": "bob", "password": "NewBobPassword2!"})
    assert r.status_code == 200

    # Re-login as admin and clean up
    csrf = login_admin(client)
    hdrs = {"X-CSRF-Token": csrf}
    assert client.delete(f"/api/groups/{grp_dn}", headers=hdrs).status_code == 200
    assert client.delete(f"/api/service-accounts/{svc_dn}", headers=hdrs).status_code == 200
    assert client.delete(f"/api/users/{bob_dn}", headers=hdrs).status_code == 200


def test_directory_browser_and_features(client):
    csrf = login_admin(client)
    hdrs = {"X-CSRF-Token": csrf}

    # Features endpoint
    r = client.get("/api/features")
    assert r.status_code == 200
    assert "root_dse" in r.get_json()
    assert len(r.get_json()["overlays"]) >= 1

    # Add/edit/delete raw OU
    ou_dn = "ou=apps,dc=example,dc=local"
    r = client.post(
        "/api/directory",
        json={"dn": ou_dn, "attributes": {"objectClass": ["top", "organizationalUnit"], "ou": ["apps"]}},
        headers=hdrs,
    )
    assert r.status_code == 201
    r = client.put(
        f"/api/directory/entry/{ou_dn}",
        json={"attributes": {"objectClass": ["top", "organizationalUnit"], "ou": ["apps"], "description": ["App OUs"]}},
        headers=hdrs,
    )
    assert r.status_code == 200
    assert r.get_json()["attributes"]["description"] == ["App OUs"]
    assert client.delete(f"/api/directory/entry/{ou_dn}", headers=hdrs).status_code == 200


def test_ntp_dns_and_ca(client):
    csrf = login_admin(client)
    hdrs = {"X-CSRF-Token": csrf}

    # NTP valid + invalid
    r = client.put("/api/system/ntp", json={"backend": "chrony", "servers": ["time.cloudflare.com", "10.0.0.1"]}, headers=hdrs)
    assert r.status_code == 200
    assert "iburst" in r.get_json()["rendered"]
    r = client.put("/api/system/ntp", json={"servers": ["not a valid host!"]}, headers=hdrs)
    assert r.status_code == 400

    # DNS valid + invalid
    r = client.put(
        "/api/system/dns",
        json={"backend": "resolved", "servers": ["1.1.1.1", "8.8.8.8"], "search_domains": ["lan.local"]},
        headers=hdrs,
    )
    assert r.status_code == 200
    assert "DNS=1.1.1.1 8.8.8.8" in r.get_json()["rendered"]
    r = client.put("/api/system/dns", json={"servers": ["not-an-ip"]}, headers=hdrs)
    assert r.status_code == 400

    # CA invalid rejected
    r = client.post("/api/system/ca", json={"filename": "bad.crt", "pem": "not a cert"}, headers=hdrs)
    assert r.status_code == 400

    # Audit log has entries
    r = client.get("/api/audit")
    assert r.status_code == 200
    assert len(r.get_json()["entries"]) > 0
