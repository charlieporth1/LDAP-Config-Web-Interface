"""LDAPv3 backend wrapper with full directory management + optional in-memory mock mode."""

from __future__ import annotations

import base64
import copy
import hashlib
import os
import secrets
import ssl
import threading
from typing import Any

try:
    import ldap3
    from ldap3 import ALL, MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE, SUBTREE, Connection, Server, Tls
    from ldap3.core.exceptions import LDAPException
    from ldap3.utils.dn import escape_rdn

    HAS_LDAP3 = True
except ImportError:  # pragma: no cover
    HAS_LDAP3 = False


class DirectoryError(Exception):
    """Raised when an LDAP directory operation fails."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def hash_ssha(password: str) -> str:
    salt = os.urandom(8)
    digest = hashlib.sha1(password.encode("utf-8") + salt).digest()
    return "{SSHA}" + base64.b64encode(digest + salt).decode("ascii")


def verify_ssha(password: str, stored: str) -> bool:
    if stored.startswith("{SSHA}"):
        raw = base64.b64decode(stored[6:])
        digest, salt = raw[:20], raw[20:]
        candidate = hashlib.sha1(password.encode("utf-8") + salt).digest()
        return secrets.compare_digest(digest, candidate)
    return secrets.compare_digest(password, stored)


def _normalize_attrs(attrs: dict[str, Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for k, v in attrs.items():
        if k.lower() == "userpassword":
            continue
        if isinstance(v, (list, tuple)):
            out[k] = [str(x) for x in v]
        elif isinstance(v, bytes):
            out[k] = [v.decode("utf-8", errors="replace")]
        else:
            out[k] = [str(v)]
    return out


class MockDirectoryBackend:
    """In-memory LDAP-like directory for offline testing and demos."""

    def __init__(self, cfg: dict[str, Any]):
        self._lock = threading.RLock()
        self.cfg = cfg
        self.ldap_cfg = cfg["ldap"]
        self.base_dn = self.ldap_cfg["base_dn"]
        self.users_ou = self.ldap_cfg["users_ou"]
        self.svc_ou = self.ldap_cfg["service_accounts_ou"]
        self.groups_ou = self.ldap_cfg["groups_ou"]
        self.admin_group_dn = self.ldap_cfg["admin_group_dn"]
        self.entries: dict[str, dict[str, list[str]]] = {}
        self._passwords: dict[str, str] = {}
        self._seed()

    def _seed(self) -> None:
        base_parts = self.base_dn.split(",")
        dc_val = base_parts[0].split("=", 1)[1] if "=" in base_parts[0] else "example"
        self.entries[self.base_dn] = {
            "objectClass": ["top", "dcObject", "organization"],
            "dc": [dc_val],
            "o": ["Example Organization"],
        }
        for ou_dn, desc in (
            (self.users_ou, "Interactive users"),
            (self.svc_ou, "Service accounts and automation"),
            (self.groups_ou, "Directory groups and RBAC"),
        ):
            ou_name = ou_dn.split(",", 1)[0].split("=", 1)[1]
            self.entries[ou_dn] = {
                "objectClass": ["top", "organizationalUnit"],
                "ou": [ou_name],
                "description": [desc],
            }

        admin_user = self.cfg.get("mock_bootstrap", {}).get("admin_username", "admin")
        admin_pw = self.cfg.get("mock_bootstrap", {}).get("admin_password", "ChangeMe123!")
        admin_dn = f"uid={admin_user},{self.users_ou}"
        self.entries[admin_dn] = {
            "objectClass": ["top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount"],
            "uid": [admin_user],
            "cn": ["Directory Administrator"],
            "givenName": ["Directory"],
            "sn": ["Administrator"],
            "mail": [f"{admin_user}@example.local"],
            "uidNumber": ["1000"],
            "gidNumber": ["1000"],
            "homeDirectory": [f"/home/{admin_user}"],
            "loginShell": ["/bin/bash"],
            "description": ["Seeded LDAP Admin (mock mode)"],
        }
        self._passwords[admin_dn] = hash_ssha(admin_pw)

        alice_dn = f"uid=alice,{self.users_ou}"
        self.entries[alice_dn] = {
            "objectClass": ["top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount"],
            "uid": ["alice"],
            "cn": ["Alice Engineer"],
            "givenName": ["Alice"],
            "sn": ["Engineer"],
            "mail": ["alice@example.local"],
            "uidNumber": ["1001"],
            "gidNumber": ["1000"],
            "homeDirectory": ["/home/alice"],
            "loginShell": ["/bin/bash"],
            "description": ["Sample user"],
        }
        self._passwords[alice_dn] = hash_ssha("AlicePass123!")

        svc_dn = f"uid=svc-grafana,{self.svc_ou}"
        self.entries[svc_dn] = {
            "objectClass": ["top", "account", "inetOrgPerson", "simpleSecurityObject"],
            "uid": ["svc-grafana"],
            "cn": ["Grafana Read-Only Bind"],
            "sn": ["Service Account"],
            "mail": ["svc-grafana@example.local"],
            "description": ["Sample service account for Grafana LDAP bind"],
        }
        self._passwords[svc_dn] = hash_ssha("GrafanaBind123!")

        self.entries[self.admin_group_dn] = {
            "objectClass": ["top", "groupOfNames"],
            "cn": [self.admin_group_dn.split(",", 1)[0].split("=", 1)[1]],
            "description": ["Members can log in to the LDAP Config Web Interface"],
            "member": [admin_dn],
        }
        devs_dn = f"cn=developers,{self.groups_ou}"
        self.entries[devs_dn] = {
            "objectClass": ["top", "groupOfNames"],
            "cn": ["developers"],
            "description": ["Engineering team"],
            "member": [admin_dn, alice_dn],
        }

    def _next_uid_number(self) -> str:
        nums = []
        for attrs in self.entries.values():
            for n in attrs.get("uidNumber", []):
                if n.isdigit():
                    nums.append(int(n))
        return str(max(nums, default=1000) + 1)

    def _next_gid_number(self) -> str:
        nums = []
        for attrs in self.entries.values():
            for n in attrs.get("gidNumber", []):
                if n.isdigit():
                    nums.append(int(n))
        return str(max(nums, default=2000) + 1)

    def authenticate(self, username: str, password: str) -> dict[str, Any]:
        with self._lock:
            target_dn = None
            if "=" in username:
                if username in self.entries:
                    target_dn = username
            else:
                for dn, attrs in self.entries.items():
                    if dn.endswith(self.users_ou) or dn.endswith(self.svc_ou):
                        if username in attrs.get("uid", []) or username in attrs.get("cn", []):
                            target_dn = dn
                            break
            if not target_dn or target_dn not in self._passwords:
                raise DirectoryError("Invalid username or password.", 401)
            if not verify_ssha(password, self._passwords[target_dn]):
                raise DirectoryError("Invalid username or password.", 401)

            groups = self.get_user_groups(target_dn)
            admin_group = self.admin_group_dn
            if admin_group and admin_group not in groups:
                raise DirectoryError(f"Access denied: user is not a member of {admin_group}.", 403)
            attrs = self.entries[target_dn]
            return {
                "dn": target_dn,
                "uid": (attrs.get("uid") or [username])[0],
                "cn": (attrs.get("cn") or [username])[0],
                "mail": (attrs.get("mail") or [""])[0],
                "groups": groups,
            }

    def get_user_groups(self, user_dn: str) -> list[str]:
        groups: list[str] = []
        uid = (self.entries.get(user_dn, {}).get("uid") or [""])[0]
        for dn, attrs in self.entries.items():
            if not dn.lower().endswith(self.groups_ou.lower()):
                continue
            members = attrs.get("member", []) + attrs.get("uniqueMember", [])
            member_uids = attrs.get("memberUid", [])
            if user_dn in members or (uid and uid in member_uids):
                groups.append(dn)
        return sorted(groups)

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "connected": True,
                "mode": "mock",
                "uri": "mock://in-memory",
                "base_dn": self.base_dn,
                "tls_active": False,
                "counts": {
                    "users": len(self.list_users()),
                    "service_accounts": len(self.list_service_accounts()),
                    "groups": len(self.list_groups()),
                    "total_entries": len(self.entries),
                },
            }

    def _entry_to_dict(self, dn: str, attrs: dict[str, list[str]]) -> dict[str, Any]:
        return {"dn": dn, "attributes": copy.deepcopy(attrs)}

    def list_users(self, query: str = "") -> list[dict[str, Any]]:
        q = query.lower().strip()
        with self._lock:
            res = []
            for dn, attrs in sorted(self.entries.items()):
                if not dn.lower().endswith("," + self.users_ou.lower()):
                    continue
                if q and q not in dn.lower() and q not in " ".join(sum(attrs.values(), [])).lower():
                    continue
                res.append(self._entry_to_dict(dn, attrs))
            return res

    def create_user(self, data: dict[str, Any]) -> dict[str, Any]:
        uid = (data.get("uid") or "").strip()
        if not uid:
            raise DirectoryError("uid is required.")
        dn = f"uid={uid},{self.users_ou}"
        with self._lock:
            if dn in self.entries:
                raise DirectoryError(f"User already exists: {dn}", 409)
            cn = (data.get("cn") or uid).strip()
            sn = (data.get("sn") or cn.split()[-1]).strip()
            attrs: dict[str, list[str]] = {
                "objectClass": ["top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount"],
                "uid": [uid],
                "cn": [cn],
                "sn": [sn],
                "givenName": [(data.get("givenName") or cn.split()[0]).strip()],
                "mail": [(data.get("mail") or "").strip()],
                "uidNumber": [str(data.get("uidNumber") or self._next_uid_number())],
                "gidNumber": [str(data.get("gidNumber") or "1000")],
                "homeDirectory": [(data.get("homeDirectory") or f"/home/{uid}").strip()],
                "loginShell": [(data.get("loginShell") or "/bin/bash").strip()],
            }
            if data.get("description"):
                attrs["description"] = [data["description"].strip()]
            attrs = {k: [v for v in vals if v != ""] for k, vals in attrs.items() if any(v != "" for v in vals)}
            self.entries[dn] = attrs
            if data.get("password"):
                self._passwords[dn] = hash_ssha(data["password"])
            return self._entry_to_dict(dn, attrs)

    def update_user(self, dn: str, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if dn not in self.entries:
                raise DirectoryError(f"User not found: {dn}", 404)
            attrs = self.entries[dn]
            for field in ("cn", "sn", "givenName", "mail", "uidNumber", "gidNumber", "homeDirectory", "loginShell", "description"):
                if field in data:
                    val = str(data[field]).strip()
                    if val:
                        attrs[field] = [val]
                    else:
                        attrs.pop(field, None)
            if data.get("password"):
                self._passwords[dn] = hash_ssha(data["password"])
            return self._entry_to_dict(dn, attrs)

    def set_password(self, dn: str, new_password: str) -> None:
        if not new_password or len(new_password) < 4:
            raise DirectoryError("Password must be at least 4 characters.")
        with self._lock:
            if dn not in self.entries:
                raise DirectoryError(f"Entry not found: {dn}", 404)
            self._passwords[dn] = hash_ssha(new_password)

    def delete_entry(self, dn: str) -> None:
        with self._lock:
            if dn not in self.entries:
                raise DirectoryError(f"Entry not found: {dn}", 404)
            children = [k for k in self.entries if k != dn and k.lower().endswith("," + dn.lower())]
            if children:
                raise DirectoryError(f"Cannot delete non-empty container ({len(children)} child entries).", 409)
            self.entries.pop(dn, None)
            self._passwords.pop(dn, None)
            # Clean up group memberships
            for g_attrs in self.entries.values():
                for m_attr in ("member", "uniqueMember"):
                    if m_attr in g_attrs and dn in g_attrs[m_attr]:
                        g_attrs[m_attr] = [m for m in g_attrs[m_attr] if m != dn]

    def list_service_accounts(self, query: str = "") -> list[dict[str, Any]]:
        q = query.lower().strip()
        with self._lock:
            res = []
            for dn, attrs in sorted(self.entries.items()):
                if not dn.lower().endswith("," + self.svc_ou.lower()):
                    continue
                if q and q not in dn.lower() and q not in " ".join(sum(attrs.values(), [])).lower():
                    continue
                res.append(self._entry_to_dict(dn, attrs))
            return res

    def create_service_account(self, data: dict[str, Any]) -> dict[str, Any]:
        uid = (data.get("uid") or "").strip()
        if not uid:
            raise DirectoryError("Service account uid is required.")
        dn = f"uid={uid},{self.svc_ou}"
        with self._lock:
            if dn in self.entries:
                raise DirectoryError(f"Service account already exists: {dn}", 409)
            attrs: dict[str, list[str]] = {
                "objectClass": ["top", "account", "inetOrgPerson", "simpleSecurityObject"],
                "uid": [uid],
                "cn": [(data.get("cn") or uid).strip()],
                "sn": [(data.get("sn") or "Service Account").strip()],
            }
            for field in ("mail", "description"):
                if data.get(field):
                    attrs[field] = [str(data[field]).strip()]
            self.entries[dn] = attrs
            if data.get("password"):
                self._passwords[dn] = hash_ssha(data["password"])
            return self._entry_to_dict(dn, attrs)

    def update_service_account(self, dn: str, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if dn not in self.entries:
                raise DirectoryError(f"Service account not found: {dn}", 404)
            attrs = self.entries[dn]
            for field in ("cn", "sn", "mail", "description"):
                if field in data:
                    val = str(data[field]).strip()
                    if val:
                        attrs[field] = [val]
                    else:
                        attrs.pop(field, None)
            if data.get("password"):
                self._passwords[dn] = hash_ssha(data["password"])
            return self._entry_to_dict(dn, attrs)

    def list_groups(self, query: str = "") -> list[dict[str, Any]]:
        q = query.lower().strip()
        with self._lock:
            res = []
            for dn, attrs in sorted(self.entries.items()):
                if not dn.lower().endswith("," + self.groups_ou.lower()):
                    continue
                if q and q not in dn.lower() and q not in " ".join(sum(attrs.values(), [])).lower():
                    continue
                res.append(self._entry_to_dict(dn, attrs))
            return res

    def create_group(self, data: dict[str, Any]) -> dict[str, Any]:
        cn = (data.get("cn") or "").strip()
        if not cn:
            raise DirectoryError("Group cn is required.")
        dn = f"cn={cn},{self.groups_ou}"
        oc = (data.get("objectClass") or self.ldap_cfg.get("group_object_class") or "groupOfNames").strip()
        members = [m.strip() for m in data.get("members", []) if str(m).strip()]
        with self._lock:
            if dn in self.entries:
                raise DirectoryError(f"Group already exists: {dn}", 409)
            attrs: dict[str, list[str]] = {"objectClass": ["top", oc], "cn": [cn]}
            if data.get("description"):
                attrs["description"] = [data["description"].strip()]
            if oc == "posixGroup":
                attrs["gidNumber"] = [str(data.get("gidNumber") or self._next_gid_number())]
                if members:
                    attrs["memberUid"] = members
            elif oc == "groupOfUniqueNames":
                attrs["uniqueMember"] = members or [self.ldap_cfg.get("bind_dn", f"cn=admin,{self.base_dn}")]
            else:
                attrs["member"] = members or [self.ldap_cfg.get("bind_dn", f"cn=admin,{self.base_dn}")]
            self.entries[dn] = attrs
            return self._entry_to_dict(dn, attrs)

    def update_group(self, dn: str, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if dn not in self.entries:
                raise DirectoryError(f"Group not found: {dn}", 404)
            attrs = self.entries[dn]
            if "description" in data:
                val = str(data["description"]).strip()
                if val:
                    attrs["description"] = [val]
                else:
                    attrs.pop("description", None)
            if "members" in data and isinstance(data["members"], list):
                members = [str(m).strip() for m in data["members"] if str(m).strip()]
                oc_list = [x.lower() for x in attrs.get("objectClass", [])]
                if "posixgroup" in oc_list:
                    if members:
                        attrs["memberUid"] = members
                    else:
                        attrs.pop("memberUid", None)
                elif "groupofuniquenames" in oc_list:
                    attrs["uniqueMember"] = members
                else:
                    attrs["member"] = members
            return self._entry_to_dict(dn, attrs)

    def browse(self, base_dn: str = "", query: str = "") -> list[dict[str, Any]]:
        target = (base_dn or self.base_dn).lower()
        q = query.lower().strip()
        with self._lock:
            res = []
            for dn, attrs in sorted(self.entries.items()):
                if not dn.lower().endswith(target):
                    continue
                if q and q not in dn.lower() and q not in " ".join(sum(attrs.values(), [])).lower():
                    continue
                res.append(self._entry_to_dict(dn, attrs))
            return res

    def get_entry(self, dn: str) -> dict[str, Any]:
        with self._lock:
            if dn not in self.entries:
                raise DirectoryError(f"Entry not found: {dn}", 404)
            return self._entry_to_dict(dn, self.entries[dn])

    def create_raw_entry(self, dn: str, attributes: dict[str, Any]) -> dict[str, Any]:
        dn = dn.strip()
        if not dn or "=" not in dn:
            raise DirectoryError("Valid DN is required.")
        with self._lock:
            if dn in self.entries:
                raise DirectoryError(f"Entry already exists: {dn}", 409)
            norm = _normalize_attrs(attributes)
            if "objectClass" not in norm:
                raise DirectoryError("objectClass attribute is required.")
            self.entries[dn] = norm
            return self._entry_to_dict(dn, norm)

    def update_raw_entry(self, dn: str, attributes: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if dn not in self.entries:
                raise DirectoryError(f"Entry not found: {dn}", 404)
            norm = _normalize_attrs(attributes)
            if "objectClass" not in norm:
                norm["objectClass"] = self.entries[dn].get("objectClass", ["top"])
            self.entries[dn] = norm
            return self._entry_to_dict(dn, norm)

    def get_features(self) -> dict[str, Any]:
        return {
            "mode": "mock",
            "root_dse": {
                "vendorName": ["MockLDAP In-Memory Engine"],
                "vendorVersion": ["1.0.0"],
                "namingContexts": [self.base_dn],
                "supportedLDAPVersion": ["3"],
                "supportedExtension": [
                    "1.3.6.1.4.1.4203.1.11.1 (Password Modify)",
                    "1.3.6.1.4.1.1466.20037 (StartTLS)",
                    "1.3.6.1.4.1.4203.1.11.3 (WhoAmI)",
                ],
                "supportedControl": [
                    "1.2.840.113556.1.4.319 (Paged Results)",
                    "1.3.6.1.4.1.4203.1.9.1.1 (Sync Request)",
                ],
                "supportedFeatures": [
                    "1.3.6.1.1.14 (Modify-Increment)",
                    "1.3.6.1.4.1.4203.1.5.1 (All Operational Attributes)",
                ],
                "supportedSASLMechanisms": ["PLAIN", "EXTERNAL"],
            },
            "overlays": [
                {"name": "memberof", "enabled": True, "description": "Simulated memberOf overlay"},
                {"name": "ppolicy", "enabled": True, "description": "Simulated password policy overlay"},
                {"name": "refint", "enabled": True, "description": "Simulated referential integrity"},
            ],
            "note": "Running in mock mode. Switch mode to 'ldap' in Settings to manage a live OpenLDAP/cn=config server.",
        }


class LiveLDAPBackend:
    """Live LDAPv3 directory backend powered by ldap3."""

    def __init__(self, cfg: dict[str, Any]):
        if not HAS_LDAP3:
            raise DirectoryError("ldap3 package is not installed.", 500)
        self.cfg = cfg
        self.ldap_cfg = cfg["ldap"]
        self.base_dn = self.ldap_cfg["base_dn"]
        self.users_ou = self.ldap_cfg["users_ou"]
        self.svc_ou = self.ldap_cfg["service_accounts_ou"]
        self.groups_ou = self.ldap_cfg["groups_ou"]
        self.admin_group_dn = self.ldap_cfg["admin_group_dn"]

    def _build_server(self) -> Server:
        use_ssl = bool(self.ldap_cfg.get("use_ssl") or str(self.ldap_cfg.get("uri", "")).startswith("ldaps://"))
        tls_verify = ssl.CERT_REQUIRED if self.ldap_cfg.get("tls_verify", True) else ssl.CERT_NONE
        ca_path = (self.ldap_cfg.get("ca_cert_path") or "").strip() or None
        tls = Tls(validate=tls_verify, ca_certs_file=ca_path)
        return Server(
            self.ldap_cfg["uri"],
            use_ssl=use_ssl,
            tls=tls,
            get_info=ALL,
            connect_timeout=int(self.ldap_cfg.get("connect_timeout", 8)),
        )

    def _connect(self, user: str | None = None, password: str | None = None, use_config_bind: bool = False) -> Connection:
        server = self._build_server()
        if user is None:
            if use_config_bind and self.ldap_cfg.get("config_bind_dn"):
                user = self.ldap_cfg["config_bind_dn"]
                password = self.ldap_cfg.get("config_bind_password", "")
            else:
                user = self.ldap_cfg.get("bind_dn", "")
                password = self.ldap_cfg.get("bind_password", "")
        try:
            conn = Connection(server, user=user, password=password, auto_bind=False, receive_timeout=10)
            conn.open()
            if self.ldap_cfg.get("start_tls") and not server.ssl:
                conn.start_tls()
            if not conn.bind():
                raise DirectoryError(f"LDAP bind failed: {conn.result.get('description', 'invalid credentials')}", 401)
            return conn
        except DirectoryError:
            raise
        except LDAPException as exc:
            raise DirectoryError(f"LDAP connection error: {exc}", 502) from exc

    def _entry_to_dict(self, entry: Any) -> dict[str, Any]:
        return {
            "dn": entry.entry_dn,
            "attributes": _normalize_attrs(entry.entry_attributes_as_dict),
        }

    def authenticate(self, username: str, password: str) -> dict[str, Any]:
        if not username or not password:
            raise DirectoryError("Username and password are required.", 400)
        id_attr = self.ldap_cfg.get("user_id_attr", "uid")
        with self._connect() as svc_conn:
            if "=" in username:
                user_dn = username
                svc_conn.search(user_dn, "(objectClass=*)", attributes=["uid", "cn", "mail"])
            else:
                filt = f"({id_attr}={ldap3.utils.conv.escape_filter_chars(username)})"
                svc_conn.search(self.base_dn, filt, search_scope=SUBTREE, attributes=["uid", "cn", "mail"])
            if not svc_conn.entries:
                raise DirectoryError("Invalid username or password.", 401)
            entry = svc_conn.entries[0]
            user_dn = entry.entry_dn
            attrs = _normalize_attrs(entry.entry_attributes_as_dict)

        # Verify user credentials via direct bind
        user_conn = self._connect(user=user_dn, password=password)
        user_conn.unbind()

        groups = self.get_user_groups(user_dn)
        if self.admin_group_dn and self.admin_group_dn.lower() not in [g.lower() for g in groups]:
            raise DirectoryError(f"Access denied: user is not a member of {self.admin_group_dn}.", 403)
        return {
            "dn": user_dn,
            "uid": (attrs.get("uid") or [username])[0],
            "cn": (attrs.get("cn") or [username])[0],
            "mail": (attrs.get("mail") or [""])[0],
            "groups": groups,
        }

    def get_user_groups(self, user_dn: str) -> list[str]:
        escaped_dn = ldap3.utils.conv.escape_filter_chars(user_dn)
        uid = user_dn.split(",", 1)[0].split("=", 1)[1] if "=" in user_dn else user_dn
        escaped_uid = ldap3.utils.conv.escape_filter_chars(uid)
        filt = f"(|(member={escaped_dn})(uniqueMember={escaped_dn})(memberUid={escaped_uid}))"
        with self._connect() as conn:
            conn.search(self.groups_ou, filt, search_scope=SUBTREE, attributes=["cn"])
            return sorted(e.entry_dn for e in conn.entries)

    def status(self) -> dict[str, Any]:
        try:
            with self._connect() as conn:
                tls_active = bool(conn.server.ssl or conn.tls_started)
                counts = {
                    "users": len(self.list_users()),
                    "service_accounts": len(self.list_service_accounts()),
                    "groups": len(self.list_groups()),
                }
                return {
                    "connected": True,
                    "mode": "ldap",
                    "uri": self.ldap_cfg["uri"],
                    "base_dn": self.base_dn,
                    "tls_active": tls_active,
                    "counts": counts,
                }
        except DirectoryError as exc:
            return {
                "connected": False,
                "mode": "ldap",
                "uri": self.ldap_cfg["uri"],
                "base_dn": self.base_dn,
                "tls_active": False,
                "error": str(exc),
                "counts": {"users": 0, "service_accounts": 0, "groups": 0},
            }

    def _search_ou(self, base: str, query: str = "", filt: str = "(objectClass=*)") -> list[dict[str, Any]]:
        if query:
            q = ldap3.utils.conv.escape_filter_chars(query.strip())
            filt = f"(&{filt}(|(uid=*{q}*)(cn=*{q}*)(mail=*{q}*)(description=*{q}*)))"
        with self._connect() as conn:
            ok = conn.search(base, filt, search_scope=SUBTREE, attributes=["*"])
            if not ok and conn.result.get("result") == 32:  # noSuchObject
                return []
            return [self._entry_to_dict(e) for e in conn.entries if e.entry_dn.lower() != base.lower()]

    def list_users(self, query: str = "") -> list[dict[str, Any]]:
        return self._search_ou(self.users_ou, query, "(|(objectClass=inetOrgPerson)(objectClass=person))")

    def list_service_accounts(self, query: str = "") -> list[dict[str, Any]]:
        return self._search_ou(self.svc_ou, query, "(objectClass=*)")

    def list_groups(self, query: str = "") -> list[dict[str, Any]]:
        return self._search_ou(
            self.groups_ou,
            query,
            "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))",
        )

    def create_user(self, data: dict[str, Any]) -> dict[str, Any]:
        uid = (data.get("uid") or "").strip()
        if not uid:
            raise DirectoryError("uid is required.")
        dn = f"uid={escape_rdn(uid)},{self.users_ou}"
        cn = (data.get("cn") or uid).strip()
        sn = (data.get("sn") or cn.split()[-1]).strip()
        attrs: dict[str, Any] = {
            "objectClass": ["top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount"],
            "uid": uid,
            "cn": cn,
            "sn": sn,
            "givenName": (data.get("givenName") or cn.split()[0]).strip(),
            "uidNumber": str(data.get("uidNumber") or 10000),
            "gidNumber": str(data.get("gidNumber") or 10000),
            "homeDirectory": (data.get("homeDirectory") or f"/home/{uid}").strip(),
            "loginShell": (data.get("loginShell") or "/bin/bash").strip(),
        }
        for field in ("mail", "description"):
            if data.get(field):
                attrs[field] = str(data[field]).strip()
        if data.get("password"):
            attrs["userPassword"] = hash_ssha(data["password"])
        with self._connect() as conn:
            if not conn.add(dn, attributes=attrs):
                raise DirectoryError(f"Failed to create user: {conn.result.get('description')}: {conn.result.get('message')}")
        return self.get_entry(dn)

    def update_user(self, dn: str, data: dict[str, Any]) -> dict[str, Any]:
        changes: dict[str, list[tuple[int, list[str]]]] = {}
        for field in ("cn", "sn", "givenName", "mail", "uidNumber", "gidNumber", "homeDirectory", "loginShell", "description"):
            if field in data:
                val = str(data[field]).strip()
                changes[field] = [(MODIFY_REPLACE, [val] if val else [])]
        if changes:
            with self._connect() as conn:
                if not conn.modify(dn, changes):
                    raise DirectoryError(f"Failed to update user: {conn.result.get('description')}: {conn.result.get('message')}")
        if data.get("password"):
            self.set_password(dn, data["password"])
        return self.get_entry(dn)

    def set_password(self, dn: str, new_password: str) -> None:
        if not new_password or len(new_password) < 4:
            raise DirectoryError("Password must be at least 4 characters.")
        with self._connect() as conn:
            if not conn.extend.standard.modify_password(user=dn, new_password=new_password):
                # Fallback to direct userPassword replace if extended op not supported
                if not conn.modify(dn, {"userPassword": [(MODIFY_REPLACE, [hash_ssha(new_password)])]}):
                    raise DirectoryError(f"Failed to set password: {conn.result.get('description')}")

    def create_service_account(self, data: dict[str, Any]) -> dict[str, Any]:
        uid = (data.get("uid") or "").strip()
        if not uid:
            raise DirectoryError("Service account uid is required.")
        dn = f"uid={escape_rdn(uid)},{self.svc_ou}"
        attrs: dict[str, Any] = {
            "objectClass": ["top", "account", "inetOrgPerson", "simpleSecurityObject"],
            "uid": uid,
            "cn": (data.get("cn") or uid).strip(),
            "sn": (data.get("sn") or "Service Account").strip(),
        }
        for field in ("mail", "description"):
            if data.get(field):
                attrs[field] = str(data[field]).strip()
        if data.get("password"):
            attrs["userPassword"] = hash_ssha(data["password"])
        with self._connect() as conn:
            if not conn.add(dn, attributes=attrs):
                raise DirectoryError(f"Failed to create service account: {conn.result.get('description')}: {conn.result.get('message')}")
        return self.get_entry(dn)

    def update_service_account(self, dn: str, data: dict[str, Any]) -> dict[str, Any]:
        changes: dict[str, list[tuple[int, list[str]]]] = {}
        for field in ("cn", "sn", "mail", "description"):
            if field in data:
                val = str(data[field]).strip()
                changes[field] = [(MODIFY_REPLACE, [val] if val else [])]
        if changes:
            with self._connect() as conn:
                if not conn.modify(dn, changes):
                    raise DirectoryError(f"Failed to update service account: {conn.result.get('description')}")
        if data.get("password"):
            self.set_password(dn, data["password"])
        return self.get_entry(dn)

    def create_group(self, data: dict[str, Any]) -> dict[str, Any]:
        cn = (data.get("cn") or "").strip()
        if not cn:
            raise DirectoryError("Group cn is required.")
        dn = f"cn={escape_rdn(cn)},{self.groups_ou}"
        oc = (data.get("objectClass") or self.ldap_cfg.get("group_object_class") or "groupOfNames").strip()
        members = [m.strip() for m in data.get("members", []) if str(m).strip()]
        attrs: dict[str, Any] = {"objectClass": ["top", oc], "cn": cn}
        if data.get("description"):
            attrs["description"] = str(data["description"]).strip()
        if oc == "posixGroup":
            attrs["gidNumber"] = str(data.get("gidNumber") or 20000)
            if members:
                attrs["memberUid"] = members
        elif oc == "groupOfUniqueNames":
            attrs["uniqueMember"] = members or [self.ldap_cfg.get("bind_dn")]
        else:
            attrs["member"] = members or [self.ldap_cfg.get("bind_dn")]
        with self._connect() as conn:
            if not conn.add(dn, attributes=attrs):
                raise DirectoryError(f"Failed to create group: {conn.result.get('description')}: {conn.result.get('message')}")
        return self.get_entry(dn)

    def update_group(self, dn: str, data: dict[str, Any]) -> dict[str, Any]:
        entry = self.get_entry(dn)
        oc_list = [x.lower() for x in entry["attributes"].get("objectClass", [])]
        changes: dict[str, list[tuple[int, list[str]]]] = {}
        if "description" in data:
            val = str(data["description"]).strip()
            changes["description"] = [(MODIFY_REPLACE, [val] if val else [])]
        if "members" in data and isinstance(data["members"], list):
            members = [str(m).strip() for m in data["members"] if str(m).strip()]
            if "posixgroup" in oc_list:
                changes["memberUid"] = [(MODIFY_REPLACE, members)]
            elif "groupofuniquenames" in oc_list:
                changes["uniqueMember"] = [(MODIFY_REPLACE, members)]
            else:
                changes["member"] = [(MODIFY_REPLACE, members)]
        if changes:
            with self._connect() as conn:
                if not conn.modify(dn, changes):
                    raise DirectoryError(f"Failed to update group: {conn.result.get('description')}: {conn.result.get('message')}")
        return self.get_entry(dn)

    def browse(self, base_dn: str = "", query: str = "") -> list[dict[str, Any]]:
        target = base_dn or self.base_dn
        filt = "(objectClass=*)"
        if query:
            q = ldap3.utils.conv.escape_filter_chars(query.strip())
            filt = f"(|(cn=*{q}*)(uid=*{q}*)(ou=*{q}*)(description=*{q}*))"
        with self._connect() as conn:
            if not conn.search(target, filt, search_scope=SUBTREE, attributes=["*"], size_limit=500):
                raise DirectoryError(f"Browse failed: {conn.result.get('description')}")
            return [self._entry_to_dict(e) for e in conn.entries]

    def get_entry(self, dn: str) -> dict[str, Any]:
        with self._connect() as conn:
            if not conn.search(dn, "(objectClass=*)", attributes=["*"]):
                raise DirectoryError(f"Entry not found: {dn}", 404)
            if not conn.entries:
                raise DirectoryError(f"Entry not found: {dn}", 404)
            return self._entry_to_dict(conn.entries[0])

    def create_raw_entry(self, dn: str, attributes: dict[str, Any]) -> dict[str, Any]:
        norm = _normalize_attrs(attributes)
        if "objectClass" not in norm:
            raise DirectoryError("objectClass attribute is required.")
        with self._connect() as conn:
            if not conn.add(dn.strip(), attributes=norm):
                raise DirectoryError(f"Create entry failed: {conn.result.get('description')}: {conn.result.get('message')}")
        return self.get_entry(dn.strip())

    def update_raw_entry(self, dn: str, attributes: dict[str, Any]) -> dict[str, Any]:
        existing = self.get_entry(dn)["attributes"]
        norm = _normalize_attrs(attributes)
        changes: dict[str, list[tuple[int, list[str]]]] = {}
        all_keys = set(existing.keys()) | set(norm.keys())
        for k in all_keys:
            if k.lower() == "objectclass":
                continue
            old_v = existing.get(k)
            new_v = norm.get(k)
            if new_v is None and old_v is not None:
                changes[k] = [(MODIFY_DELETE, [])]
            elif new_v is not None and new_v != old_v:
                changes[k] = [(MODIFY_REPLACE, new_v)]
        if changes:
            with self._connect() as conn:
                if not conn.modify(dn, changes):
                    raise DirectoryError(f"Update entry failed: {conn.result.get('description')}: {conn.result.get('message')}")
        return self.get_entry(dn)

    def delete_entry(self, dn: str) -> None:
        with self._connect() as conn:
            if not conn.delete(dn):
                raise DirectoryError(f"Delete failed: {conn.result.get('description')}: {conn.result.get('message')}")

    def get_features(self) -> dict[str, Any]:
        root_dse: dict[str, list[str]] = {}
        overlays: list[dict[str, Any]] = []
        note = ""
        with self._connect() as conn:
            if conn.server.info:
                info = conn.server.info
                for field in (
                    "vendor_name",
                    "vendor_version",
                    "naming_contexts",
                    "supported_ldap_versions",
                    "supported_extensions",
                    "supported_controls",
                    "supported_features",
                    "supported_sasl_mechanisms",
                ):
                    val = getattr(info, field, None)
                    if val:
                        root_dse[field] = [str(x) for x in (val if isinstance(val, (list, tuple, set)) else [val])]
        # Try inspecting cn=config overlays if credentials allow
        try:
            with self._connect(use_config_bind=True) as cfg_conn:
                if cfg_conn.search("cn=config", "(objectClass=olcOverlayConfig)", search_scope=SUBTREE, attributes=["olcOverlay", "objectClass"]):
                    for e in cfg_conn.entries:
                        overlays.append({"dn": e.entry_dn, "enabled": True, "attributes": _normalize_attrs(e.entry_attributes_as_dict)})
        except DirectoryError:
            note = "Configure config_bind_dn / config_bind_password in Settings to inspect and manage cn=config overlays."
        return {"mode": "ldap", "root_dse": root_dse, "overlays": overlays, "note": note}


_mock_instance: MockDirectoryBackend | None = None
_mock_lock = threading.Lock()


def get_backend(cfg: dict[str, Any]) -> MockDirectoryBackend | LiveLDAPBackend:
    global _mock_instance
    if cfg.get("mode", "ldap").lower() == "mock":
        with _mock_lock:
            if _mock_instance is None:
                _mock_instance = MockDirectoryBackend(cfg)
            return _mock_instance
    return LiveLDAPBackend(cfg)


def reset_mock_backend() -> None:
    """Reset the cached mock directory (used by tests and config switches)."""
    global _mock_instance
    with _mock_lock:
        _mock_instance = None
