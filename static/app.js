(() => {
  "use strict";

  const state = {
    csrfToken: "",
    user: null,
    mode: "ldap",
    view: "dashboard",
  };

  const $ = (sel) => document.querySelector(sel);
  const esc = (v) =>
    String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");

  const firstAttr = (entry, key, fallback = "") => {
    const vals = entry?.attributes?.[key];
    return Array.isArray(vals) && vals.length ? vals[0] : fallback;
  };

  function toast(msg, type = "info") {
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = msg;
    $("#toast-container").appendChild(el);
    setTimeout(() => el.remove(), 4000);
  }

  async function api(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (opts.body && !(opts.body instanceof FormData)) {
      headers["Content-Type"] = "application/json";
    }
    if (opts.method && opts.method !== "GET" && state.csrfToken) {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
    const resp = await fetch(url, {
      credentials: "same-origin",
      ...opts,
      headers,
      body:
        opts.body && !(opts.body instanceof FormData)
          ? JSON.stringify(opts.body)
          : opts.body,
    });
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 401 && url !== "/api/auth/login") {
      showLogin();
      throw new Error(data.error || "Session expired.");
    }
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function openModal(title, html, onMount) {
    $("#modal-title").textContent = title;
    $("#modal-body").innerHTML = html;
    $("#modal-overlay").classList.remove("hidden");
    if (typeof onMount === "function") onMount($("#modal-body"));
  }

  function closeModal() {
    $("#modal-overlay").classList.add("hidden");
    $("#modal-body").innerHTML = "";
  }

  function showLogin(meta = {}) {
    state.user = null;
    $("#app-shell").classList.add("hidden");
    $("#login-view").classList.remove("hidden");
    if (meta.mode) $("#login-mode").textContent = meta.mode;
    if (meta.admin_group_dn !== undefined) {
      $("#login-group").textContent = meta.admin_group_dn || "(any valid LDAP user)";
    }
  }

  function showApp(data) {
    state.user = data.user;
    state.csrfToken = data.csrf_token || "";
    state.mode = data.mode || "ldap";
    $("#login-view").classList.add("hidden");
    $("#app-shell").classList.remove("hidden");
    $("#current-user-name").textContent = state.user.cn || state.user.uid;
    $("#current-user-dn").textContent = state.user.dn;
    $("#sidebar-mode").textContent = `mode: ${state.mode}`;
    navigate(state.view);
  }

  function closeMobileMenu() {
    $("#sidebar").classList.remove("open");
    $("#sidebar-backdrop").classList.add("hidden");
  }

  async function navigate(view) {
    state.view = view;
    closeMobileMenu();
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === view);
    });
    const container = $("#view-container");
    container.innerHTML = `<p class="muted">Loading...</p>`;
    try {
      switch (view) {
        case "dashboard":
          await renderDashboard(container);
          break;
        case "users":
          await renderUsers(container);
          break;
        case "service-accounts":
          await renderServiceAccounts(container);
          break;
        case "groups":
          await renderGroups(container);
          break;
        case "directory":
          await renderDirectory(container);
          break;
        case "features":
          await renderFeatures(container);
          break;
        case "ntp":
          await renderNTP(container);
          break;
        case "dns":
          await renderDNS(container);
          break;
        case "ca":
          await renderCA(container);
          break;
        case "audit":
          await renderAudit(container);
          break;
        case "settings":
          await renderSettings(container);
          break;
        default:
          await renderDashboard(container);
      }
    } catch (err) {
      container.innerHTML = `<div class="card"><p class="form-error">${esc(err.message)}</p></div>`;
    }
  }

  /* ---------------------- Dashboard ---------------------- */
  async function renderDashboard(el) {
    const data = await api("/api/dashboard");
    const ldap = data.ldap;
    const sys = data.system;
    const counts = ldap.counts || {};
    const statusBadge = ldap.connected
      ? `<span class="badge badge-ok">Connected</span>`
      : `<span class="badge badge-err">Disconnected</span>`;
    el.innerHTML = `
      <div class="page-header">
        <h1>Dashboard</h1>
        <div class="toolbar">
          ${statusBadge}
          <span class="badge">${esc(ldap.mode)}</span>
          <button class="btn btn-sm" id="dash-refresh">Refresh</button>
        </div>
      </div>
      ${ldap.error ? `<div class="card" style="margin-bottom:1rem"><p class="form-error">${esc(ldap.error)}</p></div>` : ""}
      <div class="grid grid-4" style="margin-bottom:1rem">
        <div class="card"><div class="stat-label">Users</div><div class="stat-value">${counts.users ?? 0}</div><button class="btn btn-sm" data-go="users">Manage</button></div>
        <div class="card"><div class="stat-label">Service Accounts</div><div class="stat-value">${counts.service_accounts ?? 0}</div><button class="btn btn-sm" data-go="service-accounts">Manage</button></div>
        <div class="card"><div class="stat-label">Groups</div><div class="stat-value">${counts.groups ?? 0}</div><button class="btn btn-sm" data-go="groups">Manage</button></div>
        <div class="card"><div class="stat-label">Stored CA Certs</div><div class="stat-value">${sys.ca_count ?? 0}</div><button class="btn btn-sm" data-go="ca">Manage</button></div>
      </div>
      <div class="grid grid-2">
        <div class="card">
          <h3>Directory Connection</h3>
          <p class="small"><strong>URI:</strong> <code>${esc(ldap.uri)}</code></p>
          <p class="small"><strong>Base DN:</strong> <code>${esc(ldap.base_dn)}</code></p>
          <p class="small"><strong>TLS Active:</strong> ${ldap.tls_active ? "Yes" : "No"}</p>
          <p class="small"><strong>Active CA:</strong> <code>${esc(sys.ca_cert_path || "System default")}</code></p>
        </div>
        <div class="card">
          <h3>System Network Settings</h3>
          <p class="small"><strong>Apply to host OS:</strong> ${sys.apply_changes ? '<span class="badge badge-ok">Enabled</span>' : '<span class="badge badge-warn">Dry-run / App config only</span>'}</p>
          <p class="small"><strong>NTP (${esc(sys.ntp_backend)}):</strong> ${esc((sys.ntp_servers || []).join(", ") || "None")}</p>
          <p class="small"><strong>DNS (${esc(sys.dns_backend)}):</strong> ${esc((sys.dns_servers || []).join(", ") || "None")}</p>
          <p class="small"><strong>Search Domains:</strong> ${esc((sys.dns_search_domains || []).join(", ") || "None")}</p>
        </div>
      </div>
      <div class="card" style="margin-top:1rem">
        <h3>Recent Activity</h3>
        ${renderAuditTable(data.recent_audit || [])}
      </div>
    `;
    el.querySelector("#dash-refresh").onclick = () => renderDashboard(el);
    el.querySelectorAll("[data-go]").forEach((b) => (b.onclick = () => navigate(b.dataset.go)));
  }

  /* ---------------------- Users ---------------------- */
  async function renderUsers(el, query = "") {
    const data = await api(`/api/users?q=${encodeURIComponent(query)}`);
    const rows = data.items
      .map(
        (u) => `
      <tr>
        <td><strong>${esc(firstAttr(u, "uid"))}</strong><div class="muted small">${esc(u.dn)}</div></td>
        <td>${esc(firstAttr(u, "cn"))}</td>
        <td>${esc(firstAttr(u, "mail"))}</td>
        <td>${esc(firstAttr(u, "uidNumber"))} / ${esc(firstAttr(u, "gidNumber"))}</td>
        <td class="actions">
          <button class="btn btn-sm" data-edit="${esc(u.dn)}">Edit</button>
          <button class="btn btn-sm" data-pw="${esc(u.dn)}">Password</button>
          <button class="btn btn-sm btn-danger" data-del="${esc(u.dn)}">Delete</button>
        </td>
      </tr>`
      )
      .join("");
    el.innerHTML = `
      <div class="page-header">
        <h1>Users</h1>
        <div class="toolbar">
          <input id="user-search" type="search" placeholder="Search users..." value="${esc(query)}" style="width:200px" />
          <button class="btn btn-primary" id="add-user-btn">+ Add User</button>
        </div>
      </div>
      <div class="card table-wrap">
        <table>
          <thead><tr><th>UID / DN</th><th>Full Name</th><th>Email</th><th>UID/GID</th><th>Actions</th></tr></thead>
          <tbody>${rows || `<tr><td colspan="5" class="muted">No users found.</td></tr>`}</tbody>
        </table>
      </div>
    `;
    const search = el.querySelector("#user-search");
    search.onkeydown = (e) => { if (e.key === "Enter") renderUsers(el, search.value); };
    el.querySelector("#add-user-btn").onclick = () => openUserModal(null, () => renderUsers(el, query));
    el.querySelectorAll("[data-edit]").forEach((btn) => {
      btn.onclick = () => {
        const entry = data.items.find((x) => x.dn === btn.dataset.edit);
        openUserModal(entry, () => renderUsers(el, query));
      };
    });
    el.querySelectorAll("[data-pw]").forEach((btn) => {
      btn.onclick = () => openPasswordModal(`/api/users/${encodeURIComponent(btn.dataset.pw)}/password`, btn.dataset.pw);
    });
    el.querySelectorAll("[data-del]").forEach((btn) => {
      btn.onclick = async () => {
        if (!confirm(`Delete user ${btn.dataset.del}?`)) return;
        try {
          await api(`/api/users/${encodeURIComponent(btn.dataset.del)}`, { method: "DELETE" });
          toast("User deleted.", "success");
          renderUsers(el, query);
        } catch (err) { toast(err.message, "error"); }
      };
    });
  }

  function openUserModal(entry, onDone) {
    const isEdit = Boolean(entry);
    openModal(
      isEdit ? "Edit User" : "Add User",
      `<form id="user-form">
        <div class="form-grid">
          <label>UID (username) <input name="uid" value="${esc(firstAttr(entry, "uid"))}" ${isEdit ? "disabled" : "required"} /></label>
          <label>Full Name (cn) <input name="cn" value="${esc(firstAttr(entry, "cn"))}" required /></label>
          <label>First Name (givenName) <input name="givenName" value="${esc(firstAttr(entry, "givenName"))}" /></label>
          <label>Last Name (sn) <input name="sn" value="${esc(firstAttr(entry, "sn"))}" /></label>
          <label>Email <input name="mail" type="email" value="${esc(firstAttr(entry, "mail"))}" /></label>
          <label>UID Number <input name="uidNumber" value="${esc(firstAttr(entry, "uidNumber"))}" placeholder="Auto" /></label>
          <label>GID Number <input name="gidNumber" value="${esc(firstAttr(entry, "gidNumber", "1000"))}" /></label>
          <label>Home Directory <input name="homeDirectory" value="${esc(firstAttr(entry, "homeDirectory"))}" placeholder="/home/uid" /></label>
          <label>Login Shell <input name="loginShell" value="${esc(firstAttr(entry, "loginShell", "/bin/bash"))}" /></label>
          ${isEdit ? "" : `<label>Initial Password <input name="password" type="password" /></label>`}
        </div>
        <label>Description <input name="description" value="${esc(firstAttr(entry, "description"))}" /></label>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost" data-close>Cancel</button>
          <button type="submit" class="btn btn-primary">${isEdit ? "Save Changes" : "Create User"}</button>
        </div>
      </form>`,
      (body) => {
        body.querySelector("[data-close]").onclick = closeModal;
        body.querySelector("#user-form").onsubmit = async (e) => {
          e.preventDefault();
          const payload = Object.fromEntries(new FormData(e.target).entries());
          try {
            if (isEdit) {
              await api(`/api/users/${encodeURIComponent(entry.dn)}`, { method: "PUT", body: payload });
              toast("User updated.", "success");
            } else {
              await api("/api/users", { method: "POST", body: payload });
              toast("User created.", "success");
            }
            closeModal();
            onDone();
          } catch (err) { toast(err.message, "error"); }
        };
      }
    );
  }

  /* ---------------------- Service Accounts ---------------------- */
  async function renderServiceAccounts(el, query = "") {
    const data = await api(`/api/service-accounts?q=${encodeURIComponent(query)}`);
    const rows = data.items
      .map(
        (s) => `
      <tr>
        <td><strong>${esc(firstAttr(s, "uid"))}</strong><div class="muted small">${esc(s.dn)}</div></td>
        <td>${esc(firstAttr(s, "cn"))}</td>
        <td>${esc(firstAttr(s, "description"))}</td>
        <td class="actions">
          <button class="btn btn-sm" data-edit="${esc(s.dn)}">Edit</button>
          <button class="btn btn-sm" data-pw="${esc(s.dn)}">Password</button>
          <button class="btn btn-sm btn-danger" data-del="${esc(s.dn)}">Delete</button>
        </td>
      </tr>`
      )
      .join("");
    el.innerHTML = `
      <div class="page-header">
        <h1>Service Accounts</h1>
        <div class="toolbar">
          <input id="svc-search" type="search" placeholder="Search service accounts..." value="${esc(query)}" style="width:220px" />
          <button class="btn btn-primary" id="add-svc-btn">+ Add Service Account</button>
        </div>
      </div>
      <div class="card table-wrap">
        <table>
          <thead><tr><th>UID / DN</th><th>Display Name</th><th>Description</th><th>Actions</th></tr></thead>
          <tbody>${rows || `<tr><td colspan="4" class="muted">No service accounts found.</td></tr>`}</tbody>
        </table>
      </div>
    `;
    const search = el.querySelector("#svc-search");
    search.onkeydown = (e) => { if (e.key === "Enter") renderServiceAccounts(el, search.value); };
    el.querySelector("#add-svc-btn").onclick = () => openServiceModal(null, () => renderServiceAccounts(el, query));
    el.querySelectorAll("[data-edit]").forEach((btn) => {
      btn.onclick = () => {
        const entry = data.items.find((x) => x.dn === btn.dataset.edit);
        openServiceModal(entry, () => renderServiceAccounts(el, query));
      };
    });
    el.querySelectorAll("[data-pw]").forEach((btn) => {
      btn.onclick = () => openPasswordModal(`/api/service-accounts/${encodeURIComponent(btn.dataset.pw)}/password`, btn.dataset.pw);
    });
    el.querySelectorAll("[data-del]").forEach((btn) => {
      btn.onclick = async () => {
        if (!confirm(`Delete service account ${btn.dataset.del}?`)) return;
        try {
          await api(`/api/service-accounts/${encodeURIComponent(btn.dataset.del)}`, { method: "DELETE" });
          toast("Service account deleted.", "success");
          renderServiceAccounts(el, query);
        } catch (err) { toast(err.message, "error"); }
      };
    });
  }

  function openServiceModal(entry, onDone) {
    const isEdit = Boolean(entry);
    openModal(
      isEdit ? "Edit Service Account" : "Add Service Account",
      `<form id="svc-form">
        <div class="form-grid">
          <label>UID <input name="uid" value="${esc(firstAttr(entry, "uid"))}" ${isEdit ? "disabled" : "required"} placeholder="svc-app" /></label>
          <label>Display Name (cn) <input name="cn" value="${esc(firstAttr(entry, "cn"))}" required /></label>
          <label>Email <input name="mail" type="email" value="${esc(firstAttr(entry, "mail"))}" /></label>
          ${isEdit ? "" : `<label>Initial Password <input name="password" type="password" /></label>`}
        </div>
        <label>Description <input name="description" value="${esc(firstAttr(entry, "description"))}" /></label>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost" data-close>Cancel</button>
          <button type="submit" class="btn btn-primary">${isEdit ? "Save Changes" : "Create"}</button>
        </div>
      </form>`,
      (body) => {
        body.querySelector("[data-close]").onclick = closeModal;
        body.querySelector("#svc-form").onsubmit = async (e) => {
          e.preventDefault();
          const payload = Object.fromEntries(new FormData(e.target).entries());
          try {
            if (isEdit) {
              await api(`/api/service-accounts/${encodeURIComponent(entry.dn)}`, { method: "PUT", body: payload });
              toast("Service account updated.", "success");
            } else {
              await api("/api/service-accounts", { method: "POST", body: payload });
              toast("Service account created.", "success");
            }
            closeModal();
            onDone();
          } catch (err) { toast(err.message, "error"); }
        };
      }
    );
  }

  function openPasswordModal(url, targetDn) {
    openModal(
      "Set Password",
      `<form id="pw-form">
        <p class="small muted">Target: <code>${esc(targetDn)}</code></p>
        <label>New Password <input name="password" type="password" minlength="4" required /></label>
        <label>Confirm Password <input name="confirm" type="password" minlength="4" required /></label>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost" data-close>Cancel</button>
          <button type="submit" class="btn btn-primary">Update Password</button>
        </div>
      </form>`,
      (body) => {
        body.querySelector("[data-close]").onclick = closeModal;
        body.querySelector("#pw-form").onsubmit = async (e) => {
          e.preventDefault();
          const f = new FormData(e.target);
          if (f.get("password") !== f.get("confirm")) {
            toast("Passwords do not match.", "error");
            return;
          }
          try {
            await api(url, { method: "POST", body: { password: f.get("password") } });
            toast("Password updated.", "success");
            closeModal();
          } catch (err) { toast(err.message, "error"); }
        };
      }
    );
  }

  /* ---------------------- Groups ---------------------- */
  function groupMembers(g) {
    const a = g?.attributes || {};
    return a.member || a.uniqueMember || a.memberUid || [];
  }

  async function renderGroups(el, query = "") {
    const data = await api(`/api/groups?q=${encodeURIComponent(query)}`);
    const rows = data.items
      .map(
        (g) => `
      <tr>
        <td><strong>${esc(firstAttr(g, "cn"))}</strong><div class="muted small">${esc(g.dn)}</div></td>
        <td>${esc((g.attributes.objectClass || []).filter((x) => x.toLowerCase() !== "top").join(", "))}</td>
        <td>${groupMembers(g).length} member(s)</td>
        <td>${esc(firstAttr(g, "description"))}</td>
        <td class="actions">
          <button class="btn btn-sm" data-edit="${esc(g.dn)}">Edit</button>
          <button class="btn btn-sm btn-danger" data-del="${esc(g.dn)}">Delete</button>
        </td>
      </tr>`
      )
      .join("");
    el.innerHTML = `
      <div class="page-header">
        <h1>Groups</h1>
        <div class="toolbar">
          <input id="grp-search" type="search" placeholder="Search groups..." value="${esc(query)}" style="width:200px" />
          <button class="btn btn-primary" id="add-grp-btn">+ Add Group</button>
        </div>
      </div>
      <div class="card table-wrap">
        <table>
          <thead><tr><th>Group / DN</th><th>ObjectClass</th><th>Members</th><th>Description</th><th>Actions</th></tr></thead>
          <tbody>${rows || `<tr><td colspan="5" class="muted">No groups found.</td></tr>`}</tbody>
        </table>
      </div>
    `;
    const search = el.querySelector("#grp-search");
    search.onkeydown = (e) => { if (e.key === "Enter") renderGroups(el, search.value); };
    el.querySelector("#add-grp-btn").onclick = () => openGroupModal(null, () => renderGroups(el, query));
    el.querySelectorAll("[data-edit]").forEach((btn) => {
      btn.onclick = () => {
        const entry = data.items.find((x) => x.dn === btn.dataset.edit);
        openGroupModal(entry, () => renderGroups(el, query));
      };
    });
    el.querySelectorAll("[data-del]").forEach((btn) => {
      btn.onclick = async () => {
        if (!confirm(`Delete group ${btn.dataset.del}?`)) return;
        try {
          await api(`/api/groups/${encodeURIComponent(btn.dataset.del)}`, { method: "DELETE" });
          toast("Group deleted.", "success");
          renderGroups(el, query);
        } catch (err) { toast(err.message, "error"); }
      };
    });
  }

  function openGroupModal(entry, onDone) {
    const isEdit = Boolean(entry);
    const members = groupMembers(entry).join("\n");
    openModal(
      isEdit ? "Edit Group" : "Add Group",
      `<form id="grp-form">
        <div class="form-grid">
          <label>Group Name (cn) <input name="cn" value="${esc(firstAttr(entry, "cn"))}" ${isEdit ? "disabled" : "required"} /></label>
          ${
            isEdit
              ? ""
              : `<label>ObjectClass
                  <select name="objectClass">
                    <option value="groupOfNames">groupOfNames (member DN)</option>
                    <option value="groupOfUniqueNames">groupOfUniqueNames (uniqueMember DN)</option>
                    <option value="posixGroup">posixGroup (memberUid)</option>
                  </select>
                </label>`
          }
        </div>
        <label>Description <input name="description" value="${esc(firstAttr(entry, "description"))}" /></label>
        <label>Members (one DN or uid per line)
          <textarea name="members" placeholder="uid=alice,ou=users,dc=example,dc=local">${esc(members)}</textarea>
        </label>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost" data-close>Cancel</button>
          <button type="submit" class="btn btn-primary">${isEdit ? "Save Changes" : "Create Group"}</button>
        </div>
      </form>`,
      (body) => {
        body.querySelector("[data-close]").onclick = closeModal;
        body.querySelector("#grp-form").onsubmit = async (e) => {
          e.preventDefault();
          const f = new FormData(e.target);
          const payload = {
            cn: f.get("cn"),
            objectClass: f.get("objectClass"),
            description: f.get("description"),
            members: String(f.get("members") || "")
              .split("\n")
              .map((s) => s.trim())
              .filter(Boolean),
          };
          try {
            if (isEdit) {
              await api(`/api/groups/${encodeURIComponent(entry.dn)}`, { method: "PUT", body: payload });
              toast("Group updated.", "success");
            } else {
              await api("/api/groups", { method: "POST", body: payload });
              toast("Group created.", "success");
            }
            closeModal();
            onDone();
          } catch (err) { toast(err.message, "error"); }
        };
      }
    );
  }

  /* ---------------------- Directory Browser ---------------------- */
  async function renderDirectory(el, query = "") {
    const data = await api(`/api/directory?q=${encodeURIComponent(query)}`);
    const rows = data.items
      .map(
        (e) => `
      <tr>
        <td><code>${esc(e.dn)}</code></td>
        <td>${esc((e.attributes.objectClass || []).join(", "))}</td>
        <td class="actions">
          <button class="btn btn-sm" data-edit="${esc(e.dn)}">Edit Attributes</button>
          <button class="btn btn-sm btn-danger" data-del="${esc(e.dn)}">Delete</button>
        </td>
      </tr>`
      )
      .join("");
    el.innerHTML = `
      <div class="page-header">
        <h1>Directory Browser</h1>
        <div class="toolbar">
          <input id="dir-search" type="search" placeholder="Filter DN/attrs..." value="${esc(query)}" style="width:200px" />
          <button class="btn btn-primary" id="add-entry-btn">+ Add Raw Entry / OU</button>
        </div>
      </div>
      <div class="card table-wrap">
        <table>
          <thead><tr><th>Distinguished Name</th><th>objectClass</th><th>Actions</th></tr></thead>
          <tbody>${rows || `<tr><td colspan="3" class="muted">No entries found.</td></tr>`}</tbody>
        </table>
      </div>
    `;
    const search = el.querySelector("#dir-search");
    search.onkeydown = (e) => { if (e.key === "Enter") renderDirectory(el, search.value); };
    el.querySelector("#add-entry-btn").onclick = () => openRawEntryModal(null, () => renderDirectory(el, query));
    el.querySelectorAll("[data-edit]").forEach((btn) => {
      btn.onclick = () => {
        const entry = data.items.find((x) => x.dn === btn.dataset.edit);
        openRawEntryModal(entry, () => renderDirectory(el, query));
      };
    });
    el.querySelectorAll("[data-del]").forEach((btn) => {
      btn.onclick = async () => {
        if (!confirm(`Delete LDAP entry ${btn.dataset.del}?`)) return;
        try {
          await api(`/api/directory/entry/${encodeURIComponent(btn.dataset.del)}`, { method: "DELETE" });
          toast("Entry deleted.", "success");
          renderDirectory(el, query);
        } catch (err) { toast(err.message, "error"); }
      };
    });
  }

  function openRawEntryModal(entry, onDone) {
    const isEdit = Boolean(entry);
    const defaultJson = isEdit
      ? JSON.stringify(entry.attributes, null, 2)
      : JSON.stringify({ objectClass: ["top", "organizationalUnit"], ou: ["apps"], description: ["Application entries"] }, null, 2);
    openModal(
      isEdit ? "Edit LDAP Entry" : "Add LDAP Entry / OU",
      `<form id="raw-form">
        <label>Distinguished Name (DN)
          <input name="dn" value="${esc(entry?.dn || "")}" ${isEdit ? "disabled" : "required"} placeholder="ou=apps,dc=example,dc=local" />
        </label>
        <label>Attributes (JSON)
          <textarea name="attributes" style="min-height:240px">${esc(defaultJson)}</textarea>
        </label>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost" data-close>Cancel</button>
          <button type="submit" class="btn btn-primary">${isEdit ? "Save Entry" : "Create Entry"}</button>
        </div>
      </form>`,
      (body) => {
        body.querySelector("[data-close]").onclick = closeModal;
        body.querySelector("#raw-form").onsubmit = async (e) => {
          e.preventDefault();
          const f = new FormData(e.target);
          let attrs;
          try { attrs = JSON.parse(String(f.get("attributes"))); }
          catch { toast("Attributes must be valid JSON.", "error"); return; }
          try {
            if (isEdit) {
              await api(`/api/directory/entry/${encodeURIComponent(entry.dn)}`, { method: "PUT", body: { attributes: attrs } });
              toast("Entry updated.", "success");
            } else {
              await api("/api/directory", { method: "POST", body: { dn: f.get("dn"), attributes: attrs } });
              toast("Entry created.", "success");
            }
            closeModal();
            onDone();
          } catch (err) { toast(err.message, "error"); }
        };
      }
    );
  }

  /* ---------------------- LDAP Features ---------------------- */
  async function renderFeatures(el) {
    const data = await api("/api/features");
    const rootHtml = Object.entries(data.root_dse || {})
      .map(([k, v]) => `<tr><td><strong>${esc(k)}</strong></td><td>${(v || []).map((x) => `<div><code>${esc(x)}</code></div>`).join("")}</td></tr>`)
      .join("");
    const ovRows = (data.overlays || [])
      .map((o) => `<tr><td><strong>${esc(o.name || o.dn)}</strong></td><td><span class="badge badge-ok">enabled</span></td><td class="muted small">${esc(o.description || JSON.stringify(o.attributes || {}))}</td></tr>`)
      .join("");
    el.innerHTML = `
      <div class="page-header"><h1>LDAP Features &amp; Overlays</h1><span class="badge">${esc(data.mode)}</span></div>
      ${data.note ? `<div class="card" style="margin-bottom:1rem"><p class="muted small" style="margin:0">${esc(data.note)}</p></div>` : ""}
      <div class="card" style="margin-bottom:1rem">
        <h3>Configured Overlays (cn=config)</h3>
        <div class="table-wrap"><table><thead><tr><th>Overlay</th><th>Status</th><th>Details</th></tr></thead><tbody>${ovRows || `<tr><td colspan="3" class="muted">No overlays reported.</td></tr>`}</tbody></table></div>
      </div>
      <div class="card">
        <h3>RootDSE Capabilities</h3>
        <div class="table-wrap"><table><thead><tr><th>Attribute</th><th>Values</th></tr></thead><tbody>${rootHtml || `<tr><td colspan="2" class="muted">No RootDSE info available.</td></tr>`}</tbody></table></div>
      </div>
    `;
  }

  /* ---------------------- NTP ---------------------- */
  async function renderNTP(el) {
    const data = await api("/api/system/ntp");
    el.innerHTML = `
      <div class="page-header"><h1>NTP Servers</h1></div>
      <div class="card">
        <p class="muted small">Host OS apply mode: ${data.apply_changes ? '<span class="badge badge-ok">Enabled</span>' : '<span class="badge badge-warn">Dry-run (app config only)</span>'}</p>
        <form id="ntp-form">
          <div class="form-grid">
            <label>Backend
              <select name="backend">
                <option value="timesyncd" ${data.backend === "timesyncd" ? "selected" : ""}>systemd-timesyncd</option>
                <option value="chrony" ${data.backend === "chrony" ? "selected" : ""}>chrony</option>
              </select>
            </label>
            <label>Config File Path <input name="config_path" value="${esc(data.config_path)}" /></label>
          </div>
          <label>NTP Servers (one hostname or IP per line)
            <textarea name="servers">${esc((data.servers || []).join("\n"))}</textarea>
          </label>
          <button type="submit" class="btn btn-primary">Save NTP Configuration</button>
        </form>
        <div id="ntp-result" style="margin-top:1rem"></div>
      </div>
    `;
    el.querySelector("#ntp-form").onsubmit = async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      const servers = String(f.get("servers") || "").split("\n").map((s) => s.trim()).filter(Boolean);
      try {
        const res = await api("/api/system/ntp", {
          method: "PUT",
          body: { backend: f.get("backend"), config_path: f.get("config_path"), servers },
        });
        toast(res.message, "success");
        el.querySelector("#ntp-result").innerHTML = `<p class="small">${esc(res.message)}</p><pre>${esc(res.rendered)}</pre>`;
      } catch (err) { toast(err.message, "error"); }
    };
  }

  /* ---------------------- DNS ---------------------- */
  async function renderDNS(el) {
    const data = await api("/api/system/dns");
    el.innerHTML = `
      <div class="page-header"><h1>DNS Servers</h1></div>
      <div class="card">
        <p class="muted small">Host OS apply mode: ${data.apply_changes ? '<span class="badge badge-ok">Enabled</span>' : '<span class="badge badge-warn">Dry-run (app config only)</span>'}</p>
        <form id="dns-form">
          <div class="form-grid">
            <label>Backend
              <select name="backend">
                <option value="resolved" ${data.backend === "resolved" ? "selected" : ""}>systemd-resolved</option>
                <option value="resolvconf" ${data.backend === "resolvconf" ? "selected" : ""}>resolv.conf</option>
              </select>
            </label>
            <label>Config File Path <input name="config_path" value="${esc(data.config_path)}" /></label>
          </div>
          <label>DNS Servers (one IP per line)
            <textarea name="servers">${esc((data.servers || []).join("\n"))}</textarea>
          </label>
          <label>Search Domains (one domain per line)
            <textarea name="search_domains" style="min-height:80px">${esc((data.search_domains || []).join("\n"))}</textarea>
          </label>
          <button type="submit" class="btn btn-primary">Save DNS Configuration</button>
        </form>
        <div id="dns-result" style="margin-top:1rem"></div>
      </div>
    `;
    el.querySelector("#dns-form").onsubmit = async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      const servers = String(f.get("servers") || "").split("\n").map((s) => s.trim()).filter(Boolean);
      const search_domains = String(f.get("search_domains") || "").split("\n").map((s) => s.trim()).filter(Boolean);
      try {
        const res = await api("/api/system/dns", {
          method: "PUT",
          body: { backend: f.get("backend"), config_path: f.get("config_path"), servers, search_domains },
        });
        toast(res.message, "success");
        el.querySelector("#dns-result").innerHTML = `<p class="small">${esc(res.message)}</p><pre>${esc(res.rendered)}</pre>`;
      } catch (err) { toast(err.message, "error"); }
    };
  }

  /* ---------------------- CA Certificates ---------------------- */
  async function renderCA(el) {
    const data = await api("/api/system/ca");
    const rows = (data.certificates || [])
      .map(
        (c) => `
      <tr>
        <td><strong>${esc(c.filename)}</strong><div class="muted small truncate">${esc(c.subject || c.error || "")}</div></td>
        <td class="small"><code>${esc(c.sha256_fingerprint || "")}</code></td>
        <td class="small">${esc((c.not_after || "").slice(0, 10))}</td>
        <td class="actions">
          ${data.active_ca_path === c.path ? `<span class="badge badge-ok">Active</span>` : ""}
          <button class="btn btn-sm btn-danger" data-del="${esc(c.filename)}">Delete</button>
        </td>
      </tr>`
      )
      .join("");
    el.innerHTML = `
      <div class="page-header"><h1>CA Certificates</h1></div>
      <div class="card" style="margin-bottom:1rem">
        <h3>Upload or Paste PEM CA Certificate</h3>
        <form id="ca-form">
          <div class="form-grid">
            <label>Filename <input name="filename" value="custom-ldap-ca.crt" /></label>
            <label>Upload .crt / .pem file <input name="file" type="file" accept=".crt,.pem,.cer" /></label>
          </div>
          <label>Or paste PEM content
            <textarea name="pem" placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"></textarea>
          </label>
          <label class="checkbox"><input type="checkbox" name="set_active" checked /> Set as active CA certificate for LDAP TLS verification</label>
          <button type="submit" class="btn btn-primary">Validate &amp; Save CA</button>
        </form>
      </div>
      <div class="card table-wrap">
        <h3>Stored Certificates</h3>
        <p class="small muted">Active LDAP CA: <code>${esc(data.active_ca_path || "System default")}</code></p>
        <table>
          <thead><tr><th>Filename / Subject</th><th>SHA-256 Fingerprint</th><th>Expires</th><th>Status</th></tr></thead>
          <tbody>${rows || `<tr><td colspan="4" class="muted">No custom CA certificates uploaded yet.</td></tr>`}</tbody>
        </table>
      </div>
    `;
    el.querySelector("#ca-form").onsubmit = async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      const file = f.get("file");
      try {
        if (file && file.size > 0) {
          const upload = new FormData();
          upload.append("file", file);
          upload.append("set_active", e.target.set_active.checked ? "true" : "false");
          const res = await api("/api/system/ca", { method: "POST", body: upload });
          toast(res.message, "success");
        } else {
          const res = await api("/api/system/ca", {
            method: "POST",
            body: { filename: f.get("filename"), pem: f.get("pem"), set_active: e.target.set_active.checked },
          });
          toast(res.message, "success");
        }
        renderCA(el);
      } catch (err) { toast(err.message, "error"); }
    };
    el.querySelectorAll("[data-del]").forEach((btn) => {
      btn.onclick = async () => {
        if (!confirm(`Delete CA certificate ${btn.dataset.del}?`)) return;
        try {
          await api(`/api/system/ca/${encodeURIComponent(btn.dataset.del)}`, { method: "DELETE" });
          toast("CA certificate removed.", "success");
          renderCA(el);
        } catch (err) { toast(err.message, "error"); }
      };
    });
  }

  /* ---------------------- Audit Log ---------------------- */
  function renderAuditTable(entries) {
    if (!entries.length) return `<p class="muted small">No audit entries yet.</p>`;
    const rows = entries
      .map(
        (e) => `
      <tr>
        <td class="small muted">${esc((e.ts || "").replace("T", " ").slice(0, 19))}</td>
        <td><strong>${esc(e.actor)}</strong></td>
        <td><code>${esc(e.action)}</code></td>
        <td class="small"><code>${esc(e.target)}</code></td>
        <td><span class="badge ${e.status === "ok" ? "badge-ok" : "badge-err"}">${esc(e.status)}</span></td>
      </tr>`
      )
      .join("");
    return `<div class="table-wrap"><table><thead><tr><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  async function renderAudit(el) {
    const data = await api("/api/audit?limit=200");
    el.innerHTML = `
      <div class="page-header"><h1>Audit Log</h1><button class="btn btn-sm" id="audit-refresh">Refresh</button></div>
      <div class="card">${renderAuditTable(data.entries || [])}</div>
    `;
    el.querySelector("#audit-refresh").onclick = () => renderAudit(el);
  }

  /* ---------------------- Settings ---------------------- */
  async function renderSettings(el) {
    const cfg = await api("/api/settings");
    const l = cfg.ldap || {};
    const s = cfg.system || {};
    el.innerHTML = `
      <div class="page-header"><h1>Settings</h1></div>
      <form id="settings-form" class="card">
        <h3>Directory Backend</h3>
        <div class="form-grid">
          <label>Mode
            <select name="mode">
              <option value="ldap" ${cfg.mode === "ldap" ? "selected" : ""}>Live LDAPv3 Server</option>
              <option value="mock" ${cfg.mode === "mock" ? "selected" : ""}>Mock In-Memory (Testing)</option>
            </select>
          </label>
          <label>LDAP URI <input name="uri" value="${esc(l.uri)}" placeholder="ldaps://ldap.example.local:636" /></label>
          <label>Base DN <input name="base_dn" value="${esc(l.base_dn)}" /></label>
          <label>Admin Login Group DN <input name="admin_group_dn" value="${esc(l.admin_group_dn)}" /></label>
          <label>Bind DN <input name="bind_dn" value="${esc(l.bind_dn)}" /></label>
          <label>Bind Password <input name="bind_password" type="password" placeholder="${l.has_bind_password ? "•••• (leave blank to keep)" : "Not set"}" /></label>
          <label>Users OU <input name="users_ou" value="${esc(l.users_ou)}" /></label>
          <label>Service Accounts OU <input name="service_accounts_ou" value="${esc(l.service_accounts_ou)}" /></label>
          <label>Groups OU <input name="groups_ou" value="${esc(l.groups_ou)}" /></label>
          <label>Default Group ObjectClass
            <select name="group_object_class">
              <option value="groupOfNames" ${l.group_object_class === "groupOfNames" ? "selected" : ""}>groupOfNames</option>
              <option value="groupOfUniqueNames" ${l.group_object_class === "groupOfUniqueNames" ? "selected" : ""}>groupOfUniqueNames</option>
              <option value="posixGroup" ${l.group_object_class === "posixGroup" ? "selected" : ""}>posixGroup</option>
            </select>
          </label>
          <label>cn=config Bind DN <input name="config_bind_dn" value="${esc(l.config_bind_dn)}" placeholder="Optional" /></label>
          <label>cn=config Bind Password <input name="config_bind_password" type="password" placeholder="${l.has_config_bind_password ? "•••• (leave blank to keep)" : "Optional"}" /></label>
          <label>Active CA Cert Path <input name="ca_cert_path" value="${esc(l.ca_cert_path)}" /></label>
        </div>
        <div class="form-grid" style="margin:0.5rem 0 1rem">
          <label class="checkbox"><input type="checkbox" name="use_ssl" ${l.use_ssl ? "checked" : ""} /> Use SSL (LDAPS)</label>
          <label class="checkbox"><input type="checkbox" name="start_tls" ${l.start_tls ? "checked" : ""} /> Use StartTLS</label>
          <label class="checkbox"><input type="checkbox" name="tls_verify" ${l.tls_verify !== false ? "checked" : ""} /> Verify TLS Certificate</label>
          <label class="checkbox"><input type="checkbox" name="apply_changes" ${s.apply_changes ? "checked" : ""} /> Apply NTP/DNS/CA changes to host OS</label>
        </div>
        <button type="submit" class="btn btn-primary">Save Settings</button>
      </form>
    `;
    el.querySelector("#settings-form").onsubmit = async (e) => {
      e.preventDefault();
      const form = e.target;
      const payload = {
        mode: form.mode.value,
        ldap: {
          uri: form.uri.value.trim(),
          base_dn: form.base_dn.value.trim(),
          admin_group_dn: form.admin_group_dn.value.trim(),
          bind_dn: form.bind_dn.value.trim(),
          bind_password: form.bind_password.value,
          users_ou: form.users_ou.value.trim(),
          service_accounts_ou: form.service_accounts_ou.value.trim(),
          groups_ou: form.groups_ou.value.trim(),
          group_object_class: form.group_object_class.value,
          config_bind_dn: form.config_bind_dn.value.trim(),
          config_bind_password: form.config_bind_password.value,
          ca_cert_path: form.ca_cert_path.value.trim(),
          use_ssl: form.use_ssl.checked,
          start_tls: form.start_tls.checked,
          tls_verify: form.tls_verify.checked,
        },
        system: { apply_changes: form.apply_changes.checked },
      };
      try {
        await api("/api/settings", { method: "PUT", body: payload });
        state.mode = payload.mode;
        $("#sidebar-mode").textContent = `mode: ${state.mode}`;
        toast("Settings saved.", "success");
      } catch (err) { toast(err.message, "error"); }
    };
  }

  /* ---------------------- Events & Bootstrap ---------------------- */
  $("#login-form").onsubmit = async (e) => {
    e.preventDefault();
    const errEl = $("#login-error");
    errEl.classList.add("hidden");
    try {
      const data = await api("/api/auth/login", {
        method: "POST",
        body: {
          username: $("#login-username").value.trim(),
          password: $("#login-password").value,
        },
      });
      $("#login-password").value = "";
      showApp(data);
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  };

  const doLogout = async () => {
    await api("/api/auth/logout", { method: "POST" }).catch(() => {});
    const meta = await api("/api/auth/me").catch(() => ({}));
    showLogin(meta);
  };
  $("#logout-btn").onclick = doLogout;
  $("#mobile-logout-btn").onclick = doLogout;

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.onclick = () => navigate(btn.dataset.view);
  });

  $("#menu-toggle").onclick = () => {
    $("#sidebar").classList.toggle("open");
    $("#sidebar-backdrop").classList.toggle("hidden");
  };
  $("#sidebar-backdrop").onclick = closeMobileMenu;
  $("#modal-close").onclick = closeModal;
  $("#modal-overlay").onclick = (e) => { if (e.target.id === "modal-overlay") closeModal(); };

  (async () => {
    try {
      const me = await api("/api/auth/me");
      if (me.authenticated) showApp(me);
      else showLogin(me);
    } catch {
      showLogin();
    }
  })();
})();
