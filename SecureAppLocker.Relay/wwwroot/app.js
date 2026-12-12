"use strict";
/* SecureAppLocker Remote PWA — vanilla JS, no build step.
   Works against both relays (same API): live status via WebSocket
   (/api/events/ws, Cloudflare relay) or Server-Sent Events
   (/api/events, ASP.NET relay), with a slow polling fallback;
   actions are optimistic only in the toast, device state always
   comes back from the relay/agent. */

const $ = (id) => document.getElementById(id);
const state = {
  me: null,
  devices: [],
  users: [],
  needsSetup: false,
  unlockDeviceId: null,
  unlockMinutes: 15,
  events: null,
};

async function api(path, options = {}) {
  const res = await fetch(path, {
    method: options.method || "GET",
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "XMLHttpRequest",
    },
    body: options.body ? JSON.stringify(options.body) : undefined,
    credentials: "same-origin",
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (!res.ok) {
    const err = new Error((data && data.error) || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

let toastTimer = null;
function toast(message) {
  const el = $("toast");
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 3600);
}

function relTime(iso) {
  if (!iso) return "never";
  const diff = Date.now() - new Date(iso).getTime();
  const mins = Math.round(diff / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(mins / 60);
  if (hours < 24) return `${hours} h ago`;
  return new Date(iso).toLocaleDateString();
}
function untilTime(iso) {
  return new Date(iso).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
}

/* ------------------------------ auth ------------------------------ */

async function boot() {
  try {
    const setup = await api("/api/setup/status");
    state.needsSetup = setup.needsSetup;
  } catch { /* relay unreachable; auth form will surface errors */ }

  try {
    state.me = await api("/api/auth/me");
    showApp();
  } catch {
    showAuth();
  }
}

function showAuth() {
  $("appView").hidden = true;
  $("authView").hidden = false;
  $("logoutBtn").hidden = true;
  $("whoami").hidden = true;
  if (state.needsSetup) {
    $("authTitle").textContent = "Create admin account";
    $("authSubtitle").textContent =
      "First run: create the admin account for this relay. You will manage users and paired devices.";
    $("authSubmit").textContent = "Create admin & sign in";
    $("authPassword").autocomplete = "new-password";
  } else {
    $("authTitle").textContent = "Sign in";
    $("authSubtitle").textContent = "Remote control for your paired Windows devices.";
    $("authSubmit").textContent = "Sign in";
    $("authPassword").autocomplete = "current-password";
  }
  $("authUsername").focus();
}

$("authForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errorEl = $("authError");
  errorEl.hidden = true;
  $("authSubmit").disabled = true;
  try {
    const body = {
      username: $("authUsername").value.trim(),
      password: $("authPassword").value,
    };
    state.me = await api(state.needsSetup ? "/api/setup" : "/api/auth/login",
      { method: "POST", body });
    state.needsSetup = false;
    $("authPassword").value = "";
    showApp();
  } catch (err) {
    errorEl.textContent = err.message;
    errorEl.hidden = false;
  } finally {
    $("authSubmit").disabled = false;
  }
});

$("logoutBtn").addEventListener("click", async () => {
  try { await api("/api/auth/logout", { method: "POST", body: {} }); } catch { }
  state.me = null;
  stopEvents();
  showAuth();
});

/* ------------------------------ app ------------------------------- */

function showApp() {
  $("authView").hidden = true;
  $("appView").hidden = false;
  $("logoutBtn").hidden = false;
  const who = $("whoami");
  who.hidden = false;
  who.textContent = `${state.me.username} · ${state.me.role}`;
  document.querySelectorAll("[data-admin-only]").forEach((el) => {
    el.hidden = state.me.role !== "Admin";
  });
  refreshDevices();
  if (state.me.role === "Admin") refreshUsers();
  startEvents();
}

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) =>
      t.classList.toggle("is-active", t === tab));
    ["devices", "pair", "users", "audit"].forEach((name) => {
      $("tab-" + name).hidden = name !== tab.dataset.tab;
    });
    if (tab.dataset.tab === "audit") refreshAudit();
    if (tab.dataset.tab === "users") refreshUsers();
    if (tab.dataset.tab === "devices") refreshDevices();
  });
});

function startEvents() {
  stopEvents();
  let debounce = null;
  const onDevicesChanged = () => {
    clearTimeout(debounce);
    debounce = setTimeout(refreshDevices, 250);
  };
  // Prefer a WebSocket (Cloudflare relay: hibernatable, free-plan
  // friendly). The ASP.NET relay has no /api/events/ws, so if the
  // socket fails before opening, fall back to its SSE endpoint.
  // The 20 s polling below covers both failing.
  try {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/api/events/ws`);
    let opened = false;
    ws.addEventListener("open", () => { opened = true; });
    ws.addEventListener("message", (e) => {
      try {
        if (JSON.parse(e.data).type === "devices") onDevicesChanged();
      } catch { /* ignore malformed frames */ }
    });
    ws.addEventListener("close", () => {
      if (!opened && state.me) startSseEvents(onDevicesChanged);
    });
    ws.addEventListener("error", () => { try { ws.close(); } catch { } });
    state.events = ws;
  } catch {
    startSseEvents(onDevicesChanged);
  }
}
function startSseEvents(onDevicesChanged) {
  try {
    state.events = new EventSource("/api/events");
    state.events.addEventListener("devices", onDevicesChanged);
  } catch { /* polling fallback below covers it */ }
}
function stopEvents() {
  if (state.events) { state.events.close(); state.events = null; }
}
setInterval(() => { if (state.me) refreshDevices(true); }, 20000);

/* ---------------------------- devices ----------------------------- */

async function refreshDevices(quiet = false) {
  try {
    state.devices = await api("/api/devices");
    renderDevices();
  } catch (err) {
    if (err.status === 401) { state.me = null; stopEvents(); showAuth(); }
    else if (!quiet) toast(err.message);
  }
}

function statusPill(device) {
  if (!device.online) return `<span class="pill">Offline</span>`;
  const s = device.status;
  if (!s) return `<span class="pill">Online</span>`;
  if (!s.protectionActive) return `<span class="pill">Protection off</span>`;
  if (s.pausedUntilUtc && new Date(s.pausedUntilUtc) > new Date())
    return `<span class="pill pill-paused">Paused until ${untilTime(s.pausedUntilUtc)}</span>`;
  if (s.unlockedUntilUtc && new Date(s.unlockedUntilUtc) > new Date())
    return `<span class="pill pill-unlocked">Unlocked until ${untilTime(s.unlockedUntilUtc)}</span>`;
  if (s.usbUnlocked) return `<span class="pill pill-unlocked">USB unlocked</span>`;
  return `<span class="pill pill-locked">Locked</span>`;
}

function renderDevices() {
  const list = $("deviceList");
  $("devicesEmpty").hidden = state.devices.length > 0;
  $("lockAllBtn").disabled = !state.devices.some((d) => d.online && d.permissions.canLock);
  const isAdmin = state.me.role === "Admin";

  list.innerHTML = state.devices.map((d) => `
    <article class="device-card" data-device="${esc(d.id)}">
      <div class="device-head">
        <div>
          <div class="device-name">${esc(d.name)}</div>
          <div class="device-meta">
            <span class="dot ${d.online ? "dot-online" : ""}"></span>${d.online ? "Online" : "Last seen " + relTime(d.lastSeenUtc)}
            ${d.ownerUsername ? " · " + esc(d.ownerUsername) : ""}
          </div>
        </div>
        ${statusPill(d)}
      </div>
      <div class="device-actions">
        ${d.permissions.canLock
          ? `<button class="btn btn-danger" data-action="lock" ${d.online ? "" : "disabled"}>Lock</button>` : ""}
        ${d.permissions.canUnlock
          ? `<button class="btn btn-primary" data-action="unlock" ${d.online ? "" : "disabled"}>Unlock…</button>` : ""}
      </div>
      ${isAdmin ? `
      <details class="device-manage">
        <summary>Manage</summary>
        <label>Assigned user
          <select data-manage="owner">
            <option value="">— unassigned —</option>
            ${state.users.map((u) => `<option value="${esc(u.id)}"
              ${u.id === d.ownerUserId ? "selected" : ""}>${esc(u.username)}</option>`).join("")}
          </select>
        </label>
        <label class="check"><input type="checkbox" data-manage="canView" ${d.permissions.canView ? "checked" : ""}> View status</label>
        <label class="check"><input type="checkbox" data-manage="canLock" ${d.permissions.canLock ? "checked" : ""}> Lock</label>
        <label class="check"><input type="checkbox" data-manage="canUnlock" ${d.permissions.canUnlock ? "checked" : ""}> Unlock</label>
        <div class="device-actions">
          <button class="btn" data-action="save-assignment">Save assignment</button>
          <button class="btn btn-ghost" data-action="revoke">Unpair device</button>
        </div>
      </details>` : ""}
    </article>`).join("");
}

$("deviceList").addEventListener("click", async (e) => {
  const button = e.target.closest("[data-action]");
  if (!button) return;
  const card = button.closest("[data-device]");
  const deviceId = card.dataset.device;
  const device = state.devices.find((d) => d.id === deviceId);
  const action = button.dataset.action;

  if (action === "lock") {
    button.disabled = true;
    try {
      const result = await api(`/api/devices/${deviceId}/lock`, { method: "POST", body: {} });
      toast(result.success ? `${device.name} locked.` : result.message || "Lock failed.");
    } catch (err) { toast(err.message); }
    refreshDevices(true);
  }

  if (action === "unlock") {
    state.unlockDeviceId = deviceId;
    $("unlockTitle").textContent = `Unlock ${device.name}`;
    $("unlockError").hidden = true;
    $("unlockPassword").value = "";
    $("unlockSheet").hidden = false;
    $("unlockPassword").focus();
  }

  if (action === "save-assignment") {
    const get = (name) => card.querySelector(`[data-manage="${name}"]`);
    try {
      await api(`/api/devices/${deviceId}/assignment`, {
        method: "PUT",
        body: {
          userId: get("owner").value || null,
          canView: get("canView").checked,
          canLock: get("canLock").checked,
          canUnlock: get("canUnlock").checked,
        },
      });
      toast("Assignment saved.");
      refreshDevices(true);
    } catch (err) { toast(err.message); }
  }

  if (action === "revoke") {
    if (!confirm(`Unpair ${device.name}? Its credential stops working immediately.`)) return;
    try {
      await api(`/api/devices/${deviceId}`, { method: "DELETE", body: {} });
      toast(`${device.name} unpaired.`);
      refreshDevices(true);
    } catch (err) { toast(err.message); }
  }
});

$("lockAllBtn").addEventListener("click", async () => {
  $("lockAllBtn").disabled = true;
  try {
    const results = await api("/api/devices/lock-all", { method: "POST", body: {} });
    const ok = results.filter((r) => r.result.success).length;
    toast(`Locked ${ok} of ${results.length} device(s).`);
  } catch (err) { toast(err.message); }
  refreshDevices(true);
});

/* ---------------------------- unlock ------------------------------ */

$("durationChips").addEventListener("click", (e) => {
  const chip = e.target.closest("[data-minutes]");
  if (!chip) return;
  state.unlockMinutes = parseInt(chip.dataset.minutes, 10);
  document.querySelectorAll("#durationChips .chip").forEach((c) =>
    c.classList.toggle("is-active", c === chip));
});

function closeUnlock() {
  $("unlockSheet").hidden = true;
  $("unlockPassword").value = "";
  state.unlockDeviceId = null;
}
$("unlockCancel").addEventListener("click", closeUnlock);
$("unlockSheet").addEventListener("click", (e) => {
  if (e.target === $("unlockSheet")) closeUnlock();
});

$("unlockForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errorEl = $("unlockError");
  errorEl.hidden = true;
  $("unlockSubmit").disabled = true;
  try {
    const result = await api(`/api/devices/${state.unlockDeviceId}/unlock`, {
      method: "POST",
      body: { password: $("unlockPassword").value, minutes: state.unlockMinutes },
    });
    if (result.success) {
      toast(`Unlocked for ${state.unlockMinutes} minutes.`);
      closeUnlock();
    } else {
      errorEl.textContent = result.code === "locked_out"
        ? `Too many failed attempts. Try again in ${result.lockoutSeconds ?? "a few"} seconds.`
        : (result.message || "Unlock failed.");
      errorEl.hidden = false;
      $("unlockPassword").select();
    }
  } catch (err) {
    errorEl.textContent = err.message;
    errorEl.hidden = false;
  } finally {
    $("unlockSubmit").disabled = false;
    refreshDevices(true);
  }
});

/* ---------------------------- pairing ----------------------------- */

$("pairForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const result = await api("/api/pairing-codes", {
      method: "POST",
      body: {
        ownerUserId: $("pairOwner").value || null,
        canView: $("pairCanView").checked,
        canLock: $("pairCanLock").checked,
        canUnlock: $("pairCanUnlock").checked,
      },
    });
    $("pairCode").textContent = result.code;
    $("pairExpiry").textContent =
      `Expires ${untilTime(result.expiresAtUtc)} · relay address: ${location.origin}`;
    $("pairResult").hidden = false;
  } catch (err) { toast(err.message); }
});

/* ----------------------------- users ------------------------------ */

async function refreshUsers() {
  try {
    state.users = await api("/api/users");
    renderUsers();
    $("pairOwner").innerHTML = state.users.map((u) =>
      `<option value="${esc(u.id)}" ${u.id === state.me.id ? "selected" : ""}>${esc(u.username)} (${esc(u.role)})</option>`
    ).join("");
    renderDevices(); // owner dropdowns in Manage sections
  } catch (err) { toast(err.message); }
}

function renderUsers() {
  $("userList").innerHTML = state.users.map((u) => `
    <div class="row-card" data-user="${esc(u.id)}">
      <div>
        <div class="audit-action">${esc(u.username)}
          <span class="pill">${esc(u.role)}</span>
          ${u.disabled ? '<span class="pill pill-locked">Disabled</span>' : ""}
        </div>
        <div class="audit-meta">Created ${new Date(u.createdAtUtc).toLocaleDateString()}</div>
      </div>
      <div class="row-actions">
        <button class="btn" data-user-action="reset">Reset password</button>
        <button class="btn" data-user-action="toggle-disabled">${u.disabled ? "Enable" : "Disable"}</button>
        <button class="btn btn-ghost" data-user-action="delete">Delete</button>
      </div>
    </div>`).join("");
}

$("userList").addEventListener("click", async (e) => {
  const button = e.target.closest("[data-user-action]");
  if (!button) return;
  const userId = button.closest("[data-user]").dataset.user;
  const user = state.users.find((u) => u.id === userId);
  try {
    if (button.dataset.userAction === "reset") {
      const password = prompt(`New password for ${user.username} (min. 10 characters):`);
      if (!password) return;
      await api(`/api/users/${userId}`, { method: "PUT", body: { newPassword: password } });
      toast(`Password reset for ${user.username}.`);
    } else if (button.dataset.userAction === "toggle-disabled") {
      await api(`/api/users/${userId}`, {
        method: "PUT", body: { disabled: !user.disabled },
      });
      toast(user.disabled ? `${user.username} enabled.` : `${user.username} disabled.`);
    } else if (button.dataset.userAction === "delete") {
      if (!confirm(`Delete user ${user.username}?`)) return;
      await api(`/api/users/${userId}`, { method: "DELETE", body: {} });
      toast(`${user.username} deleted.`);
    }
    refreshUsers();
  } catch (err) { toast(err.message); }
});

$("createUserForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/users", {
      method: "POST",
      body: {
        username: $("newUsername").value.trim(),
        password: $("newUserPassword").value,
        role: $("newUserRole").value,
      },
    });
    $("newUsername").value = "";
    $("newUserPassword").value = "";
    toast("User created.");
    refreshUsers();
  } catch (err) { toast(err.message); }
});

/* ----------------------------- audit ------------------------------ */

async function refreshAudit() {
  try {
    const entries = await api("/api/audit?limit=100");
    $("auditList").innerHTML = entries.length === 0
      ? '<p class="empty">No activity yet.</p>'
      : entries.map((entry) => `
        <div class="row-card">
          <div>
            <div class="audit-action">${esc(entry.action.replaceAll("_", " "))}
              ${entry.deviceName ? " · " + esc(entry.deviceName) : ""}</div>
            <div class="audit-meta">${esc(entry.actor)} · ${new Date(entry.atUtc).toLocaleString()}
              ${entry.detail ? " · " + esc(entry.detail) : ""}</div>
          </div>
          <span class="pill ${entry.result === "ok" ? "pill-unlocked" : "pill-paused"}">${esc(entry.result)}</span>
        </div>`).join("");
  } catch (err) { toast(err.message); }
}
$("refreshAuditBtn").addEventListener("click", refreshAudit);

/* ------------------------------ PWA ------------------------------- */

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => { });
}

boot();
