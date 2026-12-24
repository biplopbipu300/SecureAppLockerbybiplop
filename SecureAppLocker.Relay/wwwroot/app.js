"use strict";
/* AppLock by Biplop Remote PWA — vanilla JS, no build step.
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
  setupTokenRequired: false,
  unlockDeviceId: null,
  unlockMode: "unlock", // "unlock" | "pause" (same sheet)
  unlockMinutes: 15,
  resetUserId: null,
  events: null,
  eventsTimer: null,
  eventsHeartbeat: null,
  pairExpiresAt: null,
  pairTimer: null,
  installPrompt: null,
  devicesLoaded: false,
  seq: { devices: 0, users: 0, audit: 0 },
  signature: { devices: "", users: "" },
};

async function api(path, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || 30000);
  let res;
  try {
    res = await fetch(path, {
      method: options.method || "GET",
      headers: {
        "Content-Type": "application/json",
        "X-Requested-With": "XMLHttpRequest",
      },
      body: options.body ? JSON.stringify(options.body) : undefined,
      credentials: "same-origin",
      signal: controller.signal,
    });
  } catch (err) {
    const friendly = new Error(err.name === "AbortError"
      ? "The relay took too long to respond. Check the device and retry."
      : "Cannot reach the relay. Check your connection and retry.");
    friendly.network = true;
    throw friendly;
  } finally {
    clearTimeout(timer);
  }
  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (!res.ok) {
    let message = (data && data.error) || `Request failed (${res.status})`;
    const retryAfter = Number(res.headers.get("Retry-After"));
    if (res.status === 429 && Number.isFinite(retryAfter) && retryAfter > 0) {
      message += ` Retry in about ${Math.ceil(retryAfter / 60)} min.`;
    }
    const err = new Error(message);
    err.status = res.status;
    throw err;
  }
  return data;
}

/** Escape every server/user-controlled string before innerHTML. */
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
  toastTimer = setTimeout(() => { el.hidden = true; }, 4200);
}

function relTime(iso) {
  if (!iso) return "never";
  const t = new Date(iso).getTime();
  if (!Number.isFinite(t)) return "unknown";
  const mins = Math.round((Date.now() - t) / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(mins / 60);
  if (hours < 24) return `${hours} h ago`;
  return new Date(t).toLocaleDateString();
}
function untilTime(iso) {
  const t = new Date(iso).getTime();
  return Number.isFinite(t)
    ? new Date(t).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })
    : "";
}
function isFuture(iso) {
  const t = iso ? new Date(iso).getTime() : NaN;
  return Number.isFinite(t) && t > Date.now();
}

/** Session died (expired/disabled/reset): back to sign-in, cleanly. */
function handle401(err) {
  if (err && err.status === 401 && state.me) {
    state.me = null;
    stopEvents();
    showAuth();
    toast("Your session ended. Sign in again.");
    return true;
  }
  return false;
}

/* ------------------------------ auth ------------------------------ */

async function boot() {
  let relayReachable = true;
  try {
    const setup = await api("/api/setup/status");
    state.needsSetup = setup.needsSetup === true;
    state.setupTokenRequired = setup.setupTokenRequired === true;
  } catch (err) {
    if (err.network) relayReachable = false;
  }
  try {
    state.me = await api("/api/auth/me");
    showApp();
  } catch (err) {
    if (err.network) relayReachable = false;
    showAuth();
    if (!relayReachable) {
      const errorEl = $("authError");
      errorEl.textContent =
        "Cannot reach the relay right now. Check your connection, then retry.";
      errorEl.hidden = false;
    }
  }
}
window.addEventListener("online", () => {
  if (state.me) refreshDevices(true);
  else boot();
});

function clearSessionUi() {
  state.devices = [];
  state.users = [];
  state.devicesLoaded = false;
  state.signature.devices = "";
  state.signature.users = "";
  state.pairExpiresAt = null;
  clearInterval(state.pairTimer);
  $("deviceList").innerHTML = "";
  $("userList").innerHTML = "";
  $("auditList").innerHTML = "";
  $("pairResult").hidden = true;
  $("pairCode").textContent = "";
  closeUnlock();
  closeReset();
  closePassword();
  selectTab("devices", false);
}

function showAuth() {
  clearSessionUi();
  $("appView").hidden = true;
  $("authView").hidden = false;
  $("logoutBtn").hidden = true;
  $("accountBtn").hidden = true;
  $("whoami").hidden = true;
  $("authConfirmWrap").hidden = !state.needsSetup;
  $("authSetupTokenWrap").hidden = !(state.needsSetup && state.setupTokenRequired);
  $("authPasswordHint").hidden = !state.needsSetup;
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
  if (state.needsSetup &&
      $("authPassword").value !== $("authConfirm").value) {
    errorEl.textContent = "Passwords do not match.";
    errorEl.hidden = false;
    $("authConfirm").focus();
    return;
  }
  $("authSubmit").disabled = true;
  try {
    const body = {
      username: $("authUsername").value.trim(),
      password: $("authPassword").value,
    };
    if (state.needsSetup && state.setupTokenRequired) {
      body.setupToken = $("authSetupToken").value;
    }
    state.me = await api(state.needsSetup ? "/api/setup" : "/api/auth/login",
      { method: "POST", body });
    state.needsSetup = false;
    $("authPassword").value = "";
    $("authConfirm").value = "";
    $("authSetupToken").value = "";
    showApp();
  } catch (err) {
    if (err.status === 409) {
      // Someone completed setup first; switch to sign-in.
      state.needsSetup = false;
      showAuth();
    }
    errorEl.textContent = err.message;
    errorEl.hidden = false;
  } finally {
    $("authSubmit").disabled = false;
  }
});

$("logoutBtn").addEventListener("click", async () => {
  let serverOk = true;
  try { await api("/api/auth/logout", { method: "POST", body: {} }); }
  catch { serverOk = false; }
  state.me = null;
  stopEvents();
  showAuth();
  if (!serverOk) {
    toast("Signed out here, but the relay could not be reached to end the session.");
  }
});

/* ------------------------------ app ------------------------------- */

function showApp() {
  $("authView").hidden = true;
  $("appView").hidden = false;
  $("logoutBtn").hidden = false;
  $("accountBtn").hidden = false;
  const who = $("whoami");
  who.hidden = false;
  who.textContent = `${state.me.username} · ${state.me.role}`;
  who.title = who.textContent;
  document.querySelectorAll("[data-admin-only]").forEach((el) => {
    el.hidden = state.me.role !== "Admin";
  });
  refreshDevices();
  if (state.me.role === "Admin") refreshUsers();
  else { state.users = []; state.signature.users = ""; $("userList").innerHTML = ""; }
  startEvents();
}

function selectTab(name, focusTab = true) {
  document.querySelectorAll(".tab").forEach((t) => {
    const active = t.dataset.tab === name;
    t.classList.toggle("is-active", active);
    t.setAttribute("aria-selected", String(active));
    t.tabIndex = active ? 0 : -1;
    if (active && focusTab) t.focus();
  });
  ["devices", "pair", "users", "audit"].forEach((n) => {
    $("tab-" + n).hidden = n !== name;
  });
}
document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    selectTab(tab.dataset.tab, false);
    if (tab.dataset.tab === "audit") refreshAudit();
    if (tab.dataset.tab === "users") refreshUsers();
    if (tab.dataset.tab === "devices") refreshDevices();
  });
  tab.addEventListener("keydown", (e) => {
    const tabs = [...document.querySelectorAll(".tab:not([hidden])")];
    const i = tabs.indexOf(tab);
    let next = null;
    if (e.key === "ArrowRight") next = tabs[(i + 1) % tabs.length];
    else if (e.key === "ArrowLeft") next = tabs[(i - 1 + tabs.length) % tabs.length];
    else if (e.key === "Home") next = tabs[0];
    else if (e.key === "End") next = tabs[tabs.length - 1];
    if (next) { e.preventDefault(); next.click(); selectTab(next.dataset.tab); }
  });
});

/* --------------------------- live events -------------------------- */

function startEvents() {
  stopEvents();
  let debounce = null;
  const onDevicesChanged = () => {
    clearTimeout(debounce);
    debounce = setTimeout(() => refreshDevices(true), 250);
  };
  // Prefer a WebSocket (Cloudflare relay: hibernatable, free-plan
  // friendly). The ASP.NET relay has no /api/events/ws, so if the
  // socket fails before ever opening, fall back to its SSE
  // endpoint. A socket that opened and later drops (network,
  // relay restart) reconnects with backoff. 20 s polling is the
  // final fallback either way.
  let attempt = 0;
  let everOpened = false;
  const connectWs = () => {
    if (!state.me) return;
    let ws;
    try {
      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      ws = new WebSocket(`${proto}//${location.host}/api/events/ws`);
    } catch {
      startSseEvents(onDevicesChanged);
      return;
    }
    state.events = ws;
    ws.addEventListener("open", () => {
      everOpened = true;
      attempt = 0;
      clearInterval(state.eventsHeartbeat);
      // Auto-response pong on the Cloudflare relay; keeps NATs and
      // proxies from silently dropping the idle socket.
      state.eventsHeartbeat = setInterval(() => {
        try { ws.send('{"type":"ping"}'); } catch { /* closing */ }
      }, 30000);
      refreshDevices(true);
    });
    ws.addEventListener("message", (e) => {
      try {
        if (JSON.parse(e.data).type === "devices") onDevicesChanged();
      } catch { /* ignore malformed frames */ }
    });
    ws.addEventListener("close", (e) => {
      clearInterval(state.eventsHeartbeat);
      if (!state.me || state.events !== ws) return;
      if (!everOpened) { startSseEvents(onDevicesChanged); return; }
      if (e.code === 4001) { refreshDevices(true); return; } // session ended
      const delay = Math.min(30000, 1000 * 2 ** attempt++);
      state.eventsTimer = setTimeout(connectWs, delay);
    });
    ws.addEventListener("error", () => { try { ws.close(); } catch { } });
  };
  connectWs();
}
function startSseEvents(onDevicesChanged) {
  try {
    state.events = new EventSource("/api/events");
    state.events.addEventListener("devices", onDevicesChanged);
  } catch { /* polling fallback covers it */ }
}
function stopEvents() {
  clearTimeout(state.eventsTimer);
  clearInterval(state.eventsHeartbeat);
  state.eventsTimer = null;
  if (state.events) {
    const events = state.events;
    state.events = null; // close handler must not reconnect
    try { events.close(); } catch { /* already closed */ }
  }
}
setInterval(() => {
  if (state.me && !document.hidden) refreshDevices(true);
}, 20000);
document.addEventListener("visibilitychange", () => {
  if (state.me && !document.hidden) refreshDevices(true);
});

/* ---------------------------- devices ----------------------------- */

async function refreshDevices(quiet = false) {
  const seq = ++state.seq.devices;
  if (!state.devicesLoaded && !quiet) $("devicesLoading").hidden = false;
  try {
    const devices = await api("/api/devices");
    if (seq !== state.seq.devices || !state.me) return; // stale reply
    state.devices = Array.isArray(devices) ? devices : [];
    state.devicesLoaded = true;
    $("devicesLoading").hidden = true;
    $("devicesError").hidden = true;
    renderDevices();
  } catch (err) {
    if (seq !== state.seq.devices) return;
    $("devicesLoading").hidden = true;
    if (handle401(err)) return;
    if (!state.devicesLoaded) {
      $("devicesErrorText").textContent = err.message;
      $("devicesError").hidden = false;
      $("devicesEmpty").hidden = true;
    } else if (!quiet) toast(err.message);
  }
}
$("devicesRetryBtn").addEventListener("click", () => refreshDevices());

function statusPill(device) {
  if (!device.online) return `<span class="pill">Offline</span>`;
  const s = device.status;
  if (!s) return `<span class="pill">Online</span>`;
  if (!s.protectionActive) return `<span class="pill">Protection off</span>`;
  if (isFuture(s.pausedUntilUtc))
    return `<span class="pill pill-paused">Paused until ${esc(untilTime(s.pausedUntilUtc))}</span>`;
  if (isFuture(s.unlockedUntilUtc))
    return `<span class="pill pill-unlocked">Unlocked until ${esc(untilTime(s.unlockedUntilUtc))}</span>`;
  if (isFuture(s.localUnlockedUntilUtc))
    return `<span class="pill pill-unlocked">Unlocked on PC until ${esc(untilTime(s.localUnlockedUntilUtc))}</span>`;
  if (s.usbUnlocked) return `<span class="pill pill-unlocked">USB unlocked</span>`;
  if (s.locked === false) return `<span class="pill pill-unlocked">Unlocked</span>`;
  return `<span class="pill pill-locked">Locked</span>`;
}

/* Preserve an open Manage section (and unsaved edits / focus)
   across the re-renders that live updates trigger. */
function captureManageState(list) {
  const open = new Map();
  list.querySelectorAll("[data-device]").forEach((card) => {
    const details = card.querySelector(".device-manage");
    if (!details || !details.open) return;
    const get = (name) => card.querySelector(`[data-manage="${name}"]`);
    open.set(card.dataset.device, {
      owner: get("owner")?.value,
      canView: get("canView")?.checked,
      canLock: get("canLock")?.checked,
      canUnlock: get("canUnlock")?.checked,
    });
  });
  const active = document.activeElement;
  const focus = active && list.contains(active) ? {
    device: active.closest("[data-device]")?.dataset.device,
    manage: active.dataset?.manage,
    action: active.dataset?.action,
  } : null;
  return { open, focus };
}
function restoreManageState(list, saved) {
  saved.open.forEach((values, deviceId) => {
    const card = list.querySelector(`[data-device="${CSS.escape(deviceId)}"]`);
    if (!card) return;
    const details = card.querySelector(".device-manage");
    if (details) details.open = true;
    const set = (name, value, isCheck) => {
      const el = card.querySelector(`[data-manage="${name}"]`);
      if (!el || value === undefined) return;
      if (isCheck) el.checked = value; else el.value = value;
    };
    set("owner", values.owner, false);
    set("canView", values.canView, true);
    set("canLock", values.canLock, true);
    set("canUnlock", values.canUnlock, true);
  });
  if (saved.focus?.device) {
    const card = list.querySelector(
      `[data-device="${CSS.escape(saved.focus.device)}"]`);
    const target = saved.focus.manage
      ? card?.querySelector(`[data-manage="${saved.focus.manage}"]`)
      : saved.focus.action
        ? card?.querySelector(`[data-action="${saved.focus.action}"]`)
        : null;
    if (target && !target.disabled) target.focus({ preventScroll: true });
  }
}

function renderDevices() {
  const list = $("deviceList");
  $("devicesEmpty").hidden = state.devices.length > 0 || !state.devicesLoaded;
  const lockable = state.devices.filter((d) => d.permissions?.canLock);
  const lockAll = $("lockAllBtn");
  lockAll.hidden = lockable.length === 0;
  lockAll.disabled = !lockable.some((d) => d.online);
  lockAll.title = lockAll.disabled && lockable.length
    ? "No lockable device is online" : "";
  const isAdmin = state.me?.role === "Admin";
  // Skip no-op re-renders (20 s poll): they would steal focus and
  // collapse Manage sections for no visible change.
  const signature = JSON.stringify([state.devices, state.users, isAdmin]);
  if (signature === state.signature.devices) return;
  state.signature.devices = signature;
  const saved = captureManageState(list);

  list.innerHTML = state.devices.map((d) => {
    // Edit the assignment's permissions, not the admin's own
    // (admins always report all-true). Older ASP.NET relays do
    // not send assignmentPermissions yet; fall back gracefully.
    const assign = d.assignmentPermissions || d.permissions || {};
    return `
    <article class="device-card" data-device="${esc(d.id)}">
      <div class="device-head">
        <div>
          <h3 class="device-name">${esc(d.name)}</h3>
          <div class="device-meta">
            <span class="dot ${d.online ? "dot-online" : ""}" aria-hidden="true"></span>${d.online ? "Online" : "Last seen " + esc(relTime(d.lastSeenUtc))}
            ${d.ownerUsername ? " · " + esc(d.ownerUsername) : ""}
            ${d.agentVersion ? " · agent " + esc(d.agentVersion) : ""}
          </div>
        </div>
        ${statusPill(d)}
      </div>
      <div class="device-actions">
        ${d.permissions?.canLock
          ? `<button class="btn btn-danger" data-action="lock" ${d.online ? "" : "disabled"}>Lock</button>` : ""}
        ${d.permissions?.canUnlock
          ? `<button class="btn btn-primary" data-action="unlock" ${d.online ? "" : "disabled"}>Unlock…</button>` : ""}
        ${d.permissions?.canUnlock
          ? `<button class="btn" data-action="pause" ${d.online ? "" : "disabled"}>${isFuture(d.status?.pausedUntilUtc) ? "Extend pause…" : "Pause…"}</button>` : ""}
      </div>
      ${isAdmin ? `
      <details class="device-manage">
        <summary>Manage</summary>
        <label>Assigned user
          <select data-manage="owner">
            <option value="">— unassigned —</option>
            ${state.users.map((u) => `<option value="${esc(u.id)}"
              ${u.id === d.ownerUserId ? "selected" : ""}>${esc(u.username)}${u.disabled ? " (disabled)" : ""}</option>`).join("")}
          </select>
        </label>
        <label class="check"><input type="checkbox" data-manage="canView" ${assign.canView ? "checked" : ""}> View status</label>
        <label class="check"><input type="checkbox" data-manage="canLock" ${assign.canLock ? "checked" : ""}> Lock</label>
        <label class="check"><input type="checkbox" data-manage="canUnlock" ${assign.canUnlock ? "checked" : ""}> Unlock</label>
        <p class="muted small">Lock or Unlock also grants View. Changes apply on Save.</p>
        <div class="device-actions">
          <button class="btn" data-action="save-assignment">Save assignment</button>
          <button class="btn btn-ghost" data-action="revoke">Unpair device</button>
        </div>
      </details>` : ""}
    </article>`;
  }).join("");
  restoreManageState(list, saved);
}

$("deviceList").addEventListener("click", async (e) => {
  const button = e.target.closest("[data-action]");
  if (!button || button.disabled) return;
  const card = button.closest("[data-device]");
  const deviceId = card.dataset.device;
  const device = state.devices.find((d) => d.id === deviceId);
  if (!device) return;
  const action = button.dataset.action;

  if (action === "lock") {
    button.disabled = true;
    try {
      const result = await api(`/api/devices/${deviceId}/lock`, { method: "POST", body: {} });
      toast(result.success ? `${device.name} locked.` : result.message || "Lock failed.");
    } catch (err) { if (!handle401(err)) toast(err.message); }
    refreshDevices(true);
  }

  if (action === "unlock" || action === "pause") {
    state.unlockDeviceId = deviceId;
    state.unlockMode = action;
    const pause = action === "pause";
    $("unlockTitle").textContent =
      `${pause ? "Pause" : "Unlock"} ${device.name}`;
    $("unlockDesc").textContent = pause
      ? "Enter the master password set on that PC. Protection pauses " +
        "for the chosen time, then re-arms automatically. The password " +
        "is verified on the PC itself and never stored by the relay."
      : "Enter the master password set on that PC. It is verified " +
        "on the PC itself and never stored by the relay.";
    $("durationLabel").textContent = pause ? "Pause for" : "Unlock for";
    $("unlockSubmit").textContent = pause ? "Pause" : "Unlock";
    $("unlockError").hidden = true;
    $("unlockPassword").value = "";
    openSheet("unlockSheet", "unlockPassword", button);
  }

  if (action === "save-assignment") {
    const get = (name) => card.querySelector(`[data-manage="${name}"]`);
    button.disabled = true;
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
      state.signature.devices = ""; // force re-render with saved values
    } catch (err) { if (!handle401(err)) toast(err.message); }
    finally { button.disabled = false; }
    refreshDevices(true);
  }

  if (action === "revoke") {
    if (!confirm(`Unpair ${device.name}? Its credential stops working immediately.`)) return;
    button.disabled = true;
    try {
      await api(`/api/devices/${deviceId}`, { method: "DELETE", body: {} });
      toast(`${device.name} unpaired.`);
    } catch (err) { if (!handle401(err)) toast(err.message); }
    refreshDevices(true);
  }
});

$("lockAllBtn").addEventListener("click", async () => {
  const btn = $("lockAllBtn");
  btn.disabled = true;
  try {
    const results = await api("/api/devices/lock-all", { method: "POST", body: {} });
    const ok = results.filter((r) => r.result.success).length;
    const offline = results.filter((r) => r.result.code === "offline").length;
    toast(`Locked ${ok} of ${results.length} device(s)` +
      (offline ? ` · ${offline} offline.` : "."));
  } catch (err) { if (!handle401(err)) toast(err.message); }
  refreshDevices(true);
});

/* ------------------------- sheets (dialogs) ----------------------- */

const sheetReturnFocus = new Map();
function openSheet(sheetId, focusId, returnTo) {
  sheetReturnFocus.set(sheetId, returnTo || document.activeElement);
  $(sheetId).hidden = false;
  $(focusId).focus();
}
function closeSheet(sheetId) {
  $(sheetId).hidden = true;
  const returnTo = sheetReturnFocus.get(sheetId);
  sheetReturnFocus.delete(sheetId);
  if (returnTo && document.contains(returnTo) && !returnTo.disabled) {
    returnTo.focus({ preventScroll: true });
  }
}
document.querySelectorAll(".sheet-backdrop").forEach((backdrop) => {
  backdrop.addEventListener("click", (e) => {
    if (e.target === backdrop) {
      if (backdrop.id === "unlockSheet") closeUnlock();
      if (backdrop.id === "resetSheet") closeReset();
      if (backdrop.id === "passwordSheet") closePassword();
    }
  });
  backdrop.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      if (backdrop.id === "unlockSheet") closeUnlock();
      if (backdrop.id === "resetSheet") closeReset();
      if (backdrop.id === "passwordSheet") closePassword();
      return;
    }
    if (e.key !== "Tab") return;
    // Keep focus inside the modal sheet.
    const focusable = [...backdrop.querySelectorAll(
      "button:not([disabled]), input:not([disabled]), select:not([disabled])")]
      .filter((el) => el.offsetParent !== null);
    if (!focusable.length) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault(); last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault(); first.focus();
    }
  });
});

/* ---------------------------- unlock ------------------------------ */

function setUnlockMinutes(minutes, focusChip = false) {
  state.unlockMinutes = minutes;
  document.querySelectorAll("#durationChips .chip").forEach((c) => {
    const active = parseInt(c.dataset.minutes, 10) === minutes;
    c.classList.toggle("is-active", active);
    c.setAttribute("aria-checked", String(active));
    c.tabIndex = active ? 0 : -1;
    if (active && focusChip) c.focus();
  });
}
$("durationChips").addEventListener("click", (e) => {
  const chip = e.target.closest("[data-minutes]");
  if (chip) setUnlockMinutes(parseInt(chip.dataset.minutes, 10));
});
$("durationChips").addEventListener("keydown", (e) => {
  const chips = [...document.querySelectorAll("#durationChips .chip")];
  const i = chips.findIndex((c) =>
    parseInt(c.dataset.minutes, 10) === state.unlockMinutes);
  let next = null;
  if (e.key === "ArrowRight" || e.key === "ArrowDown") next = chips[(i + 1) % chips.length];
  else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
    next = chips[(i - 1 + chips.length) % chips.length];
  }
  if (next) {
    e.preventDefault();
    setUnlockMinutes(parseInt(next.dataset.minutes, 10), true);
  }
});

function closeUnlock() {
  if ($("unlockSheet").hidden) return;
  $("unlockPassword").value = "";
  state.unlockDeviceId = null;
  closeSheet("unlockSheet");
}
$("unlockCancel").addEventListener("click", closeUnlock);

$("unlockForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!state.unlockDeviceId) return;
  const errorEl = $("unlockError");
  errorEl.hidden = true;
  $("unlockSubmit").disabled = true;
  try {
    const pause = state.unlockMode === "pause";
    const result = await api(
      `/api/devices/${state.unlockDeviceId}/${pause ? "pause" : "unlock"}`, {
        method: "POST",
        body: { password: $("unlockPassword").value, minutes: state.unlockMinutes },
      });
    if (result.success) {
      toast(pause
        ? `Paused for ${state.unlockMinutes} minutes.`
        : `Unlocked for ${state.unlockMinutes} minutes.`);
      closeUnlock();
    } else {
      errorEl.textContent = result.code === "locked_out"
        ? `Too many failed attempts. Try again in ${result.lockoutSeconds ?? "a few"} seconds.`
        : (result.message || (pause ? "Pause failed." : "Unlock failed."));
      errorEl.hidden = false;
      $("unlockPassword").select();
    }
  } catch (err) {
    if (!handle401(err)) {
      errorEl.textContent = err.message;
      errorEl.hidden = false;
    }
  } finally {
    $("unlockSubmit").disabled = false;
    refreshDevices(true);
  }
});

/* ----------------------- account / password ----------------------- */

function closePassword() {
  if ($("passwordSheet").hidden) return;
  $("currentPassword").value = "";
  $("newPassword").value = "";
  $("confirmPassword").value = "";
  closeSheet("passwordSheet");
}
$("accountBtn").addEventListener("click", (e) => {
  $("passwordError").hidden = true;
  $("currentPassword").value = "";
  $("newPassword").value = "";
  $("confirmPassword").value = "";
  openSheet("passwordSheet", "currentPassword", e.currentTarget);
});
$("passwordCancel").addEventListener("click", closePassword);
$("passwordForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errorEl = $("passwordError");
  errorEl.hidden = true;
  if ($("newPassword").value.length < 10) {
    errorEl.textContent = "New password must be at least 10 characters.";
    errorEl.hidden = false;
    $("newPassword").focus();
    return;
  }
  if ($("newPassword").value !== $("confirmPassword").value) {
    errorEl.textContent = "Passwords do not match.";
    errorEl.hidden = false;
    $("confirmPassword").focus();
    return;
  }
  $("passwordSubmit").disabled = true;
  try {
    await api("/api/me/password", {
      method: "POST",
      body: {
        currentPassword: $("currentPassword").value,
        newPassword: $("newPassword").value,
      },
    });
    closePassword();
    toast("Password changed. Other sessions were signed out.");
  } catch (err) {
    // A 401 here usually means "current password wrong", not a
    // dead session; only treat other 401s as session loss.
    if (!/current password/i.test(err.message) && handle401(err)) return;
    errorEl.textContent = err.message;
    errorEl.hidden = false;
    $("currentPassword").select();
  } finally {
    $("passwordSubmit").disabled = false;
  }
});

/* ---------------------------- pairing ----------------------------- */

function updatePairExpiry() {
  if (!state.pairExpiresAt) return;
  const seconds = Math.round((state.pairExpiresAt - Date.now()) / 1000);
  if (seconds <= 0) {
    $("pairExpiry").textContent = "This code has expired. Generate a new one.";
    $("pairCode").classList.add("pair-code-expired");
    clearInterval(state.pairTimer);
    return;
  }
  const mins = Math.floor(seconds / 60);
  const secs = String(seconds % 60).padStart(2, "0");
  $("pairExpiry").textContent =
    `Expires in ${mins}:${secs} · relay address: ${location.origin}`;
}
$("pairForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const submit = $("pairSubmit");
  submit.disabled = true;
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
    $("pairCode").classList.remove("pair-code-expired");
    state.pairExpiresAt = new Date(result.expiresAtUtc).getTime();
    $("pairResult").hidden = false;
    updatePairExpiry();
    clearInterval(state.pairTimer);
    state.pairTimer = setInterval(updatePairExpiry, 1000);
    toast("Pairing code generated. It works once.");
  } catch (err) { if (!handle401(err)) toast(err.message); }
  finally { submit.disabled = false; }
});
$("pairCopyBtn").addEventListener("click", async () => {
  const text = `Relay: ${location.origin}\nPairing code: ${$("pairCode").textContent}`;
  try {
    await navigator.clipboard.writeText(text);
    toast("Relay address and code copied.");
  } catch {
    toast("Copy failed — select the code and copy it manually.");
  }
});

/* ----------------------------- users ------------------------------ */

async function refreshUsers() {
  const seq = ++state.seq.users;
  try {
    const users = await api("/api/users");
    if (seq !== state.seq.users || !state.me) return;
    state.users = Array.isArray(users) ? users : [];
    $("usersLoading").hidden = true;
    renderUsers();
    const ownerSelect = $("pairOwner");
    const previous = ownerSelect.value;
    ownerSelect.innerHTML = state.users.map((u) =>
      `<option value="${esc(u.id)}">${esc(u.username)} (${esc(u.role)})${u.disabled ? " — disabled" : ""}</option>`
    ).join("");
    ownerSelect.value = state.users.some((u) => u.id === previous)
      ? previous : state.me.id;
    renderDevices(); // owner dropdowns in Manage sections
  } catch (err) {
    if (seq !== state.seq.users) return;
    $("usersLoading").hidden = true;
    if (!handle401(err)) toast(err.message);
  }
}

function renderUsers() {
  const signature = JSON.stringify([state.users, state.me?.id]);
  if (signature === state.signature.users) return;
  state.signature.users = signature;
  $("userList").innerHTML = state.users.map((u) => {
    const self = u.id === state.me.id;
    const created = new Date(u.createdAtUtc);
    return `
    <div class="row-card" data-user="${esc(u.id)}">
      <div>
        <div class="audit-action">${esc(u.username)}
          <span class="pill">${esc(u.role)}</span>
          ${u.disabled ? '<span class="pill pill-locked">Disabled</span>' : ""}
          ${self ? '<span class="pill pill-unlocked">You</span>' : ""}
        </div>
        <div class="audit-meta">Created ${Number.isFinite(created.getTime())
          ? esc(created.toLocaleDateString()) : "unknown"}</div>
      </div>
      <div class="row-actions">
        <button class="btn" data-user-action="reset">Reset password</button>
        <button class="btn" data-user-action="toggle-role">${u.role === "Admin" ? "Make user" : "Make admin"}</button>
        <button class="btn" data-user-action="toggle-disabled" ${self ? "disabled title=\"You cannot disable your own account\"" : ""}>${u.disabled ? "Enable" : "Disable"}</button>
        <button class="btn btn-ghost" data-user-action="delete" ${self ? "disabled title=\"You cannot delete your own account\"" : ""}>Delete</button>
      </div>
    </div>`;
  }).join("");
}

function closeReset() {
  if ($("resetSheet").hidden) return;
  $("resetPassword").value = "";
  $("resetConfirm").value = "";
  state.resetUserId = null;
  closeSheet("resetSheet");
}
$("resetCancel").addEventListener("click", closeReset);
$("resetForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errorEl = $("resetError");
  errorEl.hidden = true;
  if ($("resetPassword").value !== $("resetConfirm").value) {
    errorEl.textContent = "Passwords do not match.";
    errorEl.hidden = false;
    return;
  }
  const userId = state.resetUserId;
  const user = state.users.find((u) => u.id === userId);
  $("resetSubmit").disabled = true;
  try {
    await api(`/api/users/${userId}`, {
      method: "PUT", body: { newPassword: $("resetPassword").value },
    });
    const self = userId === state.me.id;
    closeReset();
    if (self) {
      // Password reset ends every session, including this one.
      state.me = null;
      stopEvents();
      showAuth();
      toast("Password changed. Sign in with the new password.");
      return;
    }
    toast(`Password reset for ${user?.username ?? "user"}. They must sign in again.`);
    refreshUsers();
  } catch (err) {
    if (!handle401(err)) {
      errorEl.textContent = err.message;
      errorEl.hidden = false;
    }
  } finally { $("resetSubmit").disabled = false; }
});

$("userList").addEventListener("click", async (e) => {
  const button = e.target.closest("[data-user-action]");
  if (!button || button.disabled) return;
  const userId = button.closest("[data-user]").dataset.user;
  const user = state.users.find((u) => u.id === userId);
  if (!user) return;
  try {
    if (button.dataset.userAction === "reset") {
      state.resetUserId = userId;
      $("resetTitle").textContent = `Reset password for ${user.username}`;
      $("resetError").hidden = true;
      openSheet("resetSheet", "resetPassword", button);
      return;
    } else if (button.dataset.userAction === "toggle-role") {
      const role = user.role === "Admin" ? "User" : "Admin";
      if (role === "Admin" &&
          !confirm(`Make ${user.username} an admin? Admins can manage all users and devices.`)) return;
      if (role === "User" &&
          !confirm(`Remove admin rights from ${user.username}?`)) return;
      button.disabled = true;
      await api(`/api/users/${userId}`, { method: "PUT", body: { role } });
      toast(`${user.username} is now ${role === "Admin" ? "an admin" : "a user"}.`);
      if (userId === state.me.id) {
        state.me = await api("/api/auth/me");
        showApp();
        return;
      }
    } else if (button.dataset.userAction === "toggle-disabled") {
      if (!user.disabled &&
          !confirm(`Disable ${user.username}? They will be signed out everywhere.`)) return;
      button.disabled = true;
      await api(`/api/users/${userId}`, {
        method: "PUT", body: { disabled: !user.disabled },
      });
      toast(user.disabled ? `${user.username} enabled.` : `${user.username} disabled.`);
    } else if (button.dataset.userAction === "delete") {
      if (!confirm(`Delete user ${user.username}? Their device assignments are removed.`)) return;
      button.disabled = true;
      await api(`/api/users/${userId}`, { method: "DELETE", body: {} });
      toast(`${user.username} deleted.`);
    }
    refreshUsers();
  } catch (err) {
    button.disabled = false;
    if (!handle401(err)) toast(err.message);
  }
});

$("createUserForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const submit = $("createUserSubmit");
  submit.disabled = true;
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
  } catch (err) { if (!handle401(err)) toast(err.message); }
  finally { submit.disabled = false; }
});

/* ----------------------------- audit ------------------------------ */

const AUDIT_LABELS = {
  admin_setup: "Admin account created",
  login: "Sign in",
  logout: "Sign out",
  remote_lock: "Remote lock",
  remote_unlock: "Remote unlock",
  remote_pause: "Remote pause",
  password_changed: "Password changed",
  remote_status: "Status check",
  device_paired: "Device paired",
  device_online: "Device online",
  device_revoked: "Device unpaired",
  device_assignment: "Assignment changed",
  pairing_code_created: "Pairing code created",
  user_created: "User created",
  user_updated: "User updated",
  user_deleted: "User deleted",
};
async function refreshAudit() {
  const seq = ++state.seq.audit;
  $("auditLoading").hidden = false;
  try {
    const entries = await api("/api/audit?limit=100");
    if (seq !== state.seq.audit || !state.me) return;
    $("auditLoading").hidden = true;
    $("auditList").innerHTML = !Array.isArray(entries) || entries.length === 0
      ? '<p class="empty">No activity yet.</p>'
      : entries.map((entry) => {
        const action = String(entry.action ?? "");
        const label = AUDIT_LABELS[action] || action.replaceAll("_", " ");
        const detail = typeof entry.detail === "string"
          ? entry.detail.replace(/^minutes=(\d+)$/, "for $1 min") : "";
        const when = new Date(entry.atUtc);
        const result = String(entry.result ?? "");
        const pillClass = result === "ok" ? "pill-unlocked"
          : ["failed", "denied"].includes(result) ? "pill-locked" : "pill-paused";
        return `
        <div class="row-card">
          <div>
            <div class="audit-action">${esc(label)}
              ${entry.deviceName ? " · " + esc(entry.deviceName) : ""}</div>
            <div class="audit-meta">${esc(entry.actor)} · ${Number.isFinite(when.getTime()) ? esc(when.toLocaleString()) : ""}
              ${detail ? " · " + esc(detail) : ""}</div>
          </div>
          <span class="pill ${pillClass}">${esc(result)}</span>
        </div>`;
      }).join("");
  } catch (err) {
    if (seq !== state.seq.audit) return;
    $("auditLoading").hidden = true;
    if (!handle401(err)) {
      $("auditList").innerHTML =
        `<p class="empty">Could not load activity. ${esc(err.message)}</p>`;
    }
  }
}
$("refreshAuditBtn").addEventListener("click", refreshAudit);

/* ------------------------------ PWA ------------------------------- */

window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  state.installPrompt = e;
  $("installBtn").hidden = false;
});
$("installBtn").addEventListener("click", async () => {
  if (!state.installPrompt) return;
  state.installPrompt.prompt();
  await state.installPrompt.userChoice.catch(() => {});
  state.installPrompt = null;
  $("installBtn").hidden = true;
});
window.addEventListener("appinstalled", () => { $("installBtn").hidden = true; });

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => { });
}

setUnlockMinutes(state.unlockMinutes);
boot();
