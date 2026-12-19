// FMan GUI. Plain ES modules, no build step. Layout follows the FortiOS 7.6 GUI
// (top bar, left menu tree, widget dashboard, list tables) in our own styling.
import { FIELDS, COLS, TABLE_ROUTES } from "./tables.js";

// ------------------------------------------------------------------ helpers
export function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "style") el.style.cssText = v; // CSSOM, allowed by the CSP
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k === "value") el.value = v;
    else if (k === "checked" || k === "disabled" || k === "selected" || k === "readOnly") el[k] = !!v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

export async function api(method, path, body) {
  const opts = { method, headers: { "X-FMan-Request": "1" }, credentials: "same-origin" };
  if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
  const r = await fetch("/api" + path, opts);
  let data = null;
  try { data = await r.json(); } catch { data = null; }
  if (r.status === 401 && !path.startsWith("/auth")) { boot(); throw new Error("Signed out"); }
  if (!r.ok) {
    let msg = data && data.detail;
    if (Array.isArray(msg)) msg = msg.map((d) => `${(d.loc || []).slice(-1)[0]}: ${d.msg}`).join("; ");
    throw new Error(msg || `HTTP ${r.status}`);
  }
  return data;
}

export function toast(msg, err = false) {
  const t = h("div", { class: "toast" + (err ? " err" : "") }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), err ? 7000 : 3500);
}

const ago = (iso) => {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(iso).toLocaleString();
};
export const tag = (cls, text) => h("span", { class: `tag ${cls}` }, text ?? cls);
export const chips = (list) => (list || []).map((x) => h("span", { class: "chip" }, typeof x === "object" ? x.name : x));

// ------------------------------------------------------------------ state
export const state = {
  user: null, meta: null, devices: [], groups: [], pending: 0, features: {},
  scope: JSON.parse(localStorage.getItem("fman.scope") || '{"type":"global","id":null}'),
};

export function scopeLabel(s = state.scope) {
  if (s.type === "global") return "Global library";
  if (s.type === "group") return "Group: " + (state.groups.find((g) => g.id === s.id)?.name || "?");
  return "Firewall: " + (state.devices.find((d) => d.id === s.id)?.name || "?");
}
export const scopeQuery = (s = state.scope) => `scope=${s.type}${s.id ? `&scope_id=${s.id}` : ""}`;

async function refreshLists() {
  [state.devices, state.groups] = await Promise.all([api("GET", "/devices"), api("GET", "/groups")]);
  const s = state.scope;
  if ((s.type === "device" && !state.devices.some((d) => d.id === s.id)) ||
      (s.type === "group" && !state.groups.some((g) => g.id === s.id))) setScope({ type: "global", id: null }, false);
  await refreshFeatures();
}

async function refreshFeatures() {
  const s = state.scope;
  state.features = await api("GET", `/scope/${s.type}/${s.id || 0}/features`);
}

export async function refreshPending() {
  try { state.pending = (await api("GET", "/pending")).total; } catch { /* ignore */ }
  const btn = document.querySelector(".commit-btn");
  if (btn) {
    btn.classList.toggle("idle", !state.pending);
    btn.querySelector(".badge").textContent = state.pending;
  }
}

function setScope(scope, rerender = true) {
  state.scope = scope;
  localStorage.setItem("fman.scope", JSON.stringify(scope));
  if (rerender) refreshFeatures().then(() => { renderShell(); route(); });
}

// ------------------------------------------------------------------ navigation (menu tree)
const ANY = ["global", "group", "device"];
const NAV = [
  { key: "dashboard", label: "Dashboard", ico: "▦", items: [{ r: "dashboard", label: "Status", scopes: ANY }] },
  { key: "network", label: "Network", ico: "⇄", items: [
    { r: "t/interface", label: "Interfaces", scopes: ["device"] },
    { r: "t/dns", label: "DNS", scopes: ["device"] },
  ] },
  { key: "policy", label: "Policy & Objects", ico: "☰", items: [
    { r: "t/policy", label: "Firewall Policy", scopes: ["group", "device"] },
    { r: "t/address", label: "Addresses", scopes: ANY },
    { r: "t/addrgrp", label: "Address Groups", scopes: ANY },
    { r: "t/service", label: "Services", scopes: ANY },
    { r: "t/servicegrp", label: "Service Groups", scopes: ANY },
    { r: "t/schedule", label: "Schedules", scopes: ANY },
  ] },
  { key: "security", label: "Security Profiles", ico: "⛨", items: [
    { r: "t/av", label: "AntiVirus", scopes: ANY },
    { r: "t/webfilter", label: "Web Filter", scopes: ANY },
    { r: "t/ips", label: "Intrusion Prevention", scopes: ANY },
    { r: "t/appctrl", label: "Application Control", scopes: ANY },
  ] },
  { key: "system", label: "System", ico: "⚙", items: [
    { r: "t/admin", label: "Administrators", scopes: ["device"] },
    { r: "system/firmware", label: "Firmware & Features", scopes: ["group", "device"] },
  ] },
  { sep: "Manager" },
  { key: "configure", label: "Configure", ico: "✚", items: [
    { r: "configure/devices", label: "Managed FortiGates", scopes: ANY },
    { r: "configure/onboard", label: "Onboard FortiGate", scopes: ANY },
    { r: "configure/groups", label: "Firewall Groups", scopes: ANY },
    { r: "configure/drift", label: "Config Drift", scopes: ANY },
    { r: "configure/commits", label: "Commit History", scopes: ANY },
    { r: "configure/settings", label: "Manager Settings", scopes: ANY },
  ] },
];

function itemDisabledReason(item) {
  if (item.scopes.includes(state.scope.type)) {
    const gate = state.meta?.menu_gates?.[item.r];
    if (gate && state.features[gate] && !state.features[gate].supported) return state.features[gate].reason;
    return "";
  }
  if (item.scopes.length === 1 && item.scopes[0] === "device") return "Select a single firewall in the scope menu";
  return "Not available in the global library: select a group or firewall";
}

const openGroups = new Set(JSON.parse(localStorage.getItem("fman.nav") || '["dashboard","policy","configure"]'));

function renderSidebar() {
  const cur = location.hash.replace(/^#\/?/, "") || "dashboard";
  const side = h("nav", { class: "sidebar" });
  for (const g of NAV) {
    if (g.sep) { side.append(h("div", { class: "nav-sep" }, g.sep)); continue; }
    const allOff = g.items.every((i) => itemDisabledReason(i));
    const grp = h("div", { class: "nav-group" + (openGroups.has(g.key) ? " open" : "") + (allOff ? " disabled" : "") });
    const head = h("div", { class: "nav-head", title: allOff ? itemDisabledReason(g.items[0]) : g.label,
      onclick: () => {
        grp.classList.toggle("open");
        grp.classList.contains("open") ? openGroups.add(g.key) : openGroups.delete(g.key);
        localStorage.setItem("fman.nav", JSON.stringify([...openGroups]));
      } }, h("span", { class: "ico" }, g.ico), h("span", { class: "lbl" }, g.label), h("span", { class: "caret" }, "▶"));
    const items = h("div", { class: "nav-items" });
    for (const it of g.items) {
      const why = itemDisabledReason(it);
      const active = cur === it.r || cur.startsWith(it.r + "/");
      items.append(h("a", { class: "nav-item" + (active ? " active" : "") + (why ? " disabled" : ""), title: why || it.label,
        onclick: (e) => { e.preventDefault(); if (!why) location.hash = "#/" + it.r; } }, it.label));
    }
    grp.append(head, items);
    side.append(grp);
  }
  return side;
}

function scopeSelect() {
  const sel = h("select", { onchange: (e) => {
    const [type, id] = e.target.value.split(":");
    setScope({ type, id: id ? Number(id) : null });
  } });
  const cur = `${state.scope.type}:${state.scope.id || ""}`;
  sel.append(h("option", { value: "global:", selected: cur === "global:" }, "Global library (all firewalls)"));
  if (state.groups.length) {
    const og = h("optgroup", { label: "Firewall groups" });
    for (const g of state.groups) og.append(h("option", { value: `group:${g.id}`, selected: cur === `group:${g.id}` },
      `${g.name} (${g.devices.length})`));
    sel.append(og);
  }
  if (state.devices.length) {
    const od = h("optgroup", { label: "Firewalls" });
    for (const d of state.devices) od.append(h("option", { value: `device:${d.id}`, selected: cur === `device:${d.id}` },
      `${d.name}${d.group ? "  ·  " + d.group : ""}`));
    sel.append(od);
  }
  return h("div", { class: "scope" }, h("label", {}, "Scope"), sel);
}

let shellEl = null;
function renderShell() {
  const root = document.getElementById("root");
  const collapsed = localStorage.getItem("fman.collapsed") === "1";
  shellEl = h("div", { class: "shell" + (collapsed ? " collapsed" : "") },
    h("header", { class: "topbar" },
      h("button", { class: "burger", title: "Collapse menu", onclick: () => {
        shellEl.classList.toggle("collapsed");
        localStorage.setItem("fman.collapsed", shellEl.classList.contains("collapsed") ? "1" : "0");
      } }, "☰"),
      h("div", { class: "brand" }, h("span", { class: "logo" }, "F"), "FMan", h("small", { title: "FMan version" }, `v${state.meta.version}`)),
      scopeSelect(),
      h("div", { class: "spacer" }),
      h("button", { class: "commit-btn" + (state.pending ? "" : " idle"), title: "Review and push staged changes",
        onclick: openCommit }, "Commit", h("span", { class: "badge" }, state.pending)),
      h("div", { class: "userbox" }, h("span", { class: "avatar" }, (state.user.username[0] || "?").toUpperCase()),
        state.user.username,
        h("button", { onclick: async () => { await api("POST", "/auth/logout"); boot(); } }, "Sign out"))),
    renderSidebar(),
    h("main", { class: "main", id: "main" }));
  root.replaceChildren(shellEl);
}

export function page(title, crumbs, ...body) {
  const main = document.getElementById("main");
  const s = state.scope;
  main.replaceChildren(
    h("div", { class: "page-head" }, h("div", {}, h("div", { class: "crumbs" }, crumbs), h("h1", {}, title)),
      h("span", { class: "scope-chip" }, tag(s.type, scopeLabel()))),
    h("div", { class: "content" }, ...body));
  return main;
}

// ------------------------------------------------------------------ router
async function route() {
  const path = location.hash.replace(/^#\/?/, "") || "dashboard";
  document.querySelectorAll(".nav-item").forEach((a) => a.classList.remove("active"));
  const navItem = NAV.flatMap((g) => g.items || []).find((i) => path === i.r || path.startsWith(i.r + "/"));
  if (navItem && itemDisabledReason(navItem)) { location.hash = "#/dashboard"; return; }
  shellEl.querySelector(".sidebar").replaceWith(renderSidebar());
  const parts = path.split("/");
  try {
    if (parts[0] === "dashboard") await (await import("./dashboard.js")).render();
    else if (parts[0] === "t") await (await import("./objects.js")).render(parts[1], parts[2]);
    else if (parts[0] === "system") await (await import("./configure.js")).firmware();
    else if (parts[0] === "configure") await (await import("./configure.js")).render(parts[1], parts[2]);
    else location.hash = "#/dashboard";
  } catch (e) {
    page("Error", "", h("div", { class: "notice err" }, e.message));
  }
  refreshPending();
}
export const reload = async () => { await refreshLists(); renderShell(); await route(); };
window.addEventListener("hashchange", route);

// ------------------------------------------------------------------ commit popup
export async function openCommit() {
  const body = h("div", { class: "body" }, h("span", { class: "spin" }), " Working out what would change…");
  const pushBtn = h("button", { class: "btn primary", disabled: true }, "Push");
  const footInfo = h("span", { class: "grow" });
  const close = () => ov.remove();
  const ov = h("div", { class: "overlay", onclick: (e) => { if (e.target === ov) close(); } },
    h("div", { class: "modal" },
      h("header", {}, "Commit staged changes", h("button", { onclick: close, title: "Close" }, "×")),
      body,
      h("footer", {}, footInfo, h("button", { class: "btn", onclick: close }, "Cancel"), pushBtn)));
  document.body.append(ov);
  let prev;
  try { prev = await api("GET", "/commit/preview"); } catch (e) { body.replaceChildren(h("div", { class: "notice err" }, e.message)); return; }
  if (!prev.changes.length) {
    body.replaceChildren(h("div", { class: "empty" }, "Nothing to push. The stored config matches what is on every firewall."));
    return;
  }
  const offline = prev.devices.filter((d) => d.status !== "online");
  const cards = h("div", { class: "devcards" }, prev.devices.map((d) => h("div", { class: "devcard" },
    h("b", {}, d.name), h("small", {}, `FortiOS ${d.version || "?"} · ${d.group ? "group " + d.group : "no group"}`), h("br"),
    Object.entries(d.counts).map(([a, n]) => h("span", {}, tag(a, `${n} ${a}`), " ")))));
  const rows = prev.changes.map((c) => h("tr", {},
    h("td", {}, tag(c.action)),
    h("td", {}, c.table_label),
    h("td", {}, h("b", {}, c.name), c.fields.length && c.action === "update" ? h("div", { class: "muted" }, "changed: " + c.fields.join(", ")) : null),
    h("td", {}, c.scope),
    h("td", {}, c.devices.map((d) => h("span", { class: "chip", title: `FortiOS ${d.version}` }, d.name))),
    h("td", {}, c.reasons.map((r) => h("div", { class: "muted" }, r)))));
  body.replaceChildren(...[
    h("div", { class: "notice info" }, `${prev.total} change(s) will be pushed to ${prev.devices.filter((d) => Object.keys(d.counts).some((k) => k !== "skip")).length} firewall(s). Nothing is sent until you press Push.`),
    prev.skipped ? h("div", { class: "notice warn" }, `${prev.skipped} change(s) cannot be applied to some firewalls (unsupported on their firmware/model, or an interface role is not mapped) and will be skipped for those firewalls. See the notes column.`) : null,
    offline.length ? h("div", { class: "notice warn" }, `Last status check found these firewalls offline: ${offline.map((d) => d.name).join(", ")}. Their changes will fail and stay pending.`) : null,
    cards,
    h("div", { class: "tablewrap" }, h("table", { class: "grid" },
      h("thead", {}, h("tr", {}, ["Action", "Type", "Name", "Defined in", "Firewalls", "Notes"].map((t) => h("th", {}, t)))),
      h("tbody", {}, rows)))].filter(Boolean));
  footInfo.textContent = "Group policies are placed above each firewall's own policies.";
  pushBtn.disabled = prev.total === 0;
  pushBtn.textContent = `Push ${prev.total} change(s)`;
  pushBtn.addEventListener("click", async () => {
    pushBtn.disabled = true;
    pushBtn.replaceChildren(h("span", { class: "spin" }), " Pushing…");
    try {
      const res = await api("POST", "/commit", {});
      const out = res.result.devices.map((d) => h("div", { class: "notice " + (d.ok ? "ok" : "err") },
        h("b", {}, d.name, d.ok ? ": all changes applied" : ": some changes failed"),
        d.error ? h("div", {}, d.error) : null,
        (d.ops || []).filter((o) => !o.ok).map((o) => h("div", { class: "mono" }, `${o.action} ${o.table} ${o.name}: ${o.error}`))));
      body.replaceChildren(h("div", { class: "notice " + (res.status === "ok" ? "ok" : "warn") },
        `Commit #${res.id}: ${res.status}`), ...out);
      pushBtn.remove();
      footInfo.textContent = "Failed changes stay pending; fix the cause and commit again.";
      await refreshPending();
      route();
    } catch (e) {
      body.prepend(h("div", { class: "notice err" }, e.message));
      pushBtn.disabled = false;
      pushBtn.textContent = "Retry";
    }
  });
}

// ------------------------------------------------------------------ login / setup
function renderLogin(setup) {
  const user = h("input", { class: "input", placeholder: "Username", value: setup ? "admin" : "", autocomplete: "username" });
  const pass = h("input", { class: "input", type: "password", placeholder: "Password", autocomplete: setup ? "new-password" : "current-password" });
  const pass2 = setup ? h("input", { class: "input", type: "password", placeholder: "Repeat password", autocomplete: "new-password" }) : null;
  const err = h("div", { class: "notice err", style: "display:none" });
  const submit = async (e) => {
    e.preventDefault();
    err.style.display = "none";
    try {
      if (setup && pass.value !== pass2.value) throw new Error("Passwords do not match");
      await api("POST", setup ? "/auth/setup" : "/auth/login", { username: user.value, password: pass.value });
      boot();
    } catch (ex) { err.textContent = ex.message; err.style.display = "block"; }
  };
  document.getElementById("root").replaceChildren(h("div", { class: "login" },
    h("form", { class: "card", onsubmit: submit },
      h("h2", {}, setup ? "Welcome to FMan" : "FMan"),
      h("p", {}, setup ? "Create the manager's admin account. Any characters are fine in the password." : "FortiGate Manager · sign in"),
      err, user, pass, pass2,
      h("button", { class: "btn primary", type: "submit" }, setup ? "Create admin and sign in" : "Sign in"))));
  (setup ? pass : user).focus();
}

export async function boot() {
  const st = await api("GET", "/auth/state");
  if (st.setup_needed) return renderLogin(true);
  if (!st.user) return renderLogin(false);
  state.user = st.user;
  state.meta = await api("GET", "/meta");
  await refreshLists();
  await refreshPending();
  renderShell();
  await route();
}

export { FIELDS, COLS, TABLE_ROUTES, ago };
boot();
