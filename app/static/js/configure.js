// Configure area: onboarding, managed FortiGates, firewall groups, drift, commits, settings.
import { h, api, page, state, tag, ago, toast, reload, refreshPending } from "./app.js";
import { confirmBox } from "./objects.js";

export async function render(sub, id) {
  if (sub === "devices") return id ? deviceDetail(Number(id)) : devices();
  if (sub === "onboard") return onboard();
  if (sub === "groups") return id ? groupDetail(id === "new" ? null : Number(id)) : groups();
  if (sub === "drift") return driftOverview();
  if (sub === "commits") return commits();
  if (sub === "settings") return settings();
  location.hash = "#/configure/devices";
}

const frow = (label, input, hint) => h("div", { class: "frow" }, h("label", {}, label), h("div", {}, input, hint ? h("div", { class: "hint" }, hint) : null));
const busy = (btn, text) => { btn.disabled = true; btn.dataset.label = btn.textContent; btn.replaceChildren(h("span", { class: "spin" }), " " + text); };
const unbusy = (btn) => { btn.disabled = false; btn.textContent = btn.dataset.label; };

// ------------------------------------------------------------------ devices
async function devices() {
  const list = state.devices;
  page("Managed FortiGates", "Configure",
    h("div", { class: "toolbar" }, h("button", { class: "btn primary", onclick: () => (location.hash = "#/configure/onboard") }, "+ Onboard FortiGate"),
      h("button", { class: "btn", onclick: async (e) => {
        busy(e.target, "Refreshing…");
        for (const d of list) { try { await api("POST", `/devices/${d.id}/refresh`); } catch { /* shown as status */ } }
        await reload();
      } }, "⟳ Refresh all")),
    h("div", { class: "tablewrap" }, list.length ? h("table", { class: "grid" },
      h("thead", {}, h("tr", {}, ["Name", "Address", "Model", "FortiOS", "Serial", "Group", "Status", "Drift", "Last push / import"].map((t) => h("th", {}, t)))),
      h("tbody", {}, list.map((d) => h("tr", { ondblclick: () => (location.hash = `#/configure/devices/${d.id}`) },
        h("td", {}, h("a", { href: `#/configure/devices/${d.id}` }, h("b", {}, d.name))), h("td", {}, `${d.host}`),
        h("td", {}, d.model), h("td", {}, d.version, !d.train_supported ? h("span", { class: "muted" }, " (unsupported train)") : null),
        h("td", { class: "mono" }, d.serial), h("td", {}, d.group || h("span", { class: "muted" }, "–")),
        h("td", { title: d.status_detail }, tag(d.status)), h("td", {}, d.drift ? tag("update", d.drift) : h("span", { class: "muted" }, "0")),
        h("td", {}, ago(d.last_sync))))))
      : h("div", { class: "empty" }, "No FortiGates yet. Onboard one to start managing it.")));
}

async function deviceDetail(id) {
  const d = await api("GET", `/devices/${id}`);
  const grp = state.groups.find((g) => g.id === d.group_id);
  const driftBox = h("div");
  const nameIn = h("input", { class: "input", value: d.name });
  const groupSel = h("select", { class: "input", disabled: !!d.group_id },
    h("option", { value: "" }, "(no group)"), state.groups.map((g) => h("option", { value: g.id, selected: g.id === d.group_id }, g.name)));
  const roleInputs = {};
  const roleRows = grp ? (grp.roles || []).map((role) => {
    roleInputs[role] = h("input", { class: "input", value: (d.intf_map[role] || []).join(" "), placeholder: "e.g. wan1" });
    return frow(`Role ${role}`, roleInputs[role], "Space-separated port names on this firewall");
  }) : [];

  async function save(e) {
    busy(e.target, "Saving…");
    try {
      const body = { name: nameIn.value };
      if (!d.group_id && groupSel.value) body.group_id = Number(groupSel.value);
      if (grp) body.intf_map = Object.fromEntries(Object.entries(roleInputs).map(([r, i]) => [r, i.value.split(/[\s,]+/).filter(Boolean)]));
      await api("PATCH", `/devices/${id}`, body);
      toast("Saved");
      await reload();
    } catch (ex) { toast(ex.message, true); unbusy(e.target); }
  }
  async function leave(keep) {
    const msg = keep ? `Remove ${d.name} from ${grp.name}? The group's objects and policies stay on the firewall as its own local copies.`
      : `Remove ${d.name} from ${grp.name} and delete the group's objects and policies from it at the next commit?`;
    if (!confirmBox(msg)) return;
    try { await api("PATCH", `/devices/${id}`, { leave_group: true, keep_group_objects: keep }); await reload(); } catch (ex) { toast(ex.message, true); }
  }
  async function drift(e, force) {
    busy(e.target, "Checking…");
    try {
      const r = await api("POST", `/devices/${id}/drift${force ? "?force=true" : ""}`);
      toast(r.checked ? `Drift check done: ${r.drift} item(s)` : `Skipped full check: ${r.reason}`);
      await loadDrift();
    } catch (ex) { toast(ex.message, true); }
    unbusy(e.target);
  }
  async function loadDrift() {
    const items = await api("GET", `/devices/${id}/drift`);
    driftBox.replaceChildren(items.length ? driftTable(items, loadDrift) : h("div", { class: "empty" }, "No drift found at the last check."));
  }
  async function remove() {
    if (!confirmBox(`Remove ${d.name} from the manager? Nothing is changed on the FortiGate (the API admin stays there).`)) return;
    await api("DELETE", `/devices/${id}`);
    location.hash = "#/configure/devices";
    await reload();
  }
  page(d.name, "Configure › Managed FortiGates",
    d.status !== "online" ? h("div", { class: "notice err" }, `${d.status}: ${d.status_detail}`) : null,
    h("div", { class: "split" },
      h("div", { class: "formpage" }, h("header", {}, "Settings"), h("div", { class: "body" },
        frow("Name", nameIn),
        frow("Group", d.group_id ? h("div", {}, h("b", {}, d.group), " ",
          h("button", { class: "btn", onclick: () => leave(true) }, "Remove, keep objects"), " ",
          h("button", { class: "btn danger", onclick: () => leave(false) }, "Remove and delete group objects")) : groupSel,
          "A firewall can be in one group only."),
        grp ? h("div", { class: "section-title" }, "Interface role mapping") : null, ...roleRows,
        h("div", { class: "section-title" }, "Connection"),
        frow("Address", h("span", {}, `${d.host} (HTTPS ${d.https_port}, SSH ${d.ssh_port})`)),
        frow("VDOM", h("span", {}, d.vdom)),
        frow("TLS fingerprint", h("span", { class: "mono" }, d.tls_fingerprint || "–"), "Pinned at onboarding. Re-pin only if you replaced the certificate."),
      ), h("footer", {}, h("button", { class: "btn primary", onclick: save }, "Save"),
        h("button", { class: "btn", onclick: async () => { if (confirmBox("Trust the certificate the firewall presents now?")) { try { await api("POST", `/devices/${id}/repin`); toast("Certificate re-pinned"); } catch (ex) { toast(ex.message, true); } } } }, "Re-pin certificate"),
        h("button", { class: "btn danger", onclick: remove }, "Remove from manager"))),
      h("div", { class: "formpage" }, h("header", {}, "Firmware & features"), h("div", { class: "body" },
        h("dl", { class: "kv" }, h("dt", {}, "Model"), h("dd", {}, d.model), h("dt", {}, "FortiOS"), h("dd", {}, `${d.version} build ${d.build}`)),
        featureTable(d.features)))),
    h("div", { class: "section-title" }, "Config drift"),
    h("div", { class: "toolbar" }, h("button", { class: "btn", onclick: (e) => drift(e, false) }, "Check drift"),
      h("button", { class: "btn", onclick: (e) => drift(e, true), title: "Compare the full config even if the checksum is unchanged" }, "Full compare"),
      h("span", { class: "muted" }, "Last check: " + ago(d.last_drift_check))),
    driftBox);
  loadDrift();
}

function featureTable(features) {
  return h("table", { class: "grid" }, h("tbody", {}, Object.entries(features).map(([, f]) => h("tr", {},
    h("td", {}, f.label, f.verify ? h("span", { class: "muted", title: "Not yet verified on real hardware" }, " *") : null),
    h("td", {}, f.supported ? h("span", {}, h("span", { class: "dot ok" }), "supported") : h("span", { title: f.reason }, h("span", { class: "dot bad" }), f.reason))))));
}

function fmt(v) { return v === undefined || v === null ? "–" : typeof v === "object" ? JSON.stringify(v) : String(v); }

function driftTable(items, after) {
  const label = { modified: "Changed on firewall", missing: "Deleted on firewall", extra: "Added on firewall" };
  const pullText = { modified: "Pull (keep firewall's value)", missing: "Pull (delete stored copy)", extra: "Pull (import)" };
  const pushText = { modified: "Push stored value", missing: "Push (re-create)", extra: "Push (delete from firewall)" };
  return h("div", { class: "tablewrap" }, h("table", { class: "grid" },
    h("thead", {}, h("tr", {}, ["Type", "Name", "What happened", "Firewall has", "Manager has", ""].map((t) => h("th", {}, t)))),
    h("tbody", {}, items.map((it) => h("tr", {},
      h("td", {}, it.table_label), h("td", {}, h("b", {}, it.name), " ", tag(it.scope)), h("td", {}, label[it.kind]),
      h("td", { class: "mono" }, Object.entries(it.device_data).slice(0, 6).map(([k, v]) => h("div", {}, `${k}: ${fmt(v)}`))),
      h("td", { class: "mono" }, Object.entries(it.stored_data).filter(([k]) => !k.startsWith("__")).slice(0, 6).map(([k, v]) => h("div", {}, `${k}: ${fmt(v)}`))),
      h("td", {}, h("button", { class: "btn", onclick: () => resolve(it, "pull") }, pullText[it.kind]), " ",
        h("button", { class: "btn", onclick: () => resolve(it, "push") }, pushText[it.kind])))))));
  async function resolve(it, how) {
    try {
      const r = await api("POST", `/drift/${it.id}/resolve`, { how });
      toast(r.message + (how === "push" ? ". Use Commit to push it." : ""));
      await refreshPending();
      after();
    } catch (e) { toast(e.message, true); }
  }
}

// ------------------------------------------------------------------ onboarding
let lastOnboard = null; // result shown after the page re-renders with the new device

function onboardResult(r) {
  return [
    h("div", { class: "notice ok" }, h("b", {}, `${r.device.name} onboarded. `),
      `${r.device.model}, FortiOS ${r.device.version}. API admin created with trusted host ${r.trusthost}. `,
      `Imported ${Object.values(r.imported).reduce((a, b) => a + b, 0)} config entries.`),
    ...r.warnings.map((w) => h("div", { class: "notice warn" }, w)),
    h("a", { href: `#/configure/devices/${r.device.id}` }, "Open device settings")];
}

async function onboard() {
  const f = {
    name: h("input", { class: "input", placeholder: "e.g. branch-01" }),
    host: h("input", { class: "input", placeholder: "IP address or hostname" }),
    username: h("input", { class: "input", value: "admin", autocomplete: "off" }),
    password: h("input", { class: "input", type: "password", autocomplete: "new-password" }),
    ssh_port: h("input", { class: "input", value: "22" }),
    https_port: h("input", { class: "input", value: "443" }),
    trusthost: h("input", { class: "input", placeholder: "auto-detect" }),
    vdom: h("input", { class: "input", value: "root" }),
    group: h("select", { class: "input" }, h("option", { value: "" }, "(none)"), state.groups.map((g) => h("option", { value: g.id }, g.name))),
  };
  const out = h("div");
  const go = h("button", { class: "btn primary", onclick: async () => {
    out.replaceChildren(h("div", { class: "notice info" }, h("span", { class: "spin" }), " Connecting over SSH, creating the API admin and importing the configuration…"));
    busy(go, "Onboarding…");
    try {
      const r = await api("POST", "/devices/onboard", {
        name: f.name.value, host: f.host.value, username: f.username.value, password: f.password.value,
        ssh_port: Number(f.ssh_port.value) || 22, https_port: Number(f.https_port.value) || 443,
        trusthost: f.trusthost.value, vdom: f.vdom.value || "root", group_id: f.group.value ? Number(f.group.value) : null,
      });
      f.password.value = "";
      lastOnboard = r;
      await reload();
      return;
    } catch (e) { out.replaceChildren(h("div", { class: "notice err" }, e.message)); }
    unbusy(go);
  } }, "Onboard");
  page("Onboard FortiGate", "Configure",
    h("div", { class: "notice info" }, "The manager signs in over SSH with the admin account you give, creates a REST API admin (", h("span", { class: "mono" }, "fman-api"),
      ", super_admin profile, trusted host = this manager), generates its token and imports the current configuration. The password is used once and never stored."),
    h("div", { class: "formpage" }, h("header", {}, "FortiGate details"), h("div", { class: "body" },
      frow("Name in manager", f.name),
      frow("IP address", f.host),
      frow("Admin user name", f.username),
      frow("Admin password", f.password),
      frow("Group", f.group, "Optional. A firewall can be in one group only."),
      h("div", { class: "section-title" }, "Advanced"),
      frow("SSH port", f.ssh_port),
      frow("HTTPS admin port", f.https_port),
      frow("Manager IP (trusted host)", f.trusthost, "The address the FortiGate sees this manager connect from. Leave empty to detect it from the SSH session; set it if the manager is behind NAT."),
      frow("VDOM", f.vdom)), h("footer", {}, go)),
    h("br"), out);
  if (lastOnboard) { out.replaceChildren(...onboardResult(lastOnboard)); lastOnboard = null; }
}

// ------------------------------------------------------------------ groups
async function groups() {
  page("Firewall Groups", "Configure",
    h("div", { class: "notice info" }, "Firewalls in a group share its firewall policies, security profiles and objects; a commit pushes them to every member. Interface IPs, DNS and local admins stay per firewall."),
    h("div", { class: "toolbar" }, h("button", { class: "btn primary", onclick: () => (location.hash = "#/configure/groups/new") }, "+ Create group")),
    h("div", { class: "tablewrap" }, state.groups.length ? h("table", { class: "grid" },
      h("thead", {}, h("tr", {}, ["Name", "Members", "Firmware", "Interface roles", "Shared entries", "Description"].map((t) => h("th", {}, t)))),
      h("tbody", {}, state.groups.map((g) => h("tr", { ondblclick: () => (location.hash = `#/configure/groups/${g.id}`) },
        h("td", {}, h("a", { href: `#/configure/groups/${g.id}` }, h("b", {}, g.name))),
        h("td", {}, g.devices.map((d) => h("span", { class: "chip" }, d.name))),
        h("td", {}, g.versions.join(", ") || "–", g.mixed_versions ? h("span", { class: "muted" }, " (mixed)") : null),
        h("td", {}, g.roles.map((r) => h("span", { class: "chip" }, r))), h("td", {}, g.objects), h("td", {}, g.description)))))
      : h("div", { class: "empty" }, "No groups yet.")));
}

async function groupDetail(id) {
  const g = id ? await api("GET", `/groups/${id}`) : { name: "", description: "", roles: ["WAN", "LAN"], devices: [], features: {} };
  const name = h("input", { class: "input", value: g.name });
  const desc = h("input", { class: "input", value: g.description });
  const roles = h("input", { class: "input", value: g.roles.join(" ") });
  const addSel = h("select", { class: "input" }, h("option", { value: "" }, "(choose a firewall)"),
    state.devices.filter((d) => !d.group_id).map((d) => h("option", { value: d.id }, `${d.name} (${d.model}, ${d.version})`)));
  async function save(e) {
    busy(e.target, "Saving…");
    const body = { name: name.value, description: desc.value, roles: roles.value.split(/[\s,]+/).filter(Boolean) };
    try {
      const r = id ? await api("PATCH", `/groups/${id}`, body) : await api("POST", "/groups", body);
      toast("Group saved");
      await reload();
      if (!id) location.hash = `#/configure/groups/${r.id}`;
    } catch (ex) { toast(ex.message, true); unbusy(e.target); }
  }
  async function add() {
    if (!addSel.value) return;
    try { await api("PATCH", `/devices/${addSel.value}`, { group_id: id }); toast("Added. Map its interface roles, then commit."); await reload(); } catch (ex) { toast(ex.message, true); }
  }
  async function delGroup() {
    if (!confirmBox(`Delete group ${g.name}? Members keep the group's objects and policies as their own local copies.`)) return;
    try { await api("DELETE", `/groups/${id}`); location.hash = "#/configure/groups"; await reload(); } catch (ex) { toast(ex.message, true); }
  }
  const unmapped = g.devices.flatMap((d) => g.roles.filter((r) => !(d.intf_map[r] || []).length).map((r) => `${d.name}: ${r}`));
  page(id ? g.name : "New group", "Configure › Firewall Groups",
    g.mixed_versions ? h("div", { class: "notice warn" }, `Members run different firmware trains (${g.versions.join(", ")}). Features an older member lacks are greyed out in this group and skipped for that member at commit.`) : null,
    unmapped.length ? h("div", { class: "notice warn" }, "Unmapped interface roles (group policies using them are skipped on that firewall): " + unmapped.join(", ")) : null,
    h("div", { class: "split" },
      h("div", { class: "formpage" }, h("header", {}, "Group"), h("div", { class: "body" },
        frow("Name", name), frow("Description", desc),
        frow("Interface roles", roles, "Names used as interfaces in group policies, e.g. WAN LAN DMZ. Each member maps them to its own ports.")),
        h("footer", {}, h("button", { class: "btn primary", onclick: save }, "Save"), id ? h("button", { class: "btn danger", onclick: delGroup }, "Delete group") : null)),
      id ? h("div", { class: "formpage" }, h("header", {}, "Features available to the whole group"), h("div", { class: "body" }, featureTable(g.features))) : null),
    id ? h("div", {},
      h("div", { class: "section-title" }, "Members"),
      h("div", { class: "toolbar" }, addSel, h("button", { class: "btn", onclick: add }, "+ Add to group")),
      h("div", { class: "tablewrap" }, g.devices.length ? h("table", { class: "grid" },
        h("thead", {}, h("tr", {}, ["Firewall", "Model", "FortiOS", "Status", ...g.roles.map((r) => `Role ${r}`)].map((t) => h("th", {}, t)))),
        h("tbody", {}, g.devices.map((d) => h("tr", {},
          h("td", {}, h("a", { href: `#/configure/devices/${d.id}` }, d.name)), h("td", {}, d.model), h("td", {}, d.version), h("td", {}, tag(d.status)),
          g.roles.map((r) => h("td", {}, (d.intf_map[r] || []).length ? d.intf_map[r].join(", ") : h("span", { class: "muted" }, "not mapped")))))))
        : h("div", { class: "empty" }, "No members yet."))) : null);
}

// ------------------------------------------------------------------ drift overview, commits, settings
async function driftOverview() {
  const list = state.devices;
  const box = h("div");
  page("Config Drift", "Configure",
    h("div", { class: "notice info" }, "Drift is any difference between a firewall's running config and what the manager last pushed or imported. The check reads the config checksum first and compares the full config only when the checksum changed."),
    h("div", { class: "toolbar" }, h("button", { class: "btn primary", onclick: async (e) => {
      busy(e.target, "Checking…");
      for (const d of list) { try { await api("POST", `/devices/${d.id}/drift`); } catch (ex) { toast(`${d.name}: ${ex.message}`, true); } }
      await reload();
    } }, "Check all firewalls now")),
    h("div", { class: "tablewrap" }, list.length ? h("table", { class: "grid" },
      h("thead", {}, h("tr", {}, ["Firewall", "Group", "Status", "Drift items", "Last check"].map((t) => h("th", {}, t)))),
      h("tbody", {}, list.map((d) => h("tr", {}, h("td", {}, h("a", { href: `#/configure/devices/${d.id}` }, d.name)), h("td", {}, d.group || "–"),
        h("td", {}, tag(d.status)), h("td", {}, d.drift ? tag("update", d.drift) : "0"), h("td", {}, ago(d.last_drift_check))))))
      : h("div", { class: "empty" }, "No firewalls.")), box);
}

async function commits() {
  const list = await api("GET", "/commits");
  page("Commit History", "Configure", h("div", { class: "tablewrap" }, list.length ? h("table", { class: "grid" },
    h("thead", {}, h("tr", {}, ["#", "When", "By", "Result", "Changes", "Details"].map((t) => h("th", {}, t)))),
    h("tbody", {}, list.map((c) => h("tr", {}, h("td", {}, c.id), h("td", {}, new Date(c.created_at).toLocaleString()), h("td", {}, c.username),
      h("td", {}, tag(c.status === "ok" ? "create" : c.status === "partial" ? "update" : "delete", c.status)), h("td", {}, c.total),
      h("td", {}, (c.result.devices || []).map((d) => h("div", {}, h("b", {}, d.name + ": "),
        `${(d.ops || []).filter((o) => o.ok).length} ok`, (d.ops || []).filter((o) => !o.ok).map((o) => h("div", { class: "mono" }, `✗ ${o.action} ${o.table} ${o.name}: ${o.error}`)))))))))
    : h("div", { class: "empty" }, "No commits yet.")));
}

async function settings() {
  const cur = h("input", { class: "input", type: "password", autocomplete: "current-password" });
  const nw = h("input", { class: "input", type: "password", autocomplete: "new-password" });
  page("Manager Settings", "Configure",
    h("div", { class: "formpage" }, h("header", {}, `Change password for ${state.user.username}`), h("div", { class: "body" },
      frow("Current password", cur), frow("New password", nw, "At least 8 characters. Any characters are fine.")),
      h("footer", {}, h("button", { class: "btn primary", onclick: async () => {
        try { await api("POST", "/auth/password", { current: cur.value, new: nw.value }); toast("Password changed"); cur.value = nw.value = ""; } catch (e) { toast(e.message, true); }
      } }, "Change password"))),
    h("br"),
    h("div", { class: "notice info" }, "Forgot the password? On the Docker host run: ", h("span", { class: "mono" }, "docker compose exec fman python -m app.manage reset-password")));
}

export async function firmware() {
  const s = state.scope;
  const list = s.type === "device" ? state.devices.filter((d) => d.id === s.id) : state.devices.filter((d) => d.group_id === s.id);
  page("Firmware & Features", "System",
    h("div", { class: "notice info" }, "Menus and settings a firewall's firmware or model does not support are greyed out. In a group, a feature is available only if every member supports it. Items marked * are not yet verified on real hardware."),
    h("div", { class: "formpage" }, h("header", {}, s.type === "device" ? "This firewall" : "Whole group"), h("div", { class: "body" }, featureTable(state.features))),
    h("br"),
    h("div", { class: "tablewrap" }, h("table", { class: "grid" },
      h("thead", {}, h("tr", {}, ["Firewall", "Model", "FortiOS", "Build"].map((t) => h("th", {}, t)))),
      h("tbody", {}, list.map((d) => h("tr", {}, h("td", {}, d.name), h("td", {}, d.model), h("td", {}, d.version), h("td", {}, d.build)))))));
}
