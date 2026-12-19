// Status dashboard: fleet view for the global library / a group, device view for one firewall.
import { h, api, page, state, tag, ago, openCommit, reload, toast } from "./app.js";

const SVG = "http://www.w3.org/2000/svg";
function svg(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  kids.forEach((k) => el.append(k));
  return el;
}

function gauge(label, value) {
  const v = Math.max(0, Math.min(100, Number(value) || 0));
  const r = 34, c = Math.PI * r;
  const color = v > 85 ? "#d64545" : v > 65 ? "#e0a100" : "#14a38b";
  const g = svg("svg", { width: 100, height: 62, viewBox: "0 0 100 62" },
    svg("path", { d: "M12 52 A38 38 0 0 1 88 52", fill: "none", stroke: "#e5eaee", "stroke-width": 9 }),
    svg("path", { d: "M12 52 A38 38 0 0 1 88 52", fill: "none", stroke: color, "stroke-width": 9,
      "stroke-dasharray": `${(v / 100) * c * 1.12} 999` }),
    svg("text", { x: 50, y: 50, "text-anchor": "middle", "font-size": 16, fill: "#1d2730" }, value == null ? "–" : `${v}%`));
  return h("div", { class: "gauge" }, g, h("div", { class: "lbl" }, label));
}

const widget = (title, body, opts = {}) => h("section", { class: "widget" + (opts.wide ? " wide" : "") },
  h("header", {}, title, opts.act ? h("span", { class: "act" }, opts.act) : null), h("div", { class: "body" }, body));

function bars(map) {
  const total = Object.values(map).reduce((a, b) => a + b, 0) || 1;
  return h("div", { class: "bars" }, Object.entries(map).sort().map(([k, n]) => h("div", { class: "bar" },
    h("span", {}, k), h("div", { class: "track" }, h("div", { class: "fill", style: `width:${(n / total) * 100}%` })), h("span", {}, n))));
}

export async function render() {
  const s = state.scope;
  if (s.type === "device") return deviceDash(s.id);
  const dash = await api("GET", "/dashboard");
  let devices = dash.devices;
  let title = "Fleet status";
  if (s.type === "group") {
    devices = devices.filter((d) => d.group_id === s.id);
    title = "Group status";
  }
  const versions = {}, models = {};
  for (const d of devices) {
    const t = d.version ? d.version.split(".").slice(0, 2).join(".") : "unknown";
    versions[t] = (versions[t] || 0) + 1;
    models[d.model || "unknown"] = (models[d.model || "unknown"] || 0) + 1;
  }
  const online = devices.filter((d) => d.status === "online").length;
  const drift = devices.filter((d) => d.drift).length;
  const group = state.groups.find((g) => g.id === s.id);
  page(title, "Dashboard",
    !devices.length ? h("div", { class: "notice info" }, "No firewalls here yet. ", h("a", { href: "#/configure/onboard" }, "Onboard a FortiGate"), " to get started.") : null,
    group && group.mixed_versions ? h("div", { class: "notice warn" }, `This group mixes firmware trains (${group.versions.join(", ")}). Settings an older member does not support are greyed out and skipped for it at commit.`) : null,
    h("div", { class: "widgets" },
      widget("Managed FortiGates", h("div", { class: "stat-row" },
        h("div", { class: "stat" }, h("div", { class: "big" }, devices.length), h("div", { class: "lbl" }, "firewalls")),
        h("div", { class: "stat" }, h("div", { class: "big" }, online), h("div", { class: "lbl" }, h("span", { class: "dot ok" }), "online")),
        h("div", { class: "stat" }, h("div", { class: "big" }, devices.length - online), h("div", { class: "lbl" }, h("span", { class: "dot bad" }), "offline / error")),
        s.type === "global" ? h("div", { class: "stat" }, h("div", { class: "big" }, dash.groups), h("div", { class: "lbl" }, "groups")) : null)),
      widget("Staged changes", h("div", {},
        h("div", { class: "big" }, dash.pending), h("div", { class: "muted" }, "changes waiting to be pushed (all scopes)"), h("br"),
        h("button", { class: "btn primary", onclick: openCommit, disabled: !dash.pending }, "Review & commit"))),
      widget("Config drift", h("div", {},
        h("div", { class: "big" }, drift), h("div", { class: "muted" }, "firewalls whose running config differs from the stored config"),
        h("div", { class: "muted" }, dash.drift_interval_min ? `Checked automatically every ${dash.drift_interval_min} min (config checksum first).` : "Automatic checks are off."), h("br"),
        h("a", { href: "#/configure/drift" }, "Open Config Drift"))),
      widget("Firmware", devices.length ? bars(versions) : h("span", { class: "muted" }, "–")),
      widget("Models", devices.length ? bars(models) : h("span", { class: "muted" }, "–")),
      widget("Firewalls", h("table", { class: "grid" },
        h("thead", {}, h("tr", {}, ["Name", "Model", "FortiOS", "Group", "Status", "Drift"].map((t) => h("th", {}, t)))),
        h("tbody", {}, devices.map((d) => h("tr", { ondblclick: () => (location.hash = `#/configure/devices/${d.id}`) },
          h("td", {}, h("a", { href: `#/configure/devices/${d.id}` }, d.name)), h("td", {}, d.model), h("td", {}, d.version),
          h("td", {}, d.group || h("span", { class: "muted" }, "–")), h("td", {}, tag(d.status)),
          h("td", {}, d.drift ? tag("update", `${d.drift} item(s)`) : h("span", { class: "muted" }, "none")))))), { wide: true }),
      s.type === "global" ? widget("Recent activity", h("table", { class: "grid" }, h("tbody", {}, dash.recent.map((a) =>
        h("tr", {}, h("td", { class: "muted" }, ago(a.at)), h("td", {}, a.action), h("td", {}, a.detail)))))) : null));
}

async function deviceDash(id) {
  const d = await api("GET", `/devices/${id}`);
  const intfs = await api("GET", `/objects?table_key=interface&scope=device&scope_id=${id}`);
  const r = d.resources || {};
  const refresh = h("button", { class: "btn", onclick: async () => {
    refresh.disabled = true;
    try { await api("POST", `/devices/${id}/refresh`); await reload(); } catch (e) { toast(e.message, true); refresh.disabled = false; }
  } }, "⟳ Refresh");
  page(d.name, "Dashboard › Status",
    d.status !== "online" ? h("div", { class: "notice err" }, `Firewall is ${d.status}: ${d.status_detail || "no answer from the REST API"}`) : null,
    !d.train_supported ? h("div", { class: "notice warn" }, `FortiOS ${d.version} is outside the supported 7.2 / 7.4 / 7.6 trains.`) : null,
    h("div", { class: "toolbar" }, refresh),
    h("div", { class: "widgets" },
      widget("System Information", h("dl", { class: "kv" },
        h("dt", {}, "Hostname"), h("dd", {}, d.hostname || "–"),
        h("dt", {}, "Serial number"), h("dd", {}, d.serial || "–"),
        h("dt", {}, "Model"), h("dd", {}, d.model || "–", d.two_gb ? h("span", { class: "muted" }, "  (2 GB RAM model)") : null),
        h("dt", {}, "Firmware"), h("dd", {}, `v${d.version} build ${d.build || "?"}`),
        h("dt", {}, "Management address"), h("dd", {}, `${d.host}:${d.https_port}`),
        h("dt", {}, "Group"), h("dd", {}, d.group || "none"),
        h("dt", {}, "Last seen"), h("dd", {}, ago(d.last_seen)),
        h("dt", {}, "Last push / import"), h("dd", {}, ago(d.last_sync)))),
      widget("Resources", h("div", { class: "gauges" }, gauge("CPU", r.cpu), gauge("Memory", r.mem), gauge("Disk", r.disk)),
        { act: r.session != null ? `${r.session} sessions` : "" }),
      widget("Config status", h("div", {},
        h("div", { class: "stat-row" },
          h("div", { class: "stat" }, h("div", { class: "big" }, d.drift), h("div", { class: "lbl" }, "drift items")),
          h("div", { class: "stat" }, h("div", { class: "big" }, state.pending), h("div", { class: "lbl" }, "staged changes (all)"))),
        h("div", { class: "muted" }, "Last drift check: " + ago(d.last_drift_check)), h("br"),
        h("a", { href: `#/configure/devices/${id}` }, "Device settings & drift"))),
      widget("Network interfaces", h("div", { class: "ports" }, intfs.filter((i) => ["physical", "hard-switch", "aggregate", ""].includes(i.data.type || "")).map((i) =>
        h("div", { class: "port" + (i.data.status !== "down" ? " up" : ""), title: i.data.ip || "" }, h("span", { class: "led" }), i.name,
          h("div", { class: "muted" }, i.data.mode === "dhcp" ? "DHCP" : (i.data.ip || "").split(" ")[0] || "–")))), { wide: true })));
}
