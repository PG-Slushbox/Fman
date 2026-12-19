// List tables and edit forms for policies, objects, profiles and per-device settings.
import { h, api, page, state, tag, toast, refreshPending, scopeQuery, FIELDS, COLS } from "./app.js";

const SCOPE_RANK = { group: 0, device: 1, global: 2 };

function getPath(d, k) { return k.split(".").reduce((o, p) => (o == null ? undefined : o[p]), d); }
function setPath(d, k, v) {
  const parts = k.split("."); let o = d;
  for (const p of parts.slice(0, -1)) { if (typeof o[p] !== "object" || o[p] === null) o[p] = {}; o = o[p]; }
  if (v === "" || v === undefined) delete o[parts.at(-1)]; else o[parts.at(-1)] = v;
}

function owner(o) {
  if (o.scope === "global") return tag("global", "Global");
  if (o.scope === "group") return tag("group", "Group " + (state.groups.find((g) => g.id === o.group_id)?.name || ""));
  return tag("device", state.devices.find((d) => d.id === o.device_id)?.name || "Local");
}

function statusCell(o) {
  if (o.deleted) return tag("delete", "pending delete");
  const p = o.pending.filter((a) => a !== "skip");
  if (p.length) return h("span", {}, p.map((a) => tag(a, "pending " + a)));
  if (o.pending.includes("skip")) return tag("skip", "not applicable");
  return h("span", { class: "muted" }, "in sync");
}

export async function render(tkey, id) {
  const meta = state.meta.tables[tkey];
  if (!meta) throw new Error("Unknown page");
  if (meta.singleton) return form(tkey, "singleton");
  if (id) return form(tkey, id);
  const s = state.scope;
  let rows;
  if (s.type === "device") rows = await api("GET", `/objects?table_key=${tkey}&${scopeQuery()}&include_inherited=true`);
  else {
    rows = await api("GET", `/objects?table_key=${tkey}&${scopeQuery()}`);
    if (s.type === "group" && meta.scopes.includes("global")) {
      rows = rows.concat(await api("GET", `/objects?table_key=${tkey}&scope=global`));
    }
  }
  if (tkey !== "policy") rows.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }) || SCOPE_RANK[a.scope] - SCOPE_RANK[b.scope]);

  let selected = null;
  const editBtn = h("button", { class: "btn", disabled: true, onclick: () => edit(selected) }, "✎ Edit");
  const delBtn = h("button", { class: "btn danger", disabled: true, onclick: () => del(selected) }, "🗑 Delete");
  const upBtn = h("button", { class: "btn", disabled: true, onclick: () => move(-1) }, "▲ Move up");
  const downBtn = h("button", { class: "btn", disabled: true, onclick: () => move(1) }, "▼ Move down");
  const promoteGroup = h("button", { class: "btn", disabled: true, title: "Share this object with every firewall in the group", onclick: () => promote("group") }, "⇪ Move to group");
  const promoteGlobal = h("button", { class: "btn", disabled: true, title: "Put this object in the global library", onclick: () => promote("global") }, "⇪ Move to global library");
  const search = h("input", { class: "search", placeholder: "Search", oninput: () => filter() });
  const canCreate = meta.can_create && meta.scopes.includes(s.type);
  const toolbar = h("div", { class: "toolbar" },
    canCreate ? h("button", { class: "btn primary", onclick: () => (location.hash = `#/t/${tkey}/new`) }, "+ Create New") : null,
    editBtn, meta.can_delete ? delBtn : null,
    tkey === "policy" ? [upBtn, downBtn] : null,
    tkey !== "policy" && meta.scopes.includes("group") && s.type === "device" ? promoteGroup : null,
    tkey !== "policy" && meta.scopes.includes("global") && s.type !== "global" ? promoteGlobal : null,
    search);

  const cols = COLS[tkey];
  const tbody = h("tbody");
  const trs = [];
  function edit(o) { if (o && !o.deleted) location.hash = `#/t/${tkey}/${o.id}`; }
  function select(o, tr) {
    selected = o;
    trs.forEach((x) => x.tr.classList.toggle("sel", x.tr === tr));
    const own = o && !o.deleted;
    editBtn.disabled = !own;
    delBtn.disabled = !own;
    const local = own && o.scope === s.type && (s.type !== "device" || o.device_id === s.id) && (s.type !== "group" || o.group_id === s.id);
    upBtn.disabled = downBtn.disabled = !(own && local);
    const dev = state.devices.find((d) => d.id === s.id);
    promoteGroup.disabled = !(own && o.scope === "device" && dev && dev.group_id);
    promoteGlobal.disabled = !(own && o.scope !== "global");
  }
  let lastSection = null;
  for (const o of rows) {
    if (tkey === "policy" && s.type === "device") {
      const sec = o.scope === "group" ? "group" : "local";
      if (sec !== lastSection) {
        lastSection = sec;
        const dev = state.devices.find((d) => d.id === s.id);
        tbody.append(h("tr", { class: "section" }, h("td", { colspan: cols.length + 3 },
          sec === "group" ? `Group policies from ${dev?.group || "group"} (edit them in the group scope; they are placed above local policies)` : "Local policies (this firewall only)")));
      }
    }
    const inherited = (s.type === "device" && o.scope !== "device") || (s.type === "group" && o.scope === "global");
    const tr = h("tr", { class: (o.deleted ? "deleted " : "") + (inherited ? "inherited" : ""),
      onclick: () => select(o, tr), ondblclick: () => edit(o) },
      tkey === "policy" ? h("td", { class: "muted" }, trs.length + 1) : null,
      cols.map(([, fn]) => h("td", {}, fn(o))),
      h("td", {}, owner(o)),
      h("td", {}, statusCell(o)));
    trs.push({ tr, o, text: JSON.stringify(o.data).toLowerCase() + o.name.toLowerCase() });
    tbody.append(tr);
  }
  function filter() {
    const q = search.value.toLowerCase();
    trs.forEach(({ tr, text }) => { tr.style.display = !q || text.includes(q) ? "" : "none"; });
  }
  async function del(o) {
    if (!confirmBox(`Delete ${meta.label.replace(/s$/, "")} "${o.name}"? It will be removed from the firewall(s) at the next commit.`)) return;
    try { await api("DELETE", `/objects/${o.id}`); toast("Deleted (staged)"); render(tkey); refreshPending(); } catch (e) { toast(e.message, true); }
  }
  async function move(dir) {
    const peers = rows.filter((r) => r.scope === selected.scope && !r.deleted && r.group_id === selected.group_id && r.device_id === selected.device_id);
    const i = peers.findIndex((r) => r.id === selected.id);
    const j = i + dir;
    if (j < 0 || j >= peers.length) return;
    try {
      await api("POST", `/objects/${selected.id}/move`, dir < 0 ? { before_id: peers[j].id } : { after_id: peers[j].id });
      render(tkey); refreshPending();
    } catch (e) { toast(e.message, true); }
  }
  async function promote(to) {
    try { await api("POST", `/objects/${selected.id}/promote`, { to }); toast(`Moved to ${to === "group" ? "the group" : "the global library"}`); render(tkey); refreshPending(); } catch (e) { toast(e.message, true); }
  }

  const notes = [];
  if (s.type === "global") notes.push(h("div", { class: "notice info" }, "Global library objects are pushed only to firewalls whose policies or groups use them."));
  if (s.type === "group" && tkey === "policy") notes.push(h("div", { class: "notice info" }, "Group policies go to every member, above each firewall's own policies. Interfaces are roles (e.g. WAN, LAN) that each member maps to its own ports under Configure → Firewall Groups."));
  page(meta.label, menuPath(tkey), ...notes, toolbar,
    h("div", { class: "tablewrap" }, rows.length ? h("table", { class: "grid" },
      h("thead", {}, h("tr", {}, tkey === "policy" ? h("th", {}, "#") : null, cols.map(([t]) => h("th", {}, t)), h("th", {}, "Defined in"), h("th", {}, "Status"))),
      tbody) : h("div", { class: "empty" }, "No entries yet.")));
}

function menuPath(tkey) {
  const m = state.meta.tables[tkey].menu;
  return { policy: "Policy & Objects", security: "Security Profiles", network: "Network", system: "System" }[m] || "";
}

export function confirmBox(msg) { return window.confirm(msg); }

// ------------------------------------------------------------------ form
async function form(tkey, id) {
  const meta = state.meta.tables[tkey];
  const s = state.scope;
  let obj = null;
  if (id === "singleton") {
    const list = await api("GET", `/objects?table_key=${tkey}&${scopeQuery()}`);
    obj = list[0];
    if (!obj) { page(meta.label, menuPath(tkey), h("div", { class: "empty" }, "Not imported from this firewall yet.")); return; }
  } else if (id !== "new") {
    const all = await api("GET", `/objects?table_key=${tkey}`);
    obj = all.find((o) => String(o.id) === String(id));
    if (!obj) throw new Error("Object not found");
  }
  const oscope = obj ? { type: obj.scope, id: obj.group_id || obj.device_id } : s;
  const data = JSON.parse(JSON.stringify(obj ? obj.data : {}));
  const secret = {};
  const allFields = FIELDS[tkey];
  const fields = allFields.filter((f) => f.k);
  for (const f of fields) if (f.def !== undefined && getPath(data, f.k) === undefined && !obj) setPath(data, f.k, f.def);

  // reference options & feature support for the object's own scope
  const features = oscope.type === s.type && oscope.id === s.id ? state.features
    : await api("GET", `/scope/${oscope.type}/${oscope.id || 0}/features`);
  const opts = {};
  const q = `scope=${oscope.type}${oscope.id ? `&scope_id=${oscope.id}` : ""}`;
  await Promise.all(fields.filter((f) => f.ref).map(async (f) => {
    opts[f.ref] = (await api("GET", `/scope-options?${q}&table_key=${f.ref}`)).map((x) => x.name);
  }));
  let intfOpts = ["any"];
  if (fields.some((f) => f.type === "intf")) {
    if (oscope.type === "group") intfOpts = [...(state.groups.find((g) => g.id === oscope.id)?.roles || []), "any"];
    else intfOpts = (await api("GET", `/objects?table_key=interface&scope=device&scope_id=${oscope.id}`)).map((o) => o.name).concat(["any"]);
  }
  const gates = state.meta.field_gates.filter((g) => g.table === tkey);
  const gateFor = (k, v) => {
    const g = gates.find((x) => x.field === k && x.value === v);
    if (!g) return "";
    const f = features[g.feature];
    return f && !f.supported ? `${f.label}: ${f.reason}` : "";
  };
  const known = new Set(fields.map((f) => f.k.split(".")[0]));
  const extra = () => {
    const out = {};
    for (const k of meta.fields) if (!known.has(k) && data[k] !== undefined) out[k] = data[k];
    return out;
  };
  let jsonText = Object.keys(extra()).length ? JSON.stringify(extra(), null, 2) : "";

  const body = h("div", { class: "body" });
  function row(f) {
    const v = getPath(data, f.k);
    let input;
    if (f.type === "ro") input = h("input", { class: "input", value: v ?? "", readOnly: true });
    else if (f.type === "text") input = h("input", { class: "input", value: v ?? "", oninput: (e) => setPath(data, f.k, e.target.value) });
    else if (f.type === "secret") input = h("input", { class: "input", type: "password", autocomplete: "new-password",
      placeholder: obj?.secret_set ? "(set, waiting for commit)" : obj ? "(unchanged)" : "", oninput: (e) => { secret[f.k] = e.target.value; } });
    else if (f.type === "select" || f.type === "ref") {
      const list = f.type === "ref" ? opts[f.ref] || [] : f.options;
      input = h("select", { class: "input", onchange: (e) => { setPath(data, f.k, e.target.value); } },
        f.optional || f.type === "ref" ? h("option", { value: "" }, f.optional ? "(none)" : "") : null,
        [...new Set([...(v && !list.includes(v) ? [v] : []), ...list])].map((o) => h("option", { value: o, selected: o === v }, o)));
    } else if (f.type === "radio") {
      input = h("div", { class: "radios" }, f.options.map((o) => {
        const why = gateFor(f.k, o);
        return h("label", { class: (v === o ? "on" : "") + (why ? " off" : ""), title: why || "",
          onclick: () => { if (why) { toast(why, true); return; } setPath(data, f.k, o); draw(); } },
          (f.labels && f.labels[o]) || o);
      }));
      const why = v && gateFor(f.k, v);
      if (why) input = h("div", {}, input, h("div", { class: "why" }, "⚠ " + why + ". This setting will be skipped for affected firewalls."));
    } else if (f.type === "checks") {
      const cur = new Set(String(v || "").split(" ").filter(Boolean));
      input = h("div", { class: "checks" }, f.options.map((o) => {
        const why = gateFor(f.k, o);
        return h("label", { title: why || "", class: why ? "muted" : "" },
          h("input", { type: "checkbox", checked: cur.has(o), disabled: !!why && !cur.has(o), onchange: (e) => {
            e.target.checked ? cur.add(o) : cur.delete(o);
            setPath(data, f.k, [...cur].join(" "));
          } }), " ", o);
      }));
    } else if (f.type === "picker" || f.type === "intf") {
      const list = f.type === "intf" ? intfOpts : opts[f.ref] || [];
      const cur = (Array.isArray(v) ? v : []).map((x) => x.name);
      const box = h("div", { class: "picker" });
      const redraw = () => {
        box.replaceChildren(
          ...cur.map((n) => h("span", { class: "chip" }, n, h("button", { type: "button", title: "Remove",
            onclick: () => { cur.splice(cur.indexOf(n), 1); setPath(data, f.k, cur.map((name) => ({ name }))); redraw(); } }, "×"))),
          h("select", { onchange: (e) => {
            if (e.target.value && !cur.includes(e.target.value)) cur.push(e.target.value);
            setPath(data, f.k, cur.map((name) => ({ name }))); redraw();
          } }, h("option", { value: "" }, "+ add"), list.filter((n) => !cur.includes(n)).map((n) => h("option", { value: n }, n))));
      };
      redraw();
      input = box;
    } else if (f.type === "json") {
      const val = f.k === "__json" ? jsonText : v === undefined ? "" : JSON.stringify(v, null, 2);
      input = h("textarea", { class: "input", oninput: (e) => { if (f.k === "__json") jsonText = e.target.value; else f._text = e.target.value; } }, val);
    }
    return h("div", { class: "frow" }, h("label", {}, f.label, f.required ? " *" : ""),
      h("div", {}, input, f.hint ? h("div", { class: "hint" }, f.hint) : null,
        f.type === "intf" && oscope.type === "group" ? h("div", { class: "hint" }, "Interface roles; each member maps them to its own ports.") : null));
  }
  function draw() {
    body.replaceChildren(...allFields.filter((f) => !f.show || f.show(data)).map((f) => (f.section ? h("div", { class: "section-title" }, f.section) : row(f))));
  }
  draw();

  const notices = [];
  if (obj && obj.scope !== s.type) notices.push(h("div", { class: "notice warn" }, `This object is defined in ${obj.scope === "global" ? "the global library" : "the group"}; changes apply to every firewall that uses it.`));
  if (obj && obj.scope === "group" && s.type === "group") notices.push(h("div", { class: "notice info" }, "Changes go to every firewall in this group at the next commit."));
  if (obj?.pending?.includes("skip")) notices.push(h("div", { class: "notice warn" }, "This entry cannot be applied to at least one firewall. Open the Commit popup to see why."));

  async function save() {
    try {
      const out = JSON.parse(JSON.stringify(data));
      for (const f of fields) {
        if (f.type === "json" && f.k !== "__json" && f._text !== undefined) out[f.k] = f._text.trim() ? JSON.parse(f._text) : undefined;
      }
      if (fields.some((f) => f.k === "__json")) {
        for (const k of Object.keys(extra())) delete out[k];
        if (jsonText.trim()) Object.assign(out, JSON.parse(jsonText));
      }
      const payload = { scope: oscope.type, scope_id: oscope.id, table: tkey, data: out, secret: Object.keys(secret).length ? secret : null };
      if (obj) await api("PUT", `/objects/${obj.id}`, payload);
      else await api("POST", "/objects", payload);
      toast("Saved. The change is staged: use Commit to push it.");
      await refreshPending();
      location.hash = meta.singleton ? `#/t/${tkey}` : `#/t/${tkey}`;
      if (meta.singleton) render(tkey);
    } catch (e) { toast(e instanceof SyntaxError ? "JSON is not valid: " + e.message : e.message, true); }
  }
  page(obj ? `Edit ${meta.label.replace(/s$/, "")}` : `New ${meta.label.replace(/s$/, "")}`, menuPath(tkey) + " › " + meta.label,
    ...notices,
    h("div", { class: "formpage" }, h("header", {}, obj ? obj.name : "Create New"), body,
      h("footer", {}, h("button", { class: "btn primary", onclick: save }, "OK"),
        meta.singleton ? null : h("button", { class: "btn", onclick: () => (location.hash = `#/t/${tkey}`) }, "Cancel"))));
}
