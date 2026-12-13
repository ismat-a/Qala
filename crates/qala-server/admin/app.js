// Qala admin panel. Data is always written via textContent; it is never interpreted as HTML.
"use strict";

const base = location.pathname.replace(/\/admin\/?$/, "");
// The secret key lives only in this variable: it is never written to browser storage or a cookie, so it
// is gone on reload or tab close, and the panel signs itself out after IDLE_MS without activity.
let secretKey = "";
const IDLE_MS = 15 * 60 * 1000;
let idleTimer = 0;
function touch() {
  if (!secretKey) return;
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => logout("Signed out after 15 minutes without activity."), IDLE_MS);
}
const $ = (id) => document.getElementById(id);

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const k of kids.flat()) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

function fmtBytes(n) {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}

function cell(v) {
  if (v === null || v === undefined) return h("span", { class: "muted" }, "null");
  if (typeof v === "object") return h("pre", {}, JSON.stringify(v));
  return String(v);
}

async function api(path, opts = {}) {
  const r = await fetch(base + "/v1" + path, {
    ...opts,
    headers: { apikey: secretKey, ...(opts.body ? { "content-type": "application/json" } : {}) },
    credentials: "omit",
    cache: "no-store",
  });
  if (r.status === 401 || r.status === 403) {
    logout("The key is invalid or is not a secret key.");
    throw new Error("unauthorized");
  }
  const text = await r.text();
  const body = text ? JSON.parse(text) : null;
  if (!r.ok) throw new Error((body && (body.message || body.error)) || `HTTP ${r.status}`);
  return body;
}

function show(...nodes) {
  const v = $("view");
  v.replaceChildren(...nodes);
}

function fail(e) {
  show(h("p", { class: "error" }, String(e.message || e)));
}

function download(name, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const a = h("a", { href: URL.createObjectURL(blob), download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// --- Overview ----------------------------------------------------------------------------
async function overview() {
  const o = await api("/admin/overview");
  $("project").textContent = `${o.project.slug || ""} (#${o.project.id})`;
  const totals = {};
  for (const u of o.usage) totals[u.metric] = (totals[u.metric] || 0) + u.count;
  show(
    h("div", { class: "cards" },
      h("div", { class: "card" }, h("b", {}, o.users), "users"),
      h("div", { class: "card" }, h("b", {}, o.tables.length), "tables"),
      ...Object.entries(totals).map(([m, c]) => h("div", { class: "card" }, h("b", {}, c), `${m} (7 days)`)),
    ),
    h("h2", {}, "Settings"),
    h("table", {},
      h("tr", {}, h("th", {}, "MCP write tools"), h("td", {}, o.project.mcp_writes ? "on" : "off")),
      h("tr", {}, h("th", {}, "Passkey"), h("td", {}, o.project.passkeys
        ? `${o.project.passkeys.rp_id} (${o.project.passkeys.origins.join(", ")})` : "off")),
    ),
    h("p", { class: "muted" }, "Settings are changed with the CLI: qala project mcp-writes, qala project passkeys."),
    h("h2", {}, "Webhooks"),
    o.webhooks.length
      ? h("table", {}, h("tr", {}, h("th", {}, "URL"), h("th", {}, "Events"), h("th", {}, "Status")),
          o.webhooks.map((w) => h("tr", {}, h("td", {}, w.url), h("td", {}, w.events.join(", ")),
            h("td", { class: w.enabled ? "ok" : "error" }, w.enabled ? "on" : `off (${w.failures} failures)`))))
      : h("p", { class: "muted" }, "No webhooks."),
  );
}

// --- Tables ------------------------------------------------------------------------------
async function tables() {
  const o = await api("/admin/overview");
  show(
    h("table", {},
      h("tr", {}, h("th", {}, "Table"), h("th", {}, "Rows (estimate)"), h("th", {}, "Size"), h("th", {}, "Data API")),
      o.tables.map((t) => h("tr", {},
        h("td", {}, t.api_exposed ? h("button", { onclick: () => rows(t.name, 0).catch(fail) }, t.name) : t.name),
        h("td", {}, t.rows_estimate), h("td", {}, fmtBytes(t.size_bytes)),
        h("td", { class: t.api_exposed ? "ok" : "muted" }, t.api_exposed ? "on" : "off (no RLS + FORCE RLS)")))),
  );
}

async function rows(table, offset) {
  const limit = 50;
  const data = await api(`/rest/${encodeURIComponent(table)}?limit=${limit}&offset=${offset}`);
  const cols = data.length ? Object.keys(data[0]) : [];
  show(
    h("div", { class: "bar" },
      h("button", { onclick: () => tables().catch(fail) }, "← Tables"),
      h("strong", {}, table),
      h("span", { class: "muted" }, `${offset + 1}–${offset + data.length}`),
      offset > 0 && h("button", { onclick: () => rows(table, Math.max(0, offset - limit)).catch(fail) }, "Previous"),
      data.length === limit && h("button", { onclick: () => rows(table, offset + limit).catch(fail) }, "Next"),
    ),
    data.length
      ? h("table", {}, h("tr", {}, cols.map((c) => h("th", {}, c))),
          data.map((r) => h("tr", {}, cols.map((c) => h("td", {}, cell(r[c]))))))
      : h("p", { class: "muted" }, "No rows."),
  );
}

// --- Users -------------------------------------------------------------------------------
async function users(search = "", offset = 0) {
  const limit = 50;
  const q = new URLSearchParams({ limit, offset });
  if (search) q.set("search", search);
  const d = await api(`/admin/users?${q}`);
  const input = h("input", { type: "search", placeholder: "search email", value: search });
  show(
    h("form", { class: "bar", onsubmit: (e) => { e.preventDefault(); users(input.value.trim(), 0).catch(fail); } },
      input, h("button", { type: "submit" }, "Search"), h("span", { class: "muted" }, `${d.total} users`),
      offset > 0 && h("button", { type: "button", onclick: () => users(search, Math.max(0, offset - limit)).catch(fail) }, "Previous"),
      offset + d.users.length < d.total && h("button", { type: "button", onclick: () => users(search, offset + limit).catch(fail) }, "Next"),
    ),
    h("table", {},
      h("tr", {}, h("th", {}, "Email"), h("th", {}, "ID"), h("th", {}, "Signed up"), h("th", {}, "")),
      d.users.map((u) => h("tr", {},
        h("td", {}, u.email), h("td", {}, h("code", {}, u.id)), h("td", {}, u.created_at),
        h("td", {},
          h("button", { onclick: () => api(`/auth/admin/users/${u.id}/export`).then((x) => download(`${u.id}.json`, x)).catch(fail) }, "Export"),
          " ",
          h("button", { class: "danger", onclick: () => removeUser(u, search, offset) }, "Delete"))))),
  );
}

async function removeUser(u, search, offset) {
  const typed = prompt(`${u.email} and all of its data will be permanently deleted. Type the email to confirm:`);
  if (typed === null) return;
  if (typed.trim().toLowerCase() !== u.email.toLowerCase()) { alert("Email did not match; nothing was deleted."); return; }
  try {
    await api(`/auth/admin/users/${u.id}`, { method: "DELETE" });
    await users(search, offset);
  } catch (e) { fail(e); }
}

// --- Forms -------------------------------------------------------------------------------
async function forms() {
  const list = await api("/forms");
  show(list.length
    ? h("table", {}, h("tr", {}, h("th", {}, "Form"), h("th", {}, "Fields"), h("th", {}, "Status")),
        list.map((f) => h("tr", {},
          h("td", {}, h("button", { onclick: () => inbox(f.name, false).catch(fail) }, f.name)),
          h("td", {}, Array.isArray(f.fields) ? f.fields.map((x) => x.name).join(", ") : ""),
          h("td", {}, f.enabled ? "on" : "off"))))
    : h("p", { class: "muted" }, "No forms."));
}

async function inbox(form, spam) {
  const d = await api(`/forms/${encodeURIComponent(form)}/submissions?limit=100${spam ? "&spam=true" : ""}`);
  const items = d.submissions || d;
  show(
    h("div", { class: "bar" },
      h("button", { onclick: () => forms().catch(fail) }, "← Forms"),
      h("strong", {}, form),
      h("button", { class: spam ? "" : "active", onclick: () => inbox(form, false).catch(fail) }, "Inbox"),
      h("button", { class: spam ? "active" : "", onclick: () => inbox(form, true).catch(fail) }, "Spam"),
    ),
    items.length
      ? h("table", {}, h("tr", {}, h("th", {}, "Time"), h("th", {}, "Data"), h("th", {}, "")),
          items.map((s) => h("tr", {}, h("td", {}, s.created_at), h("td", {}, cell(s.data)),
            h("td", {}, h("button", { class: "danger", onclick: async () => {
              if (!confirm("Delete this submission?")) return;
              try { await api(`/forms/${encodeURIComponent(form)}/submissions/${s.id}`, { method: "DELETE" }); await inbox(form, spam); }
              catch (e) { fail(e); }
            } }, "Delete")))))
      : h("p", { class: "muted" }, "No submissions."),
  );
}

// --- Navigation --------------------------------------------------------------------------
const tabs = { overview, tables, users: () => users(), forms };

function select(tab) {
  for (const b of document.querySelectorAll("#nav button")) b.classList.toggle("active", b.dataset.tab === tab);
  show(h("p", { class: "muted" }, "Loading…"));
  tabs[tab]().catch(fail);
}

function logout(msg) {
  secretKey = "";
  clearTimeout(idleTimer);
  $("nav").hidden = true;
  $("logout").hidden = true;
  $("view").hidden = true;
  $("login").hidden = false;
  $("project").textContent = "";
  $("login-error").textContent = msg || "";
}

function enter() {
  $("login").hidden = true;
  $("view").hidden = false;
  $("nav").hidden = false;
  $("logout").hidden = false;
  select("overview");
}

document.addEventListener("DOMContentLoaded", () => {
  $("login-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const k = $("key").value.trim();
    $("key").value = "";
    if (!k.startsWith("qala_sk_")) { $("login-error").textContent = "A secret key starts with qala_sk_."; return; }
    secretKey = k;
    touch();
    enter();
  });
  $("logout").addEventListener("click", () => logout());
  for (const b of document.querySelectorAll("#nav button")) b.addEventListener("click", () => select(b.dataset.tab));
  for (const ev of ["click", "keydown"]) document.addEventListener(ev, touch);
});
