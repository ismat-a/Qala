// Qala yönetim paneli. Veri her zaman textContent ile yazılır; HTML olarak yorumlanmaz.
"use strict";

const base = location.pathname.replace(/\/admin\/?$/, "");
const KEY = "qala.sk." + base;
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
    headers: { apikey: sessionStorage.getItem(KEY) || "", ...(opts.body ? { "content-type": "application/json" } : {}) },
    credentials: "omit",
    cache: "no-store",
  });
  if (r.status === 401 || r.status === 403) {
    logout("Anahtar geçersiz ya da gizli anahtar değil.");
    throw new Error("yetki yok");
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

// --- Genel -------------------------------------------------------------------------------
async function overview() {
  const o = await api("/admin/overview");
  $("project").textContent = `${o.project.slug || ""} (#${o.project.id})`;
  const totals = {};
  for (const u of o.usage) totals[u.metric] = (totals[u.metric] || 0) + u.count;
  show(
    h("div", { class: "cards" },
      h("div", { class: "card" }, h("b", {}, o.users), "kullanıcı"),
      h("div", { class: "card" }, h("b", {}, o.tables.length), "tablo"),
      ...Object.entries(totals).map(([m, c]) => h("div", { class: "card" }, h("b", {}, c), `${m} (7 gün)`)),
    ),
    h("h2", {}, "Ayarlar"),
    h("table", {},
      h("tr", {}, h("th", {}, "MCP yazma araçları"), h("td", {}, o.project.mcp_writes ? "açık" : "kapalı")),
      h("tr", {}, h("th", {}, "Passkey"), h("td", {}, o.project.passkeys
        ? `${o.project.passkeys.rp_id} (${o.project.passkeys.origins.join(", ")})` : "kapalı")),
    ),
    h("p", { class: "muted" }, "Ayarlar CLI ile değişir: qala project mcp-writes, qala project passkeys."),
    h("h2", {}, "Webhook'lar"),
    o.webhooks.length
      ? h("table", {}, h("tr", {}, h("th", {}, "Adres"), h("th", {}, "Olaylar"), h("th", {}, "Durum")),
          o.webhooks.map((w) => h("tr", {}, h("td", {}, w.url), h("td", {}, w.events.join(", ")),
            h("td", { class: w.enabled ? "ok" : "error" }, w.enabled ? "açık" : `kapalı (${w.failures} hata)`))))
      : h("p", { class: "muted" }, "Webhook yok."),
  );
}

// --- Tablolar ----------------------------------------------------------------------------
async function tables() {
  const o = await api("/admin/overview");
  show(
    h("table", {},
      h("tr", {}, h("th", {}, "Tablo"), h("th", {}, "Satır (tahmini)"), h("th", {}, "Boyut"), h("th", {}, "Data API")),
      o.tables.map((t) => h("tr", {},
        h("td", {}, t.api_exposed ? h("button", { onclick: () => rows(t.name, 0).catch(fail) }, t.name) : t.name),
        h("td", {}, t.rows_estimate), h("td", {}, fmtBytes(t.size_bytes)),
        h("td", { class: t.api_exposed ? "ok" : "muted" }, t.api_exposed ? "açık" : "kapalı (RLS + FORCE RLS yok)")))),
  );
}

async function rows(table, offset) {
  const limit = 50;
  const data = await api(`/rest/${encodeURIComponent(table)}?limit=${limit}&offset=${offset}`);
  const cols = data.length ? Object.keys(data[0]) : [];
  show(
    h("div", { class: "bar" },
      h("button", { onclick: () => tables().catch(fail) }, "← Tablolar"),
      h("strong", {}, table),
      h("span", { class: "muted" }, `${offset + 1}–${offset + data.length}`),
      offset > 0 && h("button", { onclick: () => rows(table, Math.max(0, offset - limit)).catch(fail) }, "Önceki"),
      data.length === limit && h("button", { onclick: () => rows(table, offset + limit).catch(fail) }, "Sonraki"),
    ),
    data.length
      ? h("table", {}, h("tr", {}, cols.map((c) => h("th", {}, c))),
          data.map((r) => h("tr", {}, cols.map((c) => h("td", {}, cell(r[c]))))))
      : h("p", { class: "muted" }, "Satır yok."),
  );
}

// --- Kullanıcılar --------------------------------------------------------------------------
async function users(search = "", offset = 0) {
  const limit = 50;
  const q = new URLSearchParams({ limit, offset });
  if (search) q.set("search", search);
  const d = await api(`/admin/users?${q}`);
  const input = h("input", { type: "search", placeholder: "e-posta ara", value: search });
  show(
    h("form", { class: "bar", onsubmit: (e) => { e.preventDefault(); users(input.value.trim(), 0).catch(fail); } },
      input, h("button", { type: "submit" }, "Ara"), h("span", { class: "muted" }, `${d.total} kullanıcı`),
      offset > 0 && h("button", { type: "button", onclick: () => users(search, Math.max(0, offset - limit)).catch(fail) }, "Önceki"),
      offset + d.users.length < d.total && h("button", { type: "button", onclick: () => users(search, offset + limit).catch(fail) }, "Sonraki"),
    ),
    h("table", {},
      h("tr", {}, h("th", {}, "E-posta"), h("th", {}, "Kimlik"), h("th", {}, "Kayıt"), h("th", {}, "")),
      d.users.map((u) => h("tr", {},
        h("td", {}, u.email), h("td", {}, h("code", {}, u.id)), h("td", {}, u.created_at),
        h("td", {},
          h("button", { onclick: () => api(`/auth/admin/users/${u.id}/export`).then((x) => download(`${u.id}.json`, x)).catch(fail) }, "Dışa aktar"),
          " ",
          h("button", { class: "danger", onclick: () => removeUser(u, search, offset) }, "Sil"))))),
  );
}

async function removeUser(u, search, offset) {
  const typed = prompt(`${u.email} ve bütün verisi kalıcı olarak silinecek. Onaylamak için e-postayı yazın:`);
  if (typed === null) return;
  if (typed.trim().toLowerCase() !== u.email.toLowerCase()) { alert("E-posta uyuşmadı; silinmedi."); return; }
  try {
    await api(`/auth/admin/users/${u.id}`, { method: "DELETE" });
    await users(search, offset);
  } catch (e) { fail(e); }
}

// --- Formlar -------------------------------------------------------------------------------
async function forms() {
  const list = await api("/forms");
  show(list.length
    ? h("table", {}, h("tr", {}, h("th", {}, "Form"), h("th", {}, "Alanlar"), h("th", {}, "Durum")),
        list.map((f) => h("tr", {},
          h("td", {}, h("button", { onclick: () => inbox(f.name, false).catch(fail) }, f.name)),
          h("td", {}, Array.isArray(f.fields) ? f.fields.map((x) => x.name).join(", ") : ""),
          h("td", {}, f.enabled ? "açık" : "kapalı"))))
    : h("p", { class: "muted" }, "Form yok."));
}

async function inbox(form, spam) {
  const d = await api(`/forms/${encodeURIComponent(form)}/submissions?limit=100${spam ? "&spam=true" : ""}`);
  const items = d.submissions || d;
  show(
    h("div", { class: "bar" },
      h("button", { onclick: () => forms().catch(fail) }, "← Formlar"),
      h("strong", {}, form),
      h("button", { class: spam ? "" : "active", onclick: () => inbox(form, false).catch(fail) }, "Gelen"),
      h("button", { class: spam ? "active" : "", onclick: () => inbox(form, true).catch(fail) }, "Spam"),
    ),
    items.length
      ? h("table", {}, h("tr", {}, h("th", {}, "Zaman"), h("th", {}, "Veri"), h("th", {}, "")),
          items.map((s) => h("tr", {}, h("td", {}, s.created_at), h("td", {}, cell(s.data)),
            h("td", {}, h("button", { class: "danger", onclick: async () => {
              if (!confirm("Gönderim silinsin mi?")) return;
              try { await api(`/forms/${encodeURIComponent(form)}/submissions/${s.id}`, { method: "DELETE" }); await inbox(form, spam); }
              catch (e) { fail(e); }
            } }, "Sil")))))
      : h("p", { class: "muted" }, "Gönderim yok."),
  );
}

// --- Gezinme -------------------------------------------------------------------------------
const tabs = { overview, tables, users: () => users(), forms };

function select(tab) {
  for (const b of document.querySelectorAll("#nav button")) b.classList.toggle("active", b.dataset.tab === tab);
  show(h("p", { class: "muted" }, "Yükleniyor…"));
  tabs[tab]().catch(fail);
}

function logout(msg) {
  sessionStorage.removeItem(KEY);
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
    if (!k.startsWith("qala_sk_")) { $("login-error").textContent = "Gizli anahtar qala_sk_ ile başlar."; return; }
    sessionStorage.setItem(KEY, k);
    enter();
  });
  $("logout").addEventListener("click", () => logout());
  for (const b of document.querySelectorAll("#nav button")) b.addEventListener("click", () => select(b.dataset.tab));
  if (sessionStorage.getItem(KEY)) enter();
});
