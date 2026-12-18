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
  idleTimer = setTimeout(() => logout("15 dakika işlem yapılmadığı için oturum kapatıldı."), IDLE_MS);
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

let pending = new AbortController();
let current = "overview";

async function api(path, opts = {}) {
  const signal = pending.signal;
  const file = opts.body instanceof File;
  const r = await fetch(base + "/v1" + path, {
    signal, method: opts.method, body: opts.body,
    headers: { apikey: secretKey, ...(opts.body ? { "content-type": file ? opts.body.type || "application/octet-stream" : "application/json" } : {}) },
    credentials: "omit", cache: "no-store", redirect: "error",
  });
  if (r.status === 401 || (r.status === 403 && path === "/admin/overview")) {
    logout("Bu projeye ait geçerli bir gizli anahtar girin.");
    throw new DOMException("Signed out", "AbortError");
  }
  if (!r.ok) {
    const body = await r.json().catch(() => null);
    signal.throwIfAborted();
    const message = body?.error?.message || body?.message || "HTTP " + r.status;
    throw Object.assign(new Error(message), {status:r.status});
  }
  const data = r.status === 204 ? null : opts.binary ? await r.blob() : await r.json();
  signal.throwIfAborted();
  return data;
}

function show(...nodes) {
  $("view").replaceChildren(...nodes.filter(Boolean).map(node =>
    node.tagName === "TABLE" ? h("div", {class:"scroll", tabindex:0}, node) : node));
}

function fail(e) {
  if (!secretKey || e.name === "AbortError") return;
  show(h("p", {class:"error", role:"alert"}, e.message),
    h("button", {onclick: () => select(current)}, "Tekrar dene"));
}

function download(name, data) {
  const blob = data instanceof Blob ? data : new Blob([JSON.stringify(data, null, 2)], {type:"application/json"});
  const a = h("a", {href:URL.createObjectURL(blob), download:name});
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

const card = (label, value) => h("div", {class:"card"}, h("b", {}, value), label);
const grid = (labels, records) => h("table", {},
  h("tr", {}, labels.map(x => h("th", {scope:"col"}, x))),
  records.map(row => h("tr", {}, row.map(x => h("td", {}, x)))));
const empty = text => h("p", {class:"panel muted"}, text);

function chart(usage) {
  const metrics = [...new Set(usage.map(u => u.metric))];
  if (!metrics.length) return empty("Son 7 günde kaydedilmiş kullanım yok.");
  const choice = h("select", {"aria-label":"Metrik"}, metrics.map(m => h("option", {}, m)));
  const bars = h("div");
  function draw() {
    const now = Date.now();
    const days = Array.from({length:7}, (_, i) => new Date(now - (6-i)*86400000).toISOString().slice(0,10));
    const values = days.map(day => usage.find(u => u.day === day && u.metric === choice.value)?.count ?? 0);
    const max = Math.max(1, ...values);
    bars.replaceChildren(...days.map((day,i) => h("div", {class:"day"},
      day.slice(5).split("-").reverse().join("."),
      h("progress", {max, value:values[i], "aria-label":day}), values[i].toLocaleString("tr"))));
  }
  choice.addEventListener("change", draw);
  draw();
  return h("section", {class:"panel"}, h("div", {class:"bar"}, choice, "Son 7 gün · UTC"), bars);
}

async function overview() {
  const o = await api("/admin/overview");
  $("project").textContent = o.project.slug + " · #" + o.project.id;
  show(h("div", {class:"cards"}, card("Kullanıcı",o.users), card("Tablo",o.tables.length),
    card("API’ye açık tablo",o.tables.filter(t => t.api_exposed).length),
    card("Etkin webhook",o.webhooks.filter(w => w.enabled).length)),
    h("h2", {}, "İstek geçmişi"), chart(o.usage),
    h("h2", {}, "En büyük tablolar"),
    o.tables.length ? grid(["Tablo","Boyut","Tahmini satır"],o.tables.sort((a,b)=>b.size_bytes-a.size_bytes)
      .slice(0,5).map(t=>[t.name,fmtBytes(t.size_bytes),t.rows_estimate])) : empty("Henüz tablo yok."));
}

async function usage() {
  const {usage} = await api("/admin/overview");
  show(chart(usage), usage.length && h("h2", {}, "Günlük kayıtlar"),
    usage.length && h("div", {class:"bar"}, h("button", {onclick:()=>download("usage.json",usage)}, "JSON indir")),
    usage.length && grid(["Tarih (UTC)","Metrik","Adet"],usage.map(u=>[u.day,u.metric,u.count])));
}

async function hooks() {
  const {webhooks} = await api("/admin/overview");
  show(webhooks.length ? grid(["Hedef","Olaylar","Hata","Durum"], webhooks.map(w=>
    [w.url,w.events.join(", ") || "Tümü",w.failures,w.enabled?"Etkin":"Kapalı"])) : empty("Webhook tanımlanmadı."));
}

function passwordPolicy(project) {
  const policy = project.password_policy;
  const signup = h("input", {type:"checkbox", checked:policy.signup, disabled:!policy.editable});
  const minimum = h("input", {type:"number", min:15, max:128, value:policy.min_chars,
    required:true, disabled:!policy.editable});
  const save = h("button", {class:"primary", type:"submit"}, "Kaydet");
  const message = h("p", {role:"status"});
  const version = h("span", {class:"muted"}, "Sürüm " + policy.version);
  async function update(event) {
    event.preventDefault();
    if (!policy.editable || save.disabled) return;
    const body = {version:policy.version, signup:signup.checked, min_chars:Number(minimum.value)};
    save.disabled = signup.disabled = minimum.disabled = true;
    let stale = false;
    try {
      await api("/admin/password-policy", {method:"PUT", body:JSON.stringify(body)});
      version.textContent = "Sürüm " + (++policy.version);
      message.textContent = "Parola ayarları kaydedildi.";
      message.className = "ok";
    } catch(e) {
      if (e.name==="AbortError") return;
      stale = e.status===409 || e.status===403;
      message.className = "error";
      message.textContent = stale ? "Ayarlar veya düzenleme yetkisi değişti. Yenile ile son sürümü açın." : e.message;
    } finally {
      save.disabled = signup.disabled = minimum.disabled = stale;
    }
  }
  return h("form", {class:"panel", onsubmit:update},
    h("div", {class:"bar"}, h("h2", {}, "Parola politikası"), version),
    h("div", {class:"bar"},
      h("label", {}, signup," E-posta ve parola ile yeni kayıtlara izin ver"),
      h("label", {}, "En az karakter sayısı ",minimum)),
    h("p",{class:"muted"},"Uzunluk sınırı yeni parolalar için geçerlidir. Mevcut hesaplarla giriş etkilenmez."),
    policy.editable ? save : h("p",{}, "Salt okunur. Yetkiyi sunucu yöneticisi belirler."),
    message);
}

async function settings() {
  const {project:p} = await api("/admin/overview");
  show(grid(["Ayar","Değer"], [
    ["Proje",p.slug],["Kimlik",p.id],["API adresi",location.origin+base+"/v1"],
    ["MCP yazma",p.mcp_writes?"Açık":"Kapalı"],["Geçiş anahtarı",p.passkeys?.rp_id || "Kapalı"],
    ["İzin verilen kaynaklar",p.passkeys?.origins.join(", ") || "—"]]),
    passwordPolicy(p),
    empty("MCP ve geçiş anahtarı ayarları için CLI üzerinden qala project mcp-writes ve qala project passkeys komutlarını kullanın."));
}
// --- Tables ------------------------------------------------------------------------------
async function tables() {
  const o = await api("/admin/overview");
  show(
    h("table", {},
      h("tr", {}, h("th", {}, "Tablo"), h("th", {}, "Tahmini satır"), h("th", {}, "Boyut"), h("th", {}, "Data API")),
      o.tables.map((t) => h("tr", {},
        h("td", {}, t.api_exposed ? h("button", { onclick: () => rows(t.name, 0).catch(fail) }, t.name) : t.name),
        h("td", {}, t.rows_estimate), h("td", {}, fmtBytes(t.size_bytes)),
        h("td", { class: t.api_exposed ? "ok" : "muted" }, t.api_exposed ? "Açık" : t.allowed ? "Kapalı · RLS" : "Kapalı · izin listesi")))),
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
      data.length > 0 && h("button", {onclick:()=>download(table+"-"+offset+".json",data)}, "Sayfayı indir"),
      h("span", { class: "muted" }, data.length ? `${offset + 1}–${offset + data.length}` : "0"),
      offset > 0 && h("button", { onclick: () => rows(table, Math.max(0, offset - limit)).catch(fail) }, "Önceki"),
      data.length === limit && h("button", { onclick: () => rows(table, offset + limit).catch(fail) }, "Sonraki"),
    ),
    data.length
      ? h("table", {}, h("tr", {}, cols.map((c) => h("th", {}, c))),
          data.map((r) => h("tr", {}, cols.map((c) => h("td", {}, cell(r[c]))))))
      : h("p", { class: "muted" }, "Kayıt yok."),
  );
}

// --- Users -------------------------------------------------------------------------------
async function users(search = "", offset = 0) {
  const limit = 50;
  const q = new URLSearchParams({ limit, offset });
  if (search) q.set("search", search);
  const d = await api(`/admin/users?${q}`);
  const input = h("input", { type: "search", placeholder: "E-posta ara", value: search });
  show(
    h("form", { class: "bar", onsubmit: (e) => { e.preventDefault(); users(input.value.trim(), 0).catch(fail); } },
      input, h("button", { type: "submit" }, "Ara"), h("span", { class: "muted" }, `${d.total} kullanıcı`),
      offset > 0 && h("button", { type: "button", onclick: () => users(search, Math.max(0, offset - limit)).catch(fail) }, "Önceki"),
      offset + d.users.length < d.total && h("button", { type: "button", onclick: () => users(search, offset + limit).catch(fail) }, "Sonraki"),
    ),
    h("table", {},
      h("tr", {}, h("th", {}, "E-posta"), h("th", {}, "ID"), h("th", {}, "Kayıt tarihi"), h("th", {}, "")),
      d.users.map((u) => h("tr", {},
        h("td", {}, u.email), h("td", {}, h("code", {}, u.id)), h("td", {}, u.created_at),
        h("td", {},
          h("button", { onclick: () => api(`/auth/admin/users/${u.id}/export`).then((x) => download(`${u.id}.json`, x)).catch(fail) }, "Dışa aktar"),
          " ",
          h("button", { class: "danger", onclick: () => removeUser(u, search, offset) }, "Sil"))))),
  );
}

async function removeUser(u, search, offset) {
  const typed = prompt(`${u.email} hesabı ve tüm verileri kalıcı olarak silinecek. Onay için e-postayı yazın.`);
  if (typed === null) return;
  if (typed.trim().toLowerCase() !== u.email.toLowerCase()) { alert("E-posta eşleşmedi. İşlem iptal edildi."); return; }
  try {
    await api(`/auth/admin/users/${u.id}`, { method: "DELETE" });
    await users(search, offset);
  } catch (e) { fail(e); }
}

// --- Forms -------------------------------------------------------------------------------
async function forms() {
  const list = await api("/forms");
  show(h("div", {class:"bar"},
      h("button", {class:"primary", onclick:()=>editForm(list)}, "+ Yeni form"),
      h("span", {class:"muted"}, list.length+" form")),
    list.length ? grid(["Form", "Alanlar", "Durum", "İşlemler"], list.map(f=>[
      h("button", {onclick:()=>inbox(f.name).catch(fail)}, f.name),
      f.fields.map(x=>x.name).join(", "), f.enabled?"Açık":"Kapalı",
      h("div", {class:"bar"},
        h("button", {onclick:()=>editForm(list,f)}, "Düzenle"),
        h("button", {class:"danger", onclick:async()=>{
          if (prompt("Form ve tüm gönderileri kalıcı olarak silinecek. Onay için form adını yazın: "+f.name) !== f.name) return;
          try {
            await api("/forms/"+encodeURIComponent(f.name), {method:"DELETE"});
            select("forms");
          } catch(e) { fail(e); }
        }}, "Sil"))
    ])) : empty("Henüz form yok."));
}

function editForm(list, form) {
  const fieldPattern = "[a-z_][a-z0-9_]{0,62}";
  const name = h("input", {value:form?.name || "", required:true, pattern:"[a-z0-9][a-z0-9_\\-]{0,62}",
    readonly:!!form, placeholder:"iletisim"});
  const enabled = h("input", {type:"checkbox", checked:form?.enabled ?? true});
  const trap = h("input", {value:form?.honeypot || "", pattern:fieldPattern, placeholder:"website"});
  const difficulty = h("input", {type:"number", min:1000, max:10000000, required:true, value:form?.pow_max ?? 50000});
  const error = h("p", {role:"alert", class:"error"});
  const rows = h("div");
  const save = h("button", {class:"primary"}, "Kaydet");
  const add = h("button", {type:"button", onclick:()=>appendField()}, "+ Alan ekle");
  const types = {text:"Kısa metin",long:"Uzun metin",email:"E-posta",number:"Sayı",bool:"Evet / Hayır"};
  function appendField(field={}) {
    const row = h("div", {class:"bar field"},
      h("input", {name:"field", required:true, pattern:fieldPattern, "aria-label":"Alan adı",
        placeholder:"Alan adı", value:field.name || ""}),
      h("select", {name:"type","aria-label":"Alan türü"}, Object.entries(types).map(([value,label])=>
        h("option", {value,selected:field.type===value}, label))),
      h("input", {name:"max", type:"number", min:1, max:50000, placeholder:"Karakter sınırı",
        "aria-label":"Karakter sınırı", value:field.max ?? ""}),
      h("label", {}, h("input", {name:"required",type:"checkbox",checked:field.required}), " Zorunlu"),
      h("button", {type:"button",class:"danger",onclick:()=>{
        row.remove();
        add.disabled = false;
      }}, "Kaldır"));
    rows.append(row);
    add.disabled = rows.childElementCount >= 30;
  }
  (form?.fields || [{}]).forEach(appendField);
  async function submit(event) {
    event.preventDefault();
    const fields = Array.from(rows.children, row=>{
      const get = key => row.querySelector('[name="'+key+'"]');
      const max = get("max").value;
      return {name:get("field").value, type:get("type").value, required:get("required").checked,
        ...(max ? {max:Number(max)} : {})};
    });
    if (!fields.length) { error.textContent="En az bir alan ekleyin."; return; }
    const names = fields.map(f=>f.name);
    if (new Set(names).size !== names.length || names.includes(trap.value)) {
      error.textContent="Alan adları ve tuzak alanı birbirinden farklı olmalı.";
      return;
    }
    if (!form && list.some(f=>f.name===name.value)) {
      error.textContent="Aynı isimde bir form var. Düzenle seçeneğini kullanın.";
      return;
    }
    save.disabled = true;
    try {
      const spec = {fields, enabled:enabled.checked, pow_max:Number(difficulty.value),
        ...(trap.value ? {honeypot:trap.value} : {})};
      const path = "/forms/"+encodeURIComponent(name.value)+(form ? "" : "?create_only=true");
      await api(path, {method:"PUT",body:JSON.stringify(spec)});
      select("forms");
    } catch(e) {
      if (e.name !== "AbortError") error.textContent=e.message;
    } finally { save.disabled=false; }
  }
  show(h("form", {class:"panel",onsubmit:submit},
    h("div", {class:"bar"},h("label",{},"Form adı ",name),h("label",{},enabled," Etkin")),
    h("h2",{},"Alanlar"),
    h("p",{class:"muted"},"Alan adlarında küçük İngilizce harfler, alt çizgi ve ilk karakterden sonra rakam kullanabilirsiniz."),
    rows,add,h("h2",{},"Spam koruması"),
    h("div",{class:"bar"},h("label",{},"Tuzak alanı ",trap),h("label",{},"İş ispatı sınırı ",difficulty)),
    error,h("div",{class:"bar"}, save, h("button",{type:"button",onclick:()=>select("forms")},"İptal"))));
}

async function inbox(form, spam=false, cursors=[]) {
  const path = "/forms/"+encodeURIComponent(form)+"/submissions";
  const query = new URLSearchParams({spam,limit:51});
  if (cursors.length) query.set("before",cursors.at(-1));
  const items = await api(path+"?"+query);
  const page = items.slice(0,50);
  const go = (box,stack=[])=>inbox(form,box,stack).catch(fail);
  async function change(id, remove) {
    if (remove && !confirm("Bu gönderi silinsin mi?")) return;
    await api(path+"/"+id, remove ? {method:"DELETE"} :
      {method:"PATCH", body:JSON.stringify({spam:!spam})});
    go(spam, page.length===1 ? cursors.slice(0,-1) : cursors);
  }
  show(h("div", {class:"bar"},
    h("button", {onclick:()=>select("forms")}, "← Formlar"),h("strong",{},form),
    h("button", {class:spam?"":"active",onclick:()=>go(false)}, "Gelen"),
    h("button", {class:spam?"active":"",onclick:()=>go(true)}, "Spam"),
    page.length>0 && h("button",{onclick:()=>download(form+".json",page)},"Sayfayı indir")),
    page.length ? grid(["Zaman","Veri","Spam nedenleri","İşlemler"],page.map(s=>[
      s.created_at,cell(s.data),s.reasons?.join(", ") || "—",
      h("div",{class:"bar"},
        h("button",{onclick:()=>change(s.id,false).catch(fail)},spam?"Gelene taşı":"Spam olarak işaretle"),
        h("button",{class:"danger",onclick:()=>change(s.id,true).catch(fail)},"Sil"))
    ])) : empty("Gönderi yok."),
    h("div",{class:"bar"},
      cursors.length>0 && h("button",{onclick:()=>go(spam,cursors.slice(0,-1))},"Önceki"),
      items.length>50 && h("button",{onclick:()=>go(spam,[...cursors,page.at(-1).id])},"Sonraki")));
}

async function storage(bucket="", prefix="", offset=0) {
  const name = h("input", {required:true, placeholder:"Kova adı", "aria-label":"Kova adı", value:bucket});
  const filter = h("input", {type:"search", placeholder:"Dosya yolu öneki", "aria-label":"Dosya yolu öneki",value:prefix});
  const search = h("form", {class:"bar", onsubmit:e=>{
    e.preventDefault();
    select("storage", name.value.trim(), filter.value);
  }}, name, filter, h("button", {class:"primary"}, "Listele"));
  if (!bucket) {
    const {buckets} = await api("/admin/overview");
    return show(search, buckets.length ? grid(["Kova","Erişim","Dosya sınırı"], buckets.map(b=>[
      h("button", {onclick:()=>select("storage",b.id)}, b.id),
      b.public ? "Herkese açık" : "RLS", b.max_bytes ? fmtBytes(b.max_bytes) : "Varsayılan"
    ])) : empty("Henüz kova yok. CLI üzerinden qala storage bucket komutuyla oluşturabilirsiniz."));
  }
  if (/[\\/]/.test(bucket) || /^\.{1,2}$/.test(bucket)) return show(search, empty("Geçersiz kova adı."));
  const path = "/storage/" + encodeURIComponent(bucket);
  const message = h("p", {role:"alert",class:"error"});
  const refresh = (pos=offset) => select("storage",bucket,prefix,pos);
  const action = async (button, fn) => {
    button.disabled = true;
    message.textContent = "";
    try { await fn(); } catch(e) {
      if (e.name !== "AbortError") message.textContent = e.message;
    } finally { button.disabled = false; }
  };
  const file = h("input", {type:"file", required:true,"aria-label":"Dosya seç"});
  const target = h("input", {placeholder:"Hedef yol (isteğe bağlı)", "aria-label":"Hedef yol"});
  const upload = h("form", {class:"bar", onsubmit:e=>{
    e.preventDefault();
    const f = file.files[0];
    action(e.submitter, async()=>{
      await api(objectPath(target.value || f.name), {method:"PUT",body:f});
      select("storage",bucket);
    });
  }}, file, target, h("button", {}, "Yükle"));
  function objectPath(key) {
    const parts = key.split("/");
    if (parts.some(x=>!x || x==="." || x==="..")) throw new Error("Geçersiz dosya yolu.");
    return path + "/" + parts.map(encodeURIComponent).join("/");
  }
  show(search,message,empty("Yükleniyor…"));
  let files;
  try {
    files = await api(path+"?"+new URLSearchParams({prefix,limit:50,offset}));
  } catch(e) {
    if (e.name !== "AbortError") show(search,empty("Kova açılamadı. "+e.message));
    return;
  }
  show(search, upload, message, files.length ? grid(["Ad","Boyut","Tür","İşlemler"],files.map(f=>[
    f.name,fmtBytes(f.size),f.content_type,h("div", {class:"bar"},
      h("button", {onclick:e=>action(e.currentTarget,async()=>{
        download(f.name.split("/").at(-1), await api(objectPath(f.name), {binary:true}));
      })}, "İndir"),
      h("button", {class:"danger",onclick:e=>action(e.currentTarget,async()=>{
        if (!confirm(f.name+" kalıcı olarak silinsin mi?")) return;
        await api(objectPath(f.name), {method:"DELETE"});
        refresh(files.length===1 ? Math.max(0,offset-50):offset);
      })}, "Sil"))
  ])) : empty("Dosya bulunamadı."),
    h("div",{class:"bar"},offset>0 && h("button",{onclick:()=>refresh(offset-50)},"Önceki"),
      files.length===50 && h("button",{onclick:()=>refresh(offset+50)},"Sonraki")));
}

const tabs = {overview, tables, users, forms, storage, usage, hooks, settings};
function select(tab,...args) {
  pending.abort();
  pending = new AbortController();
  current = tab;
  for (const b of document.querySelectorAll("#nav button")) {
    const active = b.dataset.tab === tab;
    b.classList.toggle("active",active);
    b.setAttribute("aria-current",active?"page":"false");
    if (active) $("title").textContent = b.textContent;
  }
  show(empty("Yükleniyor…"));
  tabs[tab](...args).catch(fail);
}

function logout(msg="") {
  pending.abort();
  secretKey = "";
  clearTimeout(idleTimer);
  show();
  $("sidebar").hidden = $("heading").hidden = $("view").hidden = true;
  $("login").hidden = false;
  $("project").textContent = "";
  $("login-error").textContent = msg;
  $("key").focus();
}

$("login-project").textContent = "Proje #" + base.split("/").at(-1);
$("login-form").addEventListener("submit", e => {
  e.preventDefault();
  const key = $("key").value.trim();
  $("key").value = "";
  if (!key.startsWith("qala_sk_")) return logout("Gizli anahtar qala_sk_ ile başlamalı.");
  secretKey = key;
  touch();
  $("login").hidden = true;
  $("sidebar").hidden = $("heading").hidden = $("view").hidden = false;
  select("overview");
});
$("logout").onclick = () => logout();
$("refresh").onclick = () => select(current);
for (const b of document.querySelectorAll("#nav button")) b.onclick = () => select(b.dataset.tab);
for (const ev of ["click","keydown"]) document.addEventListener(ev,touch);
window.addEventListener("pagehide", () => logout());
