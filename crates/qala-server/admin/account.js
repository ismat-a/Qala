"use strict";
const $ = id => document.getElementById(id);
const base = location.pathname.replace(/\/account$/, "");
$("project-id").textContent = "Proje #" + base.split("/").at(-1);
let session, challenge, expiry, busy = false;

const screens = {
  login: ["Oturum aç", "Giriş yap", ["key","email","password"], ["signup","request"]],
  signup: ["Yeni hesap", "Hesap oluştur", ["key","email","password"], ["login"]],
  request: ["Parolamı unuttum", "Kurtarma kodu iste", ["key","email"], ["reset","login"]],
  reset: ["Parolayı yenile", "Yeni parolayı kaydet", ["key","email","password","code","mfa"], ["request","login"]],
  factor: ["İkinci faktör", "Girişi tamamla", ["code"], ["login"]],
  profile: ["Hesabım", "Doğrulama kodu iste", [], ["verify","logout"]],
  verify: ["E-postayı doğrula", "Kodu doğrula", ["code"], ["profile","logout"]],
  verified: ["E-posta doğrulandı", "Oturumu kapat", [], []],
  logout: ["Oturumu kapat", "", [], []],
};
let mode;
function screen(next, message="") {
  mode = next;
  const [title, submit, fields, actions] = screens[next];
  $("title").textContent = title;
  $("submit").textContent = submit;
  $("message").textContent = message;
  $("password-title").textContent = next==="reset" ? "Yeni parola" : "Parola";
  $("password").autocomplete = next==="login" ? "current-password" : "new-password";
  for (const id of ["key","email","password","code","mfa"]) {
    $(id+"-label").hidden = !fields.includes(id);
    $(id).required = fields.includes(id) && id!=="mfa";
    if (!["key","email"].includes(id)) $(id).value = "";
  }
  if (next==="login") challenge = null;
  $("actions").replaceChildren(...actions.map(action=>{
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = screens[action][0];
    button.onclick = () => {
      if (busy) return;
      if (action==="logout") signOut();
      else screen(action);
    };
    return button;
  }));
}

async function request(path, data) {
  const headers = {apikey:$("key").value.trim(), "content-type":"application/json"};
  if (session) headers.authorization = "Bearer "+session.access_token;
  const response = await fetch(base+"/v1/auth/"+path, {
    method:data?"POST":"GET", body:JSON.stringify(data), headers,
    credentials:"omit", cache:"no-store", redirect:"error",
  });
  const result = await response.json().catch(()=>null);
  if (!response.ok) {
    if (response.status===404 && path.startsWith("email/")) throw new Error("Bu sunucuda e-posta işlemleri etkin değil.");
    throw new Error(result?.error?.message || "İşlem başarısız oldu.");
  }
  return result;
}

function clear() {
  clearTimeout(expiry);
  session = challenge = null;
  $("account").reset();
  screen("login");
}

async function signOut() {
  busy = true;
  try {
    await request("logout",{refresh_token:session.refresh_token});
    clear();
  } catch {
    clear();
    $("message").textContent = "Yerel oturum kapandı. Sunucudan onay alınamadı.";
  } finally { busy = false; }
}

async function submit() {
  if (!$("key").value.trim().startsWith("qala_pk_")) throw new Error("qala_pk_ ile başlayan proje anahtarını kullanın.");
  const email = $("email").value.trim(), password = $("password").value;
  const code = $("code").value.trim();
  if (mode==="verified") return signOut();
  if (mode==="profile") {
    await request("email/verification/request",{});
    return screen("verify","E-postanıza gelen kodu 15 dakika içinde girin.");
  }
  if (mode==="verify") {
    await request("email/verification",{code});
    return screen("verified",email);
  }
  if (mode==="request") {
    await request("email/recovery/request",{email});
    return screen("reset","Adres doğrulanmışsa kurtarma kodu gönderilir. Kod 15 dakika geçerlidir.");
  }
  if (mode==="reset") {
    await request("email/recovery",{email,password,code,mfa:$("mfa").value.trim() || undefined});
    return screen("login","Parola güncellendi. Yeni parolanızla oturum açın.");
  }
  const result = mode==="factor"
    ? await request("token?grant_type=mfa",{mfa_token:challenge,code})
    : await request(mode==="signup"?"signup":"token?grant_type=password",{email,password});
  if (result.mfa_required) {
    challenge = result.mfa_token;
    return screen("factor","Doğrulama uygulamasındaki kodu veya kurtarma kodunu girin.");
  }
  session = result;
  expiry = setTimeout(()=>{ clear(); $("message").textContent="Oturum süresi doldu."; }, result.expires_in*1000);
  screen("profile",email);
  const status = await request("email/verification");
  if (status.verified && session) screen("verified",email);
}

$("account").onsubmit = async event=>{
  event.preventDefault();
  if (busy) return;
  busy = $("submit").disabled = true;
  try { await submit(); }
  catch (e) { $("message").textContent = e.message; }
  finally { busy = $("submit").disabled = false; }
};
window.addEventListener("pagehide",clear);
screen("login");
