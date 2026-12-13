# @qala/client

Qala için bağımlılıksız TypeScript istemcisi: auth, Data API ve Storage. Tarayıcıda ve Node 22.18+ (tür silme ile, derleme adımı yok) çalışır.

```ts
import { createClient } from "@qala/client";

const qala = createClient({
  url: "https://api.ornek.com",
  project: 1,
  key: "qala_pk_v1_...", // tarayıcıda yalnızca yayımlanabilir (pk) anahtar
  onSession: (s) => localStorage.setItem("qala", JSON.stringify(s)),
  session: JSON.parse(localStorage.getItem("qala") ?? "null"),
});

await qala.auth.signIn("ali@ornek.com", "parola");
const notes = await qala.from("notes").select().gt("id", 10).order("id", { desc: true }).limit(20);
await qala.from("notes").insert({ body: "selam" }, { idempotencyKey: crypto.randomUUID() });
await qala.from("notes").update({ done: true }).eq("id", 3);
await qala.storage.upload("docs", `${qala.session!.user.id}/not.txt`, "selam", { contentType: "text/plain" });

const sub = qala.realtime.subscribe("notes", (e) => console.log(e.type, e.record), { after: 0 });
// sub.close();
```

- Erişim token'ı bitmeden 30 sn önce kendiliğinden yenilenir; 401 gelirse bir kez yenileyip tekrar dener. Yenileme de reddedilirse oturum silinir (`onSession(null)`).
- Kullanıcının TOTP'si açıksa `signIn` oturum yerine ikinci adım döner:

  ```ts
  const r = await qala.auth.signIn(email, parola);
  if (isMfaChallenge(r)) await qala.auth.verifyMfa(r.mfa_token, kod); // uygulamadaki kod ya da kurtarma kodu
  ```

  Kurulum: `enrollTotp()` (QR için `uri`), `confirmTotp(kod)` (kurtarma kodlarını bir kez döner), `mfaStatus()`, `disableTotp(kod)`.
- Kişisel veri: `exportMyData()` (günde bir kez), `deleteAccount(parola, kod?)` (hesabı ve bağlı satırları kalıcı siler).
- Formlar: `forms.prepare("iletisim")` (sayfa açılınca görevi alır ve çözer), `forms.submit("iletisim", { ad, eposta, mesaj })`.
- Hatalar `QalaError` olarak gelir: `status`, `code`, `message`, `requestId`, `retryAfter`.
- `delete()` filtresiz çalışmaz.
- Gizli (`sk`) anahtar RLS'yi atlar: yalnızca sunucuda, ortam değişkeninden kullanın; kaynak koda yazmayın.

Geliştirme: `npm test` (Node'un kendi test koşucusu), tür denetimi `npx -p typescript@6.0.2 tsc -p .`.

- Realtime aboneliği `fetch` akışıyla çalışır (başlık gönderebilmek için `EventSource` değil); kopunca son olayın kimliğiyle devam eder, 4xx hatada durur.

Henüz yok: npm'e yayın, MCP yardımcıları.
