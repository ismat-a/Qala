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
```

- Erişim token'ı bitmeden 30 sn önce kendiliğinden yenilenir; 401 gelirse bir kez yenileyip tekrar dener. Yenileme de reddedilirse oturum silinir (`onSession(null)`).
- Hatalar `QalaError` olarak gelir: `status`, `code`, `message`, `requestId`, `retryAfter`.
- `delete()` filtresiz çalışmaz.
- Gizli (`sk`) anahtar RLS'yi atlar: yalnızca sunucuda, ortam değişkeninden kullanın; kaynak koda yazmayın.

Geliştirme: `npm test` (Node'un kendi test koşucusu), tür denetimi `npx -p typescript@6.0.2 tsc -p .`.

Henüz yok: npm'e yayın, realtime aboneliği, MCP yardımcıları.
