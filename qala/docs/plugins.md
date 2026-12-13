# WASM eklentileri

Eklenti, proje başına yüklenen bir WebAssembly modülüdür. İki türü vardır:

- **endpoint:** `POST /p/{id}/v1/fn/{ad}` ile çağrılan küçük bir sunucu fonksiyonu.
- **hook:** Data API yazımından hemen önce çalışır (`before_insert:<tablo>`, `before_update:<tablo>`);
  satırı değiştirebilir ya da isteği reddedebilir.

Modül, Qala sürecinin içinde wasmtime kum havuzunda çalışır. Dosya sistemi, ağ, ortam değişkeni ve saat
yoktur; WASI bağlanmaz. Tek host fonksiyonu, manifest izin verirse `qala.log`'dur.

## Yükleme

```sh
qala plugin add <proje> slug.wasm --manifest qala-plugin.toml   # aynı adlı eklentiyi değiştirir
qala plugin list <proje>
qala plugin disable <proje> slug    # enable ile geri açılır
qala plugin rm <proje> slug
```

`add` modülü derler, ABI'yi ve içe aktarımları denetler; izinsiz bir içe aktarım isteyen modül yüklenmez.
Modül ve manifest meta veritabanında (`plugins` tablosu) durur; sunucular derlenmiş modülü özetine göre
bellekte tutar, değişiklik yeniden başlatma istemez. Proje başına en çok 32 eklenti, modül başına 8 MB.

## Manifest (`qala-plugin.toml`)

```toml
name        = "slug"                    # a-z ile başlar; a-z 0-9 - _
version     = "0.1.0"
kind        = "hook"                    # hook | endpoint
events      = ["before_insert:notes", "before_update:notes"]   # yalnızca hook
description = "Başlıktan slug üretir"

[permissions]
log         = true                      # qala.log (sunucu loguna, çağrı başına en çok 50 satır)
max_memory  = "16MB"                    # varsayılan 16MB, en çok 64MB
max_fuel    = 100_000_000               # yaklaşık komut sayısı; varsayılan 100M, en çok 5G
timeout_ms  = 1000                      # duvar saati; varsayılan 1000, en çok 10000
```

Bilinmeyen alan reddedilir (örneğin `net` izni henüz yok).

## ABI (v1)

Hedef `wasm32-unknown-unknown`. Modül şunları dışa aktarır:

| Ad | İmza | Görev |
| --- | --- | --- |
| `memory` | 32 bit, paylaşımsız | Girdi ve çıktı burada |
| `qala_alloc` | `(len: i32) -> i32` | Girdi için `len` baytlık yer ayırır |
| `qala_handle` | `(ptr: i32, len: i32) -> i64` | Girdiyi işler, çıktıyı `(ptr << 32) \| len` olarak döner (len 0: çıktı yok) |

İsteğe bağlı içe aktarım: `qala.log(ptr: i32, len: i32)`. Girdi ve çıktı UTF-8 JSON'dur, en çok 1 MB.
Her çağrı yeni bir örnek demektir; çağrılar arası durum kalmaz.

### Endpoint

Girdi:

```json
{"kind": "endpoint", "name": "slug", "body": <istek gövdesi ya da null>,
 "auth": {"role": "anon" | "user" | "service", "user": "<kullanıcı kimliği>" | null}}
```

Çıktı yalnızca `status` ve / veya `body` anahtarlı bir nesneyse zarf sayılır (`status` 200-499).
Başka her JSON 200 ile gövde olarak döner; boş çıktı `204`'tür. İstek `apikey` ister; Bearer varsa
`auth.role` `user` olur. `auth` bilgi amaçlıdır, eklenti veritabanına erişemez.

### Hook

Girdi:

```json
{"kind": "hook", "event": "before_insert", "table": "notes", "row": {...}, "auth": {...}}
```

Çıktı: boş ya da `{}` satırı değiştirmez; `{"row": {...}}` satırın yerine geçer; `{"reject": "mesaj"}`
isteği `422` ile reddeder (mesaj istemciye gider, en çok 200 karakter). Aynı olaya bağlı hook'lar ad
sırasıyla zincirlenir. `before_update`'te `row` güncellenecek alanlardır, mevcut satır değildir.
Değişen satıra RLS ve kolon izinleri yine uygulanır: hook yetki yükseltemez.

### Hatalar

Yakıt ya da süre biterse istek `504`, bellek sınırı, tuzak ya da geçersiz çıktı `500` döner ve ayrıntı
sunucu loguna yazılır. Hook başarısız olursa yazım yapılmaz.

## Rust ile örnek

```toml
# Cargo.toml
[lib]
crate-type = ["cdylib"]

[dependencies]
serde_json = "1"
```

```rust
// cargo build --release --target wasm32-unknown-unknown
use std::alloc::{Layout, alloc};

#[unsafe(no_mangle)]
pub extern "C" fn qala_alloc(len: i32) -> i32 {
    let layout = Layout::from_size_align(len.max(1) as usize, 1).unwrap();
    unsafe { alloc(layout) as i32 }
}

#[unsafe(no_mangle)]
pub extern "C" fn qala_handle(ptr: i32, len: i32) -> i64 {
    let input = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let req: serde_json::Value = serde_json::from_slice(input).unwrap_or_default();
    let mut row = req["row"].as_object().cloned().unwrap_or_default();
    let Some(title) = row.get("title").and_then(|t| t.as_str()) else {
        return 0; // değişiklik yok
    };
    let slug: String = title
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect();
    row.insert("slug".into(), slug.into());
    let out: &'static [u8] = serde_json::to_vec(&serde_json::json!({ "row": row }))
        .unwrap()
        .leak();
    ((out.as_ptr() as u32 as i64) << 32) | out.len() as i64
}
```

Testlerde kullanılan küçük WAT modülleri `tests/src/plugins.rs` ve `crates/qala-plugins/src/runtime.rs`
içindedir.

## Sınırlar ve kalanlar

- Tasarımdaki `qala.query()` (çağıranın RLS'iyle Data API sorgusu) ve `qala.fetch()` (izinli alan
  adlarına, SSRF korumalı) host fonksiyonları henüz yok; eklentiler yalnızca girdiyle çalışır.
- `before_signup` / `after_signup`, dosya işleme adımı ve `abuse-check` türleri yok.
- MCP yazma araçları ve formlar hook'lardan geçmez; yalnızca Data API `POST` / `PATCH`.
- Proje kopyası ve yedek eklentileri taşımaz; yeni projede `qala plugin add` ile yeniden yüklenir.
- Panelden yükleme ve izin onayı yok; yükleme CLI ile operatörün işidir.
- Kum havuzu süreç içidir. Güvenilmeyen, çok kiracılı kurulumlarda eklenti yükleme yetkisi yalnızca
  operatörde kalmalıdır (tasarım Y27: süreç izolasyonu).
