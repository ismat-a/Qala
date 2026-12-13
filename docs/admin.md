# Yönetim paneli

Her projenin tarayıcıdan açılan bir yönetim paneli vardır:

```
https://api.uygulamam.com/p/<proje-id>/admin
```

Panel projenin **gizli anahtarıyla** (`qala_sk_…`) açılır. Anahtar yalnızca o sekmede (`sessionStorage`) tutulur,
sekme kapanınca ya da Çıkış'a basınca silinir. Sayfanın kendisi sır içermez; bütün veri anahtarla API'den gelir.

## Neler var

- **Genel:** kullanıcı ve tablo sayısı, son 7 günün kullanım sayaçları, MCP yazma ve passkey ayarı, webhook'lar
  (açık / kapalı, hata sayısı).
- **Tablolar:** `public` tabloları, tahmini satır sayısı, boyut ve Data API'ye açık olup olmadığı (RLS + FORCE RLS).
  Açık tabloların satırları 50'şer sayfalanarak görülür (gizli anahtar RLS'i atlar).
- **Kullanıcılar:** e-postada arama, sayfalama; kullanıcının verisini JSON olarak indirme ve kullanıcıyı bütün
  verisiyle silme (onay için e-postayı yazmak gerekir).
- **Formlar:** formlar, gelen ve spam kutusu, gönderim silme.

Ayar değiştirme (anahtarlar, webhook ekleme, MCP / passkey açma, yedek) bilerek CLI'da kaldı: panel ele geçmiş bir
gizli anahtarın yapabileceklerini artırmaz, yalnızca var olan API'leri kullanır.

## API

| Uç | Açıklama |
|---|---|
| `GET /p/{id}/v1/admin/overview` | `sk`, Bearer yok → `{project, users, tables, usage, webhooks}` |
| `GET /p/{id}/v1/admin/users?search=&limit=&offset=` | `sk` → `{total, users: [{id, email, created_at}]}` (en çok 200) |

Kullanıcı listesi tenant 0010'daki `SECURITY DEFINER` fonksiyonlarla okunur; `service` rolüne `auth.users`
üzerinde doğrudan yetki verilmez, parola özeti ve token sürümü hiçbir zaman dönmez.

## Güvenlik

- Sayfa sıkı CSP ile gelir (`script-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`), çerçeve içine
  alınamaz, önbelleğe alınmaz, referrer göndermez. Veri sayfaya yalnızca metin olarak yazılır.
- Paneli yalnızca HTTPS üzerinden açın. Ortak bilgisayarda kullandıktan sonra Çıkış'a basın.
- Sunucudaki uzun ömürlü anahtar yerine panel için süreli bir anahtar açın:
  `qala keys create <proje> --secret --expires-days 1`; işiniz bitince `qala keys revoke`.

## Kalan

- Panel için ayrı yönetici hesabı (e-posta + passkey) ve rol tabanlı yetki; şimdilik proje anahtarı.
- Ayar düzenleme, SQL düzenleyici, depolama gezgini, gerçek zamanlı kullanım grafikleri.
