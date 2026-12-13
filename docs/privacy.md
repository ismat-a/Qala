# Kişisel veri hakları (KVKK / GDPR)

Qala, son kullanıcının iki hakkını hazır uçlarla karşılar: verisinin bir kopyasını alma (KVKK md. 11,
GDPR md. 15 ve 20) ve silinme (KVKK md. 7 ve 11, GDPR md. 17).

## Kullanıcının verisi nedir

Proje veritabanında şu kolonlardan birinde kullanıcının kimliği duran satırlar:

- `auth.users (id)`'ye tek kolonlu yabancı anahtarı olan kolonlar:
  `owner uuid NOT NULL REFERENCES auth.users (id)`
- Yabancı anahtar istemediğiniz uuid kolonlar için yorum: `COMMENT ON COLUMN notlar.sahip IS 'qala:user'`

Bunlara ek olarak `storage.objects` içinde sahibi (`owner`) kullanıcı olan nesneler ve meta veritabanındaki
oturumları ile ikinci adım (TOTP) kaydı.

Bu kolonlara bağlanmayan veri (ör. serbest metinde geçen e-posta adresi) bulunamaz; tasarımınızı buna göre
yapın.

## Uçlar

| Uç | Kim | Ne yapar |
|---|---|---|
| `POST /p/{id}/v1/auth/user/export` | Kullanıcı (Bearer) | Verisini JSON olarak döner. Kullanıcı başına günde bir kez (`429`). |
| `POST /p/{id}/v1/auth/user/forget` | Kullanıcı (Bearer) | Gövde `{"password", "code"?}`. TOTP açıksa kod (ya da kurtarma kodu) zorunlu. |
| `GET /p/{id}/v1/auth/admin/users/{user}/export` | Gizli (`sk`) anahtar, Bearer'sız | Bir kullanıcının verisi; sınır yok. |
| `DELETE /p/{id}/v1/auth/admin/users/{user}` | Gizli (`sk`) anahtar, Bearer'sız | Bir kullanıcıyı siler. Yoksa `404`. |

SDK: `client.auth.exportMyData()`, `client.auth.deleteAccount(parola, kod?)`.

## Silme nasıl çalışır

1. Proje veritabanında tek transaction: kullanıcıya bağlı her satır silinir (birbirine bağlı tablolarda çocuk
   önce, birkaç turda), sonra Storage nesne kayıtları, sonra `auth.users` kaydı. `user.deleted` olayı aynı
   transaction'da yazılır (webhook olarak gider).
2. Bir satır silinemiyorsa (ör. başka bir kullanıcının satırı bu kullanıcının satırına `ON DELETE` kuralı
   olmadan bağlı, ya da FORCE RLS politikası sahibin silmesine izin vermiyor) hiçbir şey silinmez ve uç
   `409` döner. Böyle bağları `ON DELETE CASCADE` ya da `ON DELETE SET NULL` ile kurun.
3. Ardından meta veritabanından oturumlar ve TOTP kaydı silinir; geriye yalnızca kullanıcı kimliği ve zamanıyla
   bir `forget` kaydı kalır (isteğin yerine getirildiğinin kanıtı, içerik yok).
4. Silinen nesnelerin dosyaları diskten kaldırılır.

Kullanıcının daha önce aldığı access token'lar bir sonraki doğrulamada reddedilir.

## Sınırlar

- **Yedekler:** silinen satırlar, yedek saklama süresi dolana kadar yedeklerde kalır. Kripto-imha (kullanıcıya
  özel anahtarla şifreli kolonlar; anahtar silinince yedekteki kopya da okunamaz) henüz yok.
- **Büyük veri:** dışa aktarma tek yanıt olarak döner. Çok büyük kullanıcı verisi için asenkron iş ve imzalı
  bağlantı sonraki sürümde.
