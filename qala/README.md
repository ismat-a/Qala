# Qala

Açık kaynak PostgreSQL backend platformu (Rust). Tasarım: [docs/design.md](docs/design.md).

Durum: ilk kullanılabilir dilim.
- **Auth:** e-posta + parola ile kayıt / giriş (EdDSA access token), dönen refresh token (30 gün), çıkış (`/auth/logout`; çıkıştan önce verilmiş access token'lar da hemen geçersiz olur), e-posta başına giriş sınırı (5 hata / 15 dk). İsteğe bağlı TOTP ikinci adımı (kimlik doğrulayıcı uygulaması, 10 tek kullanımlık kurtarma kodu); kaybedilen faktör `qala auth mfa-reset <id> <kullanıcı>` ile kaldırılır. Passkey (WebAuthn) ile e-postasız giriş, proje başına `qala project passkeys` ile açılır; ayrıntı: [docs/passkey.md](docs/passkey.md).
- **Veri API'si:** RLS altında tek tabloda okuma, ekleme, güncelleme (`PATCH`) ve silme (`DELETE`). Okumada `order=kolon.desc,diğer`, `limit` (en çok 1000) ve `offset`; güncelleme ve silme yalnızca `kolon=eq.değer` filtresi alır ve en az birini ister. `qala db push` ile tablo ve politika.
- **Proje yaşam döngüsü:** kurulum ve silme outbox'tan (`pending_ops`) çalışır: `qala serve` işçiyi çalıştırır (`QALA_ADMIN_URL` verilmişse), başarısız iş geri çekilmeyle yeniden denenir, hakkı biten dead-letter'a düşer. `qala project delete <id>` geri dönüşüm kutusuna taşır (7 gün, API 410), `qala project restore <id>` geri alır, `--now` hemen siler.
- **Sürüm yükseltme:** sürümlü tenant migration'ları (`migrations/tenant`) sunucunun işçisi tarafından geride kalan projelere arka planda uygulanır (proje bu sırada kısa süre `warming`, 503); `qala project upgrade <id>` elle çalıştırır.
- **API anahtarları:** `pk` (yayımlanabilir, istemcide durur; `anon` / `user` rolü) ve `sk` (gizli, yalnızca sunucuda; `service` rolü, RLS'yi atlar). Biçim `qala_<pk|sk>_v1_<proje>_<rastgele>_<crc32>`: sızıntı tarayıcıları tanır, bozuk anahtar veritabanına gitmeden reddedilir. İsteğe bağlı süre sonu, örtüşmeli rotasyon, `last_used_at` (birkaç saniyede bir toplu yazılır), `qala secrets scan` (CI'da da çalışır).
- **Yazmalarda tekrar güvenliği:** `POST` / `PATCH` / `DELETE` isteğine `Idempotency-Key` başlığı verilirse aynı istek 24 saat içinde bir kez işlenir; tekrarı önceki yanıtı `Idempotent-Replay: true` ile döner, aynı anahtarla farklı istek `422`, ilki sürerken `409`. Hata yanıtları saklanmaz.
- **Kullanım ve hız sınırı:** proje başına günlük sayaçlar (`qala usage <id>`), Data API'de proje başına saniyede istek sınırı (`QALA_PROJECT_RPS`, varsayılan 200; aşan `429` + `Retry-After`).
- **Vektör arama:** pgvector ile `vector(n)` kolonlarında en yakın komşu araması (`POST /rest/{tablo}/search`), Data API filtreleri ve RLS ile; `qala project vector <id>` ile açılır. Ayrıntı: [docs/vector.md](docs/vector.md).
- **Eklentiler (WASM):** proje başına yüklenen WebAssembly modülleri: `POST /v1/fn/{ad}` uç noktaları ve Data API yazımından önce satırı değiştiren / reddeden hook'lar; yakıt, bellek ve süre sınırlı kum havuzunda, WASI'siz. `qala plugin add|list|rm|enable|disable`. Ayrıntı: [docs/plugins.md](docs/plugins.md).
- **OAuth ile giriş:** GitHub, Google ya da kendi OIDC sağlayıcınız (Keycloak, Authentik …); authorization code + PKCE, tek kullanımlık `qala_code` ile oturum, doğrulanmamış e-posta ve var olan hesaplara otomatik bağlama reddedilir. `qala auth oauth set|list|rm|enable|disable`. Ayrıntı: [docs/oauth.md](docs/oauth.md).
- **Çok sunuculu çalışma:** aynı meta veritabanına bağlı birden çok `qala serve` yük dengeleyicinin arkasında çalışır; anahtar iptali, çıkış ve proje değişiklikleri `LISTEN` / `NOTIFY` ile tüm düğümlerin önbelleğine ulaşır, giriş deneme sınırı ortaktır, `qala nodes` çalışan düğümleri listeler. Ayrıntı: [docs/cluster.md](docs/cluster.md).
- **Yönetim paneli:** `https://<sunucu>/p/{id}/admin`, projenin gizli anahtarıyla açılır: genel durum, tablolar ve satırları, kullanıcı arama / dışa aktarma / silme, form kutuları. Ayrıntı: [docs/admin.md](docs/admin.md).
- **MCP sunucusu:** `POST /p/{id}/mcp` (durumsuz Streamable HTTP; 2026-07-28, 2025-11-25, 2025-06-18). AI ajanları `list_tables` ve `select_rows` araçlarıyla, `qala://schema/<tablo>` kaynaklarıyla projeyi okur; yetki Data API ile aynı (anahtar + isteğe bağlı Bearer, RLS). Yazma araçları (`insert_rows`, `update_rows`, `delete_rows`) proje başına `qala project mcp-writes <id> on` ile açılır; her yazma önce önizleme ve tek kullanımlık onay kimliği döner, onaylanan yazma denetim kaydına girer. Ayrıntı: [docs/mcp.md](docs/mcp.md).
- **TypeScript SDK:** `sdk/js` (`@qala/client`, bağımlılıksız): auth (token'ı kendiliğinden yeniler), Data API sorgu kurucusu, Storage. Bkz. [sdk/js/README.md](sdk/js/README.md).
- **Realtime:** `GET /p/{id}/v1/realtime/{tablo}` (Server-Sent Events). Tabloya `qala.capture_change()` tetikleyicisi bağlanır; olaylar dinleyicinin rolüyle, RLS altında okunur. Kopan istemci `Last-Event-ID` ile kaldığı yerden devam eder.
- **Storage:** bucket'larda dosya yükleme / indirme / listeleme / silme (`/p/{id}/v1/storage/...`), yerel diskte (`QALA_STORAGE_DIR`). Erişim `storage.objects` üzerindeki RLS politikalarıyla; `--public` bucket herkesçe okunur. Bucket açmak: `qala storage bucket <id> <ad> [--public] [--max-bytes N]`. İsteğe bağlı virüs taraması (ClamAV, `QALA_CLAMAV`): [docs/scan.md](docs/scan.md).
- **Webhook'lar:** `user.created`, `user.deleted`, `storage.object.created`, `storage.object.deleted` ve sahibin SQL'den `SELECT qala.emit('app.siparis.odendi', '{...}')` ile yazdığı `app.*` olayları işle aynı transaction'da proje veritabanına yazılır (iş geri alınırsa olay da yok), sonra projenin uç noktalarına [Standard Webhooks](https://www.standardwebhooks.com/) biçiminde, imzalı (`webhook-id`, `webhook-timestamp`, `webhook-signature`) gider. En az bir kez teslim, 8 denemeye kadar artan beklemeyle; 20 ardışık hatada uç nokta askıya alınır. Yalnızca https ve genel internet adresleri (SSRF koruması). `qala webhooks create <id> <url> [--events ...]`, `list`, `deliveries`, `replay`, `test`, `enable`, `delete`.
- **Kişisel veri (KVKK / GDPR):** kullanıcı kendi verisini JSON olarak alır (`POST /auth/user/export`, günde bir kez) ve hesabını siler (`POST /auth/user/forget`, parola ve açıksa TOTP ister). Gizli anahtarla sunucu aynısını bir kullanıcı için yapar (`GET /auth/admin/users/{id}/export`, `DELETE /auth/admin/users/{id}`). Kullanıcının verisi: `auth.users (id)`'ye yabancı anahtarla bağlı ya da yorumu `qala:user` olan kolonlardaki satırlar ve sahibi olduğu Storage dosyaları. Silme tek parçadır. Ayrıntı: [docs/privacy.md](docs/privacy.md).
- **Proje kopyası:** `qala project branch <id> <slug> [--anonymize]` şemayı (`db push` geçmişi), kullanıcıları ve `public` tablolarını yeni bir projeye kopyalar; `--anonymize` e-posta, ad, telefon, adres, IP gibi kolonları tohumlu ve tutarlı biçimde maskeler. Ayrıntı: [docs/branch.md](docs/branch.md).
- **Herkese açık formlar:** iletişim formu gibi oturumsuz yazma noktaları; tanım gizli anahtarla, gönderim yayımlanabilir anahtarla. Tek kullanımlık görev + SHA-256 iş ispatı (ALTCHA biçimi), bal küpü, hız ve içerik kontrolleri; şüpheli gönderim silinmez, spam kutusuna düşer. Bildirim `form.submitted` web kancasıyla. SDK `qala.forms.submit(...)`. Ayrıntı: [docs/forms.md](docs/forms.md).
- **Yedek ve geri yükleme:** `qala backup create|restore|drill` projeyi tek anlık görüntüden (şema, kullanıcılar, Storage dosyaları, formlar, `public` tabloları) yedekler, yeni projeye tek işlemde ve özet doğrulamasıyla geri yükler; `drill` geri yükleme süresini ölçer. Ayrıntı: [docs/backup.md](docs/backup.md).
- **Sınırlar ve ayarlar:** parola / token uçlarında IP başına proje başına dakikada 30 istek; `qala project cors <id> <origins>` ile proje başına CORS listesi.
- **Henüz yok:** keyset sayfalama (şimdilik `offset`), TLS (ters vekille: [docs/deploy.md](docs/deploy.md)).

Docker olmadan çalıştırma: [docs/deploy.md](docs/deploy.md). Örnek site: [examples/notes](examples/notes/README.md). Plan: [docs/plan-faz0.md](docs/plan-faz0.md).

```powershell
$env:QALA_META_URL   = "postgres://...@localhost:5432/qala_meta"   # meta veritabanı (önceden oluşturulmuş)
$env:QALA_ADMIN_URL  = "postgres://qala_mgmt:...@localhost:5432/postgres"  # yönetim rolü: superuser değil; CREATEROLE CREATEDB BYPASSRLS + pg_signal_backend
$env:QALA_MASTER_KEY = "<32 baytın base64'ü>"                         # kaybı = proje sırlarının kaybı; prodüksiyonda QALA_MASTER_KEY_FILE
qala doctor                         # eksik ortam değişkeni, rol yetkisi, migration varsa söyler
qala migrate
qala project create demo-app        # "proje 1: provision tamam"
qala project list                   # durum, geri dönüşüm kutusundakilerin kalan süresi
qala jobs list                      # kurulum / silme kuyruğu, dead-letter (`qala jobs retry <id>`)
qala db push 1 schema.sql          # tablo + RLS politikaları, p_1_owner olarak
qala keys create 1                 # qala_pk_v1_1_... (bir kez gösterilir)
qala keys create 1 --secret --expires-days 90   # qala_sk_v1_1_...: yalnızca sunucuda
qala keys list 1                   # tür, durum, son kullanım, bitiş (değerler gösterilmez)
qala keys rotate qala_sk_v1_1_... --overlap-hours 2   # yeni anahtar; eskisi 2 saat daha geçerli
qala keys revoke qala_pk_v1_1_...  # veya --id <kimlik>; çalışan sunucu en geç 60 sn içinde reddeder
qala secrets scan .                # dosyalarda anahtar arar; sk bulursa çıkış kodu 1
qala usage 1                       # son 30 günün istek sayıları
qala serve                         # 127.0.0.1:8080
qala master-key status             # hangi ana anahtar sürümü kaç sırrı sarıyor (rotasyon: docs/deploy.md)
```

| Uç | Gövde / başlık |
| --- | --- |
| `POST /p/{id}/v1/auth/signup` | `apikey`; `{"email", "password"}` (en az 15 karakter, yaygın / tahmin edilebilir parola ve e-postanın kendisi reddedilir) → `201 {access_token, refresh_token, session_id, expires_in, user}` |
| `POST /p/{id}/v1/auth/token?grant_type=password` | `apikey`; `{"email", "password"}` → `200 {access_token, ...}` |
| `POST /p/{id}/v1/auth/token?grant_type=refresh_token` | `apikey`; `{"refresh_token"}` → yeni çift. Kullanılmış token 30 sn içinde tekrar gelirse (yanıt kaybolmuş) yeni çift; sonra gelirse tüm oturumlar kapanır |
| `GET /p/{id}/v1/auth/sessions` | `apikey`, Bearer → açık oturumlar `[{id, started_at, last_refreshed_at, expires_at}]` |
| `DELETE /p/{id}/v1/auth/sessions/{oturum}` | `apikey`, Bearer → `204`; o oturum artık yenilenemez (access token'ı en çok 15 dk yaşar) |
| `GET /p/{id}/.well-known/jwks.json` | Kimliksiz; access token'ı harici servislerde doğrulamak için Ed25519 açık anahtar |
| `GET /p/{id}/v1/auth/user` | `apikey`, `Authorization: Bearer <token>` → `{id, email}` |
| `POST /p/{id}/v1/auth/mfa/totp` | Bearer → 201 `{secret, uri}` (`otpauth://`, QR kod); onaya kadar girişi etkilemez |
| `POST /p/{id}/v1/auth/mfa/totp/confirm` | Bearer, `{code}` → `{recovery_codes}` (yalnızca bu yanıtta) |
| `GET /p/{id}/v1/auth/mfa` · `DELETE /p/{id}/v1/auth/mfa/totp` | Durum `{totp, recovery_codes_left}` · kapatma `{code}` (TOTP ya da kurtarma kodu) → 204 |
| `POST /p/{id}/v1/auth/passkeys/login/options` · `.../passkeys/login` | Passkey girişi: seçenekler → `navigator.credentials.get()` → oturum. Kayıt `.../passkeys/register/options` · `.../passkeys/register` (Bearer); [docs/passkey.md](docs/passkey.md) |
| `POST /p/{id}/v1/auth/token?grant_type=mfa` | TOTP açıkken parola girişi `{mfa_required, mfa_token, expires_in}` döner; `{mfa_token, code}` → oturum. Token 5 dk, 5 deneme, tek kullanımlık |
| `PUT /p/{id}/v1/auth/user` | `apikey`, Bearer; `{"current_password", "password"}` → yeni oturum; diğer oturumlar kapanır |
| `GET /p/{id}/v1/rest/{tablo}?kolon=eq.değer&order=kolon.desc&limit=n` | `apikey`; Bearer varsa `user` rolü, yoksa `sk` anahtarı `service` (RLS atlanır), `pk` anahtarı `anon` → JSON dizi. Filtreler: `eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `is.null`, `not.is.null`. Sayfalama: keyset (`order=id&id=gt.<son id>`) veya `offset` |
| `POST /p/{id}/v1/rest/{tablo}` | `apikey`, Bearer; JSON nesne → `201` eklenen satır. İsteğe bağlı `Idempotency-Key` |
| `POST /p/{id}/v1/rest/{tablo}/search` | `apikey`; `{column, vector, k?, metric?, filter?, max_distance?}` → en yakın satırlar, `_distance` ile ([docs/vector.md](docs/vector.md)) |
| `POST /p/{id}/v1/fn/{ad}` | `apikey`, isteğe bağlı Bearer; JSON gövde → eklentinin yanıtı ([docs/plugins.md](docs/plugins.md)) |
| `GET /p/{id}/v1/realtime/{tablo}?after=n` | `apikey`, Bearer isteğe bağlı → `text/event-stream`; olay `id`, `event: insert/update/delete`, `data: {"pk", "record"}`. `record` satırın şimdiki hâli (görünmüyorsa olay gelmez); silme olayı yalnızca `sk` anahtarına. Tek kolonlu birincil anahtar ister; akış 5 dk sonra kapanır, istemci yeniden bağlanır |
| `PUT /p/{id}/v1/storage/{bucket}/{ad}` | `apikey`, Bearer isteğe bağlı; gövde dosyanın kendisi, `Content-Type` saklanır → `201` kayıt. Aynı ad `409`, sınırı aşan `413`, RLS reddi `403` |
| `GET /p/{id}/v1/storage/{bucket}/{ad}` | Dosya; `nosniff`, `sandbox` CSP, HTML / SVG / JS `attachment` olarak. Görünmeyen nesne `404` |
| `DELETE /p/{id}/v1/storage/{bucket}/{ad}` | `204`; dosya diskten de silinir |
| `GET /p/{id}/v1/storage/{bucket}?prefix=&limit=&offset=` | Görünen nesneler `[{id, name, owner, size, content_type, created_at}]`, ada göre |
| `POST /p/{id}/mcp` | `apikey`, Bearer isteğe bağlı; JSON-RPC 2.0 (MCP). Tarayıcıdan (`Origin`) gelen istek `403` |

API yalnızca `public` şemasındaki `ENABLE` + `FORCE ROW LEVEL SECURITY` tabloları açar; erişimi grant'ler ve politikalar belirler. `qala.exposed_tables`'a en az bir tablo yazılırsa yalnızca listedekiler açılır. Her yanıt `x-request-id` başlığı taşır; hata gövdesindeki `request_id` ve log satırı aynı değerdir.

## Yapı

| Yol | Görev |
| --- | --- |
| `crates/qala-types` | Newtype'lar, `Ident`, `RoleName`, `VerifiedClaims`, `ApiError`; IO yok |
| `crates/qala-db` | Meta DB, zarf şifreleme, `TenantPool`, bütçe, `ScopedTx`, `PoolRegistry`, açık tablolar, REST sorguları |
| `crates/qala-tenant` | Rol ve veritabanı provisioning / silme; proje içi `auth` şeması |
| `crates/qala-jobs` | Outbox işçisi (`SKIP LOCKED`, kira, dead-letter) ve tek liderli uzlaştırıcı |
| `crates/qala-auth` | Argon2id parola, EdDSA JWT (ring), `pk` / `sk` API anahtarları ve tarayıcı, kayıt / giriş |
| `crates/qala-webhooks` | Webhook imzası, SSRF korumalı https istemcisi, teslim işçisi |
| `crates/qala-server` | axum router: `/health`, `/ready`, auth uçları |
| `crates/qala-cli` | `qala` binary'si |
| `tests/` (`qala-it`) | PostgreSQL 19 entegrasyon testleri |
| `migrations/meta`, `migrations/tenant` | Meta ve tenant SQL migration'ları |
| `deploy/`, `scripts/` | Docker geliştirme ortamı, `cargo.ps1` |
| `docs/` | Tasarım (`design.md`, tek kaynak) ve faz planı |
| `examples/` | Örnek siteler (`notes`: tek HTML dosyası) |

Bağımlılık yönü: `qala-types` ← `qala-db` ← modüller ← `qala-server` ← `qala-cli`.
Tasarımdaki diğer crate'ler (`qala-query`, `qala-settings`, `qala-doctor` …)
ilk kodlarıyla birlikte eklenir; boş iskelet tutulmaz.

## Docker ile derleme (Windows'a Rust kurmadan)

```powershell
docker build -t qala-dev -f deploy/dev.Dockerfile deploy
./scripts/cargo.ps1 check --workspace
./scripts/cargo.ps1 lint          # clippy -D warnings (.cargo/config.toml)
./scripts/cargo.ps1 deny check
```

Veritabanı testleri:

```powershell
docker compose -f deploy/compose.yaml up -d --wait db
$env:DATABASE_URL = "postgres://postgres:qala@host.docker.internal:55432/postgres"
./scripts/cargo.ps1 test --workspace
docker compose -f deploy/compose.yaml down -v
```

Önbellek volume'ları: `qala-cargo-registry`, `qala-cargo-git`, `qala-target`.
