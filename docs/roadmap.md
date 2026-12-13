# Qala — Faz 0 planı

Durum: 2026-11-30. `[x]` tamamlandı, `[~]` kısmen / plandan farklı yapıldı, `[ ]` yapılmadı.

## Bağlam

Tasarım tamamlandı ([design.md](design.md)). Bu plan yalnızca **yapıyı** kurar: derlenen boş crate'ler, doğru bağımlılık yönü, sürüm sabitlemeleri, Docker'da derleme/test ortamı ve CI. Gerçek kod sonraki adımlardır (aşağıda "Sonraki adımlar").

Kararlar: derleme **Docker'da** (makinede Rust/MSVC yok), **yalnızca Faz 0 crate'leri**, kök **`C:\0ismat\Project\Advanced_Db\qala`**.

## Yapı

```
qala/
├── Cargo.toml              # [workspace] resolver 3, edition 2024, [workspace.dependencies], lints
├── rust-toolchain.toml     # 1.100.0 + clippy, rustfmt
├── deny.toml               # lisans izin listesi; wasmtime <48.0.7 ve rmcp <2.1.0 ban; aws-lc-rs ban
├── .gitignore  .gitattributes (eol=lf)  rustfmt.toml  README.md  LICENSE (Apache-2.0)
├── crates/
│   ├── qala-types/         # bağımlılık: yok
│   ├── qala-query/         # → types          (+ fuzz/ dizini, workspace dışı)
│   ├── qala-db/            # → types, query   (sqlx)
│   ├── qala-settings/      # → types, db
│   ├── qala-tenant/        # → types, db
│   ├── qala-jobs/          # → types, db
│   ├── qala-doctor/        # → types, db
│   ├── qala-server/        # → yukarıdakiler (axum 0.8)
│   └── qala-cli/           # → server (clap); binary adı `qala`
├── migrations/meta/  migrations/tenant/
├── tests/                  # PG 19 entegrasyon testleri (qala-it)
├── deploy/                 # dev.Dockerfile, compose.yaml
├── scripts/cargo.ps1       # docker run sarmalayıcı
├── .github/workflows/ci.yml
└── docs/design.md
```

## Adımlar

- [x] **1. Klasör + git:** `qala/`, `git init -b main`, `.gitignore`, `.gitattributes`.
- [x] **2. Docker geliştirme ortamı:** `deploy/dev.Dockerfile` (rust:1-bookworm, cargo-deny 0.22.2, musl target), `scripts/cargo.ps1`, `rust-toolchain.toml` = 1.100.0.
  - Ek: PowerShell `--`'yi yuttuğu için `.cargo/config.toml`'da `cargo lint` takma adı.
- [~] **3. Workspace `Cargo.toml`:** edition 2024, resolver 3, lints (`unsafe_code = "forbid"`, clippy `all`).
  - sqlx 0.9.1 (`runtime-tokio, tls-rustls-ring-webpki, postgres, migrate, macros, json, uuid`); sqlx 0.9 nedeniyle `rust-version` 1.94.
  - Plandan farkı: cargo kullanılmayan bağımlılıkları uyardığı için yalnızca kullanılanlar eklendi. `tower-http 0.6`, `garde 0.23`, `figment`, `jsonwebtoken 10`, uuid `v7` sürüm notu olarak `Cargo.toml`'da yorum satırında; `zeroize` doğrudan eklenmedi (secrecy üzerinden).
- [x] **4. Crate'ler:** dokuz crate, izinli iç bağımlılıklar, modül iskeletleri. `qala-server`: `/health`, `/ready`. `qala-cli`: `serve` çalışır; `migrate`, `project`, `doctor` "henüz yazılmadı" hatası döner.
- [x] **5. Test altyapısı:** `tests/` crate'i, `DATABASE_URL` yoksa atlar; PG 19 sürüm testi; `compose.yaml` PG 19'u `127.0.0.1:55432`'de açar.
- [x] **6. Kalite kapıları:** `deny.toml`, `ci.yml` (fmt, clippy `-D warnings`, PG 19 servisli test, cargo-deny, aws-lc-rs ağaç kontrolü).
- [x] **7. Docs:** `docs/design.md` kopyası, `README.md`.
- [x] **8. İlk commit:** `0e6d7b2` "Faz 0 proje iskeleti".

## Doğrulama

- [x] `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -D warnings` (`cargo lint`)
- [x] `cargo deny check` geçer; `cargo tree -i aws-lc-rs` ağaçta bulamaz
- [x] Bağımlılık yönü: `qala-query` ağacında `sqlx` / `qala-db` yok; `qala-types` başka qala crate'ine bağlı değil
- [x] PG 19 ile `cargo test --workspace` geçer (son durumda 45 test)
- [x] `qala serve` + `/health` ve `/ready` → 200 (konteyner içinde curl ile)
- [x] Test konteyneri kapatılır (`docker compose down -v`); önbellek volume'ları kalır
- [ ] GitHub Actions'ın gerçekten çalışması (uzak depo yok)
- [ ] musl statik release binary

## Plan sonrası tamamlananlar

- [x] **qala-types** — `cf3d375`: `ProjectId` ve UUID kimlikleri, `Ident`, `RoleName` / `ProjectRoles` / `AdminRoles`, `TokenHash`, `VerifiedClaims`, `ApiError` + SQLSTATE eşlemesi. Kısıtlı kurucular kaynak taramasıyla denetlenir.
- [x] **qala-db çekirdeği** — `cf3d375`: `Budget`, `Ctx<Anon|Authed|Service>`, `TenantPool` (transaction başına rol/claim/timeout, bağlantı hijyeni), `ScopedTx`.
- [x] **Meta DB ve havuz kaydı** — `a8987a3`: `migrations/meta/0001_projects.sql`, zarf şifreleme (ring AES-256-GCM), `MetaDb`, `PoolRegistry` (tembel açılış, `evict`, `evict_idle`).
- [x] **qala-tenant provisioning** — `8e4cda0`: `Provisioner::provision` / `deprovision`, SCRAM doğrulayıcısı, superuser olmayan yönetim rolüyle testler.
  - Sapmalar: `p_<id>_sql` şimdilik `NOLOGIN`; durum `provisioning` → `active` (warming yok).
- [x] **Denetim düzeltmeleri** (2026-12-08, [audit-report.md](audit-report.md)): `auth.uid()` boş claim'de NULL döner (anon/service);
  provisioning son durum geçişini denetler; açık havuz tavanı (`RegistryConfig::max_pools`); yalnızca testin
  kullandığı meta API'leri test desteğine taşındı; boş iskelet crate'ler (`qala-query`, `-settings`, `-jobs`,
  `-doctor`) ve boş modüller kaldırıldı — kodu yazılırken yeniden eklenir; kökteki çift tasarım dokümanı silindi.

- [x] **Faz 1, en küçük auth dilimi** (2026-12-09): `qala-auth` crate'i, `migrations/meta/0002_auth.sql`
  (`api_keys`, `signing_keys`), proje içi `auth.users` + `auth.create_user` / `auth.login_lookup`
  (`SECURITY DEFINER`, yalnızca `anon`'a açık; `user` rolü RLS ile yalnızca kendi satırını, parola özeti hariç görür).
  Argon2id + semafor, NFC + 15–128 karakter; EdDSA JWT ring ile (D3 sapması, design.md); `qala_pk_` anahtarı;
  `qala keys create`, `qala serve` gerçek durumla; `evict_idle` her 60 sn. Uçtan uca test: `tests/src/auth.rs`.
  - Bilinen açık: `auth` şeması `provision` ile kurulur; bundan önce kurulmuş aktif projelere ulaşmaz (tenant migration runner).

- [x] **En küçük veri API'si** (2026-12-09): `qala_db::schema_cache` (fail-closed: `public` + `ENABLE` + `FORCE` RLS,
  önbelleksiz katalog sorgusu), `qala_db::rest` (`eq` filtreli `GET`, tek satır `POST`; değerler `json_populate_record`
  ile, kolonlar `Ident`), `Provisioner::run_user_sql` / `qala db push` (geçici `LOGIN` migrator + `SET ROLE owner`,
  `qala_meta` advisory lock), herkese açık CORS, `examples/notes`. Test: `tests/src/rest.rs` (iki kullanıcı RLS,
  WITH CHECK, anon 403, açık olmayan tablo 404, `RESET ROLE` kaçışı).

## Sonraki adımlar

- [x] `qala project upgrade <id>`: etkin projede `init_database`'i yeniden çalıştırır (sürümlü tenant migration'ları gelene kadar)
- [x] `qala doctor`: ortam değişkenleri, bağlantılar, meta migration'ları, yönetim rolü yetkileri, CORS ayarı
- [x] Auth tamamlama (2026-12-13): refresh tolerans penceresi (30 sn, `with_refresh_grace` en çok 60 sn; pencere içindeki
  tekrar aynı oturumda yeni çift alır, önceki halef silinir), `tv` önbelleği 15 sn TTL (başka kopyadaki çıkış en geç 15 sn
  sonra etkili), parola kara listesi (`blocklist.rs`: tekrar, dizi, klavye yürüyüşü, gömülü yaygın kelimeler, e-posta / "qala"),
  JWKS (`GET /p/{id}/.well-known/jwks.json`), oturumlar (`GET auth/sessions`, `DELETE auth/sessions/{id}`; meta 0008
  `family_id`). Test: `tests/src/auth.rs`. Kalan: 100 bin kayıtlık kara liste dosyası ve proje ekleri (ayar modülü)
- [x] Veri API'si devamı (2026-12-13): `neq / gt / gte / lt / lte / is.null / not.is.null` filtreleri ve keyset sayfalama
  (her filtre kendi `json_populate_record` kaydında, ifade sabit olduğu için indeksle eşleşir), `qala.exposed_tables`
  izin listesi (boşsa eski kural), istek kimliği katmanı (`x-request-id`, hata gövdesi, log span'ı, `application_name`).
  Kalan: şema önbelleği (event trigger + sayaç; şimdilik istek başına iki katalog sorgusu)
- [x] Prodüksiyon denetimleri: CORS listesi zorunlu; ağ üzerindeki meta / yönetim bağlantısı `sslmode=verify-full` olmadan
  `qala serve` başlamaz (loopback ve Unix soketi muaf); ana anahtar ortam değişkenindeyse uyarı. `qala doctor` aynısını gösterir.
  HTTPS vekilde sonlanır; SMTP denetimi e-posta gelince
- [x] Parola değiştirme (`PUT auth/user`, `tv` artar) ve IP bazlı rate limit (parola / token uçları)
- [x] `evict_idle`'ı düzenli çağıran görev (`qala serve`, 60 sn)
- [x] Ana anahtar halkası (2026-12-13): `MasterKeys` (en yüksek sürüm etkin, eskiler yalnızca çözer), `QALA_MASTER_KEY_FILE`
  (`<sürüm> <base64>` satırları) veya `QALA_MASTER_KEY` + `QALA_MASTER_KEY_ID`; `qala master-key status / generate / rotate`
  (DEK'i partiler halinde yeniden sarar, sırlar değişmez); `qala doctor` yüklü olmayan sürümü yakalar.
  Test: `tests/src/master_key.rs`. Kalan: KMS / donanım anahtarı (gerekirse)
- [x] `qala migrate` (`QALA_META_URL`), `qala project create <slug>`, `qala project provision <id>`
  (`QALA_ADMIN_URL`, `QALA_MASTER_KEY`); yerel PG 19'da superuser olmayan yönetim rolüyle elle denendi
- [x] Outbox işçisi (2026-12-13): `qala-jobs`, `pending_ops` (kira + `attempts` sahiplik kanıtı, 2^n sn geri
  çekilme, dead-letter), proje kaydı ile kurulum işi tek transaction'da; uzlaştırıcı `pg_try_advisory_lock` lideriyle
  süresi dolan geri dönüşüm kutusunu silmeye devreder, işi kaybolmuş yarım projeleri kuyruğa döndürür.
  Y2 geri dönüşüm kutusu: `soft_deleted` (410), `qala project delete/restore/list`, `qala jobs list/retry/run`;
  çalışan sunucular etkin olmayan projelerin havuzunu 60 sn içinde kapatır. Test: `tests/src/jobs.rs`
- [x] Tenant migration runner (2026-12-13): `migrations/tenant/NNNN_*.sql` (yer tutuculu rol adları), sürümler
  `qala.schema_migrations`'ta, meta `schema_version`; her sürüm kendi transaction'ında `SET LOCAL ROLE p_<id>_system`,
  `lock_timeout` 5 sn + 3 tekrar, `qala_meta` advisory kilidi; proje bu sırada `warming`. Uzlaştırıcı geride kalan
  projelere `migrate` işi ekler; kurulum son sürümü uygular. İlk sürüm: `qala.exposed_tables`. Test: `tests/src/jobs.rs`
- [x] API anahtarı yaşam döngüsü (2026-12-13, Y13 / Y14): `sk` gizli anahtar (`service` rolü, BYPASSRLS; Bearer varsa
  kullanıcı rolü kazanır), yeni biçim `qala_<pk|sk>_v1_<proje>_<base62 24 bayt>_<crc32>` (eski `qala_pk_<id>_…` hâlâ geçer),
  meta 0009 (`expires_at`, `last_used_at`), süre sonu önbellekte de uygulanır, `keys rotate` (en çok 24 saat örtüşme),
  `keys list`, `keys revoke --id`, `last_used_at` bellekte toplanıp 5 sn'de bir topluca yazılır, `qala secrets scan`
  (CI adımı). Tenant migration 2: `service` rolüne `public`'te varsayılan DML yetkisi. Test: `tests/src/keys.rs`.
  Kalan: anahtar başına kapsam (yalnızca belirli tablolar), konsoldan yönetim
- [x] Kullanım ve tekrar güvenliği (2026-12-13, Y15 / Y16): meta 0010 `usage_daily` (gün / metrik sayaçları bellekte
  toplanır, 5 sn'de bir eklenir, kapanışta da yazılır; `qala usage`), proje başına token bucket (`QALA_PROJECT_RPS`,
  `429` + `Retry-After`, ayrıca `rate_limited` sayacı), `Idempotency-Key` (meta `idempotency_keys`: proje + kullanıcı
  veya anahtar + anahtar; parmak izi yöntem + yol + sorgu + gövde SHA-256; tekrar `Idempotent-Replay`, farklı istek 422,
  süren 409, 60 sn kira, 24 saat sonra süpürülür, hatalar saklanmaz). Data API çağıranı tek yerde (`Caller`).
  Test: `tests/src/usage.rs`. Kalan: çok kopyada paylaşılan hız sınırı (şimdilik süreç başına), plan / kota
- [x] MCP sunucusu, ilk dilim (2026-12-13, Faz 4 / Y17): `POST /p/{id}/mcp` durumsuz Streamable HTTP (oturum kimliği
  yok, iki kopya arkasında yapışkan oturumsuz çalışır), sürüm pazarlığı (2026-07-28, 2025-11-25, 2025-06-18),
  `list_tables` / `select_rows` (`readOnlyHint`, en çok 100 satır, satırlar "veri" uyarısıyla), `qala://schema/<tablo>`
  kaynakları; yalnızca bu kimliğin yetkisi olan tablolar görünür. `Origin` başlıklı istek 403 (DNS rebinding).
  Test: `tests/src/mcp.rs`. Kalan: RFC 9728 metadata ve OAuth, prompt şablonları
- [x] TypeScript SDK, ilk dilim (2026-12-13, Faz 4): `sdk/js` bağımlılıksız, Node 22.18+ tür silmeyle derlemesiz;
  auth (giriş / kayıt / çıkış, bitişten 30 sn önce ve 401'de tek seferlik yenileme, eşzamanlı tek yenileme), Data API
  sorgu kurucusu (filtreler, sıra, sayfalama, `Idempotency-Key`, filtresiz `delete` engeli), Storage, `QalaError`.
  CI: `node --test` + `tsc`. Kalan: npm yayını, realtime, MCP yardımcıları, uçtan uca testler gerçek sunucuyla
- [x] Realtime, ilk dilim (2026-12-13, Faz 5 / Y21): tenant 0004 `qala.changes` (tablo, işlem, birincil anahtar;
  her 1000 kayıtta son 100 000'den eskisi silinir) ve sahibin bağladığı `qala.capture_change()` tetikleyicisi.
  `GET /p/{id}/v1/realtime/{tablo}` SSE: satır yayında dinleyicinin rolüyle okunur (RLS), şimdiki hâli gider;
  silme olayı yalnızca `service`'e. `Last-Event-ID` / `?after=` ile devam (Y21). SDK: `qala.realtime.subscribe`.
  Test: `tests/src/realtime.rs`. Kalan: NOTIFY ile yayma (şimdilik dinleyici başına saniyede bir sorgu), WebSocket,
  kanal / broadcast / presence ve kanal yetkilendirmesi (Y25), silme olayları için RLS'li eski satır
- [x] Storage, ilk dilim (2026-12-13, Faz 5): tenant 0003 `storage.buckets` / `storage.objects` (proje sahibinin,
  FORCE RLS; hazır kural yalnızca herkese açık bucket'ı okutur), `PUT / GET / DELETE /p/{id}/v1/storage/{bucket}/{ad}`
  ve listeleme. Dosya yerel diskte (`QALA_STORAGE_DIR`), ad diske yazılmaz (nesne id'si); yükleme geçici dosyaya akar
  (sınır + sha256), kayıt çağıranın rolüyle eklenir, dosya taşınır, commit. İndirmede `nosniff`, `sandbox` CSP, betik
  türleri `attachment`. `qala storage bucket`. Test: `tests/src/storage.rs`. Kalan: S3 uyumlu depo, imzalı URL,
  yetim dosya temizliği (çökme arası, proje silinince dosyalar), büyük dosya için parçalı yükleme, görsel dönüştürme
- [x] Webhook'lar, ilk dilim (2026-12-13, Faz 6 / Y29): meta 0011 `webhooks` (sır zarf şifreli, ana anahtar
  rotasyonu kapsar) ve `webhook_deliveries` kuyruğu (`SKIP LOCKED` + kira, 8 deneme 5 sn → 3 sa geri çekilme, 20 ardışık
  hatada devre kesici, aynı kimlikle tekrar oynatma, 14 gün saklama). `qala-webhooks`: Standard Webhooks imzası
  (belirtim örneğiyle test), yalnızca https, çözülen ve verilen adres genel değilse bağlanmaz, yönlendirme yok, 10 sn.
  Olaylar: `user.created`, `storage.object.created/deleted`, `webhook.test`. `qala webhooks ...`.
  Test: `tests/src/webhooks.rs`. Kalan: tablo değişikliği olayları (realtime günlüğünden), HTTP yönetim API'si,
  proje başına teslim kotası
- [x] Olay kuyruğu (2026-12-13, Faz 6): tenant 0005 `qala.events`. Olaylar işle aynı transaction'da tetikleyiciyle
  yazılır (`auth.users` INSERT, `storage.objects` INSERT / DELETE); iş geri alınırsa olay da yok. Sahip kendi olayını
  `qala.emit('app.<ad>', data)` ile yazar (hazır adlar reddedilir). Taşıyıcı commit'ten hemen sonra ve 5 sn'de bir
  web kancası olan projeleri tarar: `events_take` → meta `webhook_deliveries` (teslim kimliği olay + uç noktadan
  türetilir, tekrar taşıma çift teslim açmaz) → `events_ack`. Taşınmayan olaylar 7 gün sonra silinir.
- [x] TOTP ikinci adımı (2026-12-13, Faz 6): meta 0012 `mfa_totp` (sır zarf şifreli, ana anahtar rotasyonu kapsar;
  `last_step` ile aynı kod ikinci kez geçmez), `mfa_recovery_codes` (10 kod, yalnızca özet, tek kullanımlık),
  `mfa_challenges` (parolası doğru giriş: 5 dk, 5 deneme, tek kullanımlık; arada çıkış / parola değişikliği olduysa
  geçmez). RFC 6238 (HMAC-SHA1, 6 hane, 30 sn, ±1 adım), kullanıcı başına 5 hata / 15 dk. Uçlar `auth/mfa`,
  `auth/mfa/totp`, `auth/mfa/totp/confirm`, `token?grant_type=mfa`; SDK `signIn` → `isMfaChallenge` → `verifyMfa`.
  `qala auth mfa-reset`. Test: `tests/src/mfa.rs`. Kalan: access token'da `aal` / `amr` iddiası ve adım adım
  doğrulama (step-up), WebAuthn / passkey, faktör açılınca diğer oturumları kapatma seçeneği.
- [x] Kişisel veri hakları (2026-12-13, Faz 7 / Y31'in silme ve dışa aktarma kısmı): tenant 0006 `qala.user_columns`
  (`auth.users (id)`'ye yabancı anahtar ya da `qala:user` yorumlu uuid kolon), `qala.user_data`, `export_user`,
  `forget_user`, `export_me`, `forget_me`, `user.deleted` olayı; meta 0013 `privacy_requests` (dışa aktarma günde bir,
  unutma kaydı). Silme tek transaction (zincirleme tablolar birkaç turda; silinemeyen satır varsa hepsi geri alınır),
  ardından oturumlar ve TOTP meta'dan, dosyalar diskten silinir. Uçlar `auth/user/export`, `auth/user/forget`
  (parola + TOTP), `auth/admin/users/{id}[/export]` (sk). SDK `exportMyData`, `deleteAccount`. Test:
  `tests/src/privacy.rs`. Kalan: kullanıcı kapsamlı şifreli kolon ile kripto-imha (yedeklerdeki kopyalar için),
  büyük veride asenkron dışa aktarma + imzalı URL, kolon bazlı anonimleştirme politikası
- [x] Proje kopyası ve anonimleştirme (2026-12-13, Faz 7 / Y32): tenant 0007 `qala.user_sql_log` (`db push` aynı
  transaction'da kaydeder), `Provisioner::branch_into` = geçmişi yeni projede yeniden oynat + `copy_data` (kaynak
  `REPEATABLE READ READ ONLY`, hedef tek transaction, ikili `COPY` akışı, yabancı anahtar sırası, sayaçlar ileri,
  olay / realtime günlüğü temizlenir). `--anonymize`: kolon yorumu `qala:mask=...` ya da ad tahmini; tohumlu md5
  maske, `auth.users` e-postası kimlikten, parola özeti geçersiz. `qala project branch`. Test: `tests/src/branch.rs`.
  Kalan: Storage dosyalarının kopyası, kopya için süre sonu, 0007'den önceki şemanın otomatik çıkarılması
- [x] Herkese açık formlar (2026-12-13, Faz 7 / Y19'un çekirdeği): tenant 0008 `qala.forms`, `form_challenges`,
  `form_submissions`; `form_get`, `form_challenge`, `form_submit` (görevi harcar, `sha256(salt||n)` doğrular, 3 sn /
  tekrar kontrolü, spam değilse aynı transaction'da `form.submitted` olayı, 90 gün saklama). Yeni crate `qala-forms`:
  tanım, doğrulama (CRLF / kontrol karakteri, e-posta, uzunluk), bal küpü, bağlantı sayısı, tek kullanımlık e-posta
  listesi, iş ispatı. Uçlar `forms/{form}/challenge`, `forms/{form}` (pk); tanım, gelen / spam kutusu (sk). SDK
  `forms.prepare/submit`, `solveChallenge`. Test: `tests/src/forms.rs`. Tasarımdan sapma: imzalı HMAC token yerine
  tenant'ta tek kullanımlık görev satırı (tek kullanımlık nonce zaten durum ister, anahtar yönetimi gerekmez).
  Kalan: e-posta bildirimi, dosya alanı, CAPTCHA adaptörleri, risk skoruna göre zorluk, JS'siz gönderim
- [x] MCP yazma araçları (2026-12-13, Faz 7 / Y17 devamı): `insert_rows` / `update_rows` / `delete_rows`
  (`destructiveHint`), proje başına açılır (meta 0014 `projects.mcp_writes`, `qala project mcp-writes`), anonim
  çağırana kapalı. İki adım: önizleme geri alınan transaction'da gerçekten dener, tenant 0009 `qala.mcp_pending`'e
  araç + argüman + çağıran özetine bağlı tek kullanımlık, 5 dk'lık onay kimliği yazar; onaylı çağrı kimliği harcar,
  uygular ve `qala.mcp_audit`'e aynı transaction'da yazar. `rest::{insert,update,delete}_in` açık transaction
  sürümleri. Test: `tests/src/mcp.rs`. Tasarımdan sapma: elicitation yerine önizleme + onay kimliği (durumsuz
  sunucu istemciye soru başlatamaz); panel onayı yerine CLI ile proje düzeyinde açma. Kalan: elicitation (durumlu
  istemcilerde), panelden onay, DDL araçları
- [x] Passkey (2026-12-13, Faz 7): yeni crate `qala-webauthn` (bağımlılıksız küçük CBOR çözücü, `clientDataJSON` /
  `authenticatorData` / COSE anahtar ayrıştırma, ES256 / EdDSA / RS256 ring ile, UV zorunlu, origin RP kimliğinin alt
  alanı, sayaç geriye gidemez; test için `soft-authenticator` özelliği). Meta 0015 `projects.webauthn_rp_id /
  webauthn_origins`, `passkeys`, `webauthn_challenges` (5 dk, tek kullanımlık). Uçlar `auth/passkeys[...]`; giriş
  keşfedilebilir anahtarla e-postasız, TOTP'yi atlar (UV iki etkendir). `qala project passkeys`. Unutma passkey'leri
  siler. Test: `tests/src/passkey.rs`. Kalan: attestation / AAGUID, koşullu arayüz ve SDK yardımcısı, `amr` iddiası,
  passkey ile hesap açma
- [~] Yönetim paneli (2026-12-13, Faz 7): `GET /p/{id}/admin` gömülü tek sayfa (bağımlılıksız JS, sıkı CSP,
  çerçeve yasağı, veri yalnızca metin olarak), gizli anahtar sekme oturumunda. Uçlar `admin/overview`,
  `admin/users`; tenant 0010 `qala.admin_users`, `admin_user_count`, `admin_tables` (`SECURITY DEFINER`, yalnızca
  `service`). Tablo / kullanıcı / form işlemleri var olan uçlarla. Test: `tests/src/admin.rs`. Tasarımdan sapma:
  ayrı yönetici hesabı yerine proje gizli anahtarı; ayar değişiklikleri CLI'da. Kalan: yönetici hesabı + roller,
  ayar düzenleme, SQL düzenleyici, depolama gezgini, grafikler
- [~] Eklenti sistemi (2026-12-13, Faz 7): yeni crate `qala-plugins` (wasmtime 51, yalnızca çekirdek modül +
  Cranelift; WASI, bileşen modeli, SIMD kapalı). Manifest `qala-plugin.toml` (endpoint | hook, olaylar, bellek / yakıt
  / süre / log izni, üst sınırlar), ABI v1 (`qala_alloc`, `qala_handle`, isteğe bağlı `qala.log`), içe aktarım
  denetimi, özetle derlenmiş modül önbelleği, epoch ile süre. Meta 0016 `plugins`. `POST /v1/fn/{ad}`; Data API
  `POST` / `PATCH` öncesi `before_insert` / `before_update` hook'ları (değiştir / 422 ile reddet, kapalı
  başarısızlık). CLI `qala plugin`. Test: `tests/src/plugins.rs`. Tasarımdan sapma: `hooks` Cargo feature'ı yok
  (wasmtime her zaman derlenir); panel yerine CLI. Kalan: `qala.query()`, `qala.fetch()`, signup / dosya / abuse
  hook'ları, MCP ve form yazımlarında hook, kopya / yedekte eklentiler, Rust hook SDK crate'i, süreç izolasyonu
- [x] Virüs taraması (2026-12-13, Faz 7): `qala_server::scan::VirusScanner` arayüzü; `Clamd` (`INSTREAM`, TCP,
  zaman aşımı) ve geliştirme için `Eicar`. Storage yüklemesi geçici dosyayı kayıttan önce tarar: zararlı `422` +
  `qala::audit` günlüğü, tarayıcı hatası `503` (kapalı başarısızlık). `QALA_CLAMAV`, `QALA_SCAN=eicar` (üretimde
  engellenir). Test: birim (sahte `clamd`), `tests/src/scan.rs`. Kalan: imza güncellemesinden sonra var olan
  dosyaları yeniden tarama, form dosya alanı (alan henüz yok)
- [x] OAuth ile giriş (2026-12-13, Faz 7): `qala-oauth` (GitHub, Google, OIDC; code + PKCE S256, SSRF korumalı
  `Client::fetch`), meta 0018 `oauth_providers` (istemci sırrı zarf şifreli, rotasyona dahil), `oauth_states`,
  `oauth_codes`; tenant 0011 `auth.identities` + `auth.oauth_login`. Uçlar `/auth/oauth`, `/oauth/{ad}`,
  `/oauth/{ad}/callback`, `grant_type=oauth_code`; `QALA_PUBLIC_URL`. CLI `qala auth oauth set|list|rm|enable|disable`.
  Test: `tests/src/oauth.rs` (yerel sahte OIDC sağlayıcı). Tasarımdan sapma: otomatik hesap bağlama yok (e-posta
  doğrulaması yok), `id_token` / `nonce` yerine userinfo. Kalan: oturumdayken bağlama, Apple, SDK yardımcısı, DPoP,
  kimliklerin yedek / kopyaya alınması, OIDC discovery
- [~] Çok sunuculu çalışma (2026-12-13, Faz 7): meta 0017 `nodes`, `rate_counters` (`UNLOGGED`) ve `qala_cluster`
  kanalına `NOTIFY` atan tetikleyiciler (`api_keys` iptal / süre / silme, `signing_keys`, `projects` durum / CORS);
  `tv` olayı çıkış, parola değişimi ve silmede elle. Her düğüm dinler, ilgili önbelleği siler, kopunca tümünü
  boşaltır. Giriş / ikinci adım sayaçları meta'da ortak (`with_shared_limits`, `serve`'de açık); proje hız sınırı
  canlı düğüm sayısına bölünür (kalp atışı 10 sn). CLI `qala nodes`. Test: `tests/src/cluster.rs`. Tasarımdan
  sapma: kota kiralayan `RateStore` yerine her denemede tek satır güncelleme (yalnızca giriş / ikinci adım);
  Data API hız sınırı düğüm sayısına bölünerek. Kalan: IP sınırı düğüm başına, Storage için paylaşılan disk ya da
  S3 arka ucu, realtime presence
- [x] Vektör arama (2026-12-13, Faz 7): `qala project vector <id>` pgvector'ı `public`'e kurar (superuser değilse
  psql satırını verir). `POST /rest/{tablo}/search` `cosine` / `l2` / `inner_product`, k ≤ 100, Data API filtreleri,
  `max_distance`, kolon türü ve boyutu katalogdan doğrulanır, RLS geçerli. Kopya ve geri yükleme eklentileri önce
  kurar (manifest `extensions`); bu sırada kopyalanan `GRANT`'lardaki kaynak rol adları hedefe çevrilir (önceki
  hata). SDK `Table.search`. Test: `tests/src/vector.rs` (CI'da pgvector zorunlu). Kalan: gömme üretimi (bilinçli
  olarak dışarıda), indeks yönetimi için yardımcı
- [~] Yedekleme v2 (2026-12-13, Faz 7 / Y30): `qala-tenant::backup`: tek `REPEATABLE READ READ ONLY` anlık görüntüden
  ikili `COPY` (`auth.users`, Storage kayıtları + dosyaları, formlar, `public` FK sırasıyla), `manifest.json` son ve atomik,
  `--verify` ile tablo özeti. Geri yükleme yalnızca boş yeni projeye: şema geçmişi yeniden oynatılır, veri tek işlemde,
  satır sayısı + özet + tablo / kolon / dosya adı doğrulaması, sayaçlar ilerletilir. CLI `qala backup create|restore|drill`
  (tatbikat RTO ölçer, geçici projeyi siler). Test: `tests/src/backup.rs`. Tasarımdan sapma: `pg_dump` yerine yerel
  mantıksal yedek (PG 16 istemcisi PG 19'u dökemez). Kalan: şifreleme (age), sıkıştırma, S3 hedefi, zamanlayıcı ve
  saklama politikası (şimdilik systemd / cron), artımlı yedek ve PITR (küme düzeyi), çeyreklik otomatik tatbikat
- [~] Kullanıcı migration'ları: `qala db push` var; kalan sürümlü dosyalar, linter, çökme sonrası migrator'ı kapatan uzlaştırıcı
- [x] qala-server: `ApiError` yanıtı, CORS (`Idempotency-Key` izinli; `x-request-id`, `Idempotent-Replay`, `Retry-After` açık), `RequestId` katmanı, istek zaman aşımı 30 sn
- [~] Bilinen açık: bilinmeyen proje kimlikleri önbelleğe alınmıyor; biçimi / CRC'si bozuk anahtar artık veritabanına gitmiyor, geçerli biçimli uydurma anahtar hâlâ bir meta sorgusu
- [ ] Yeni crate'ler (`qala-query`, `qala-settings`, `qala-doctor` …) ilk kodlarıyla birlikte eklenir (`qala-jobs` eklendi)
