# Qala Rust Varyantı — Proje Tasarımı

**Güncelleme:** 30 Kasım 2026 · Tek tasarım dokümanı: ürün tasarımı, Rust uygulaması ve v2.3 araştırma bulguları bir arada.

## Özet

**Qala** (çalışma adı, Azerbaycanca "kale"), PostgreSQL üzerine kurulan, tek binary olarak çalışan, ücretsiz ve açık kaynak bir backend platformudur. Geliştirici kendi sitesini birkaç satır SDK koduyla bağlar; auth, veri API'si, rate limit, realtime ve dosya depolama hazır gelir.

Temel karar: **Rust ile yazılmış tek binary + tek bağımlılık olarak PostgreSQL.** Redis, Kong, ayrı auth servisi veya 10+ container yok.

| Ölçüt | Hedef | Karşılaştırma |
| --- | --- | --- |
| Çalışan süreç sayısı | 1 binary + PostgreSQL | Supabase self-host: 11-12 container |
| Boşta RAM (Qala süreci) | < 25 MB | Supabase: minimum 4 GB, önerilen 8 GB+ |
| Zorunlu harici servis | Yok (SMTP opsiyonel) | Supabase: SMTP yoksa kayıt 500 hatası verir |
| Kurulum | `qala serve` veya tek docker-compose | — |

Üç tasarım ilkesi:

1. **Varsayılan olarak güvenli.** Hiçbir tablo, açıkça izin verilmeden dışarı açılmaz.
2. **Self-host ile cloud aynı ürün.** Özellik farkı yok; çoklu proje self-host'ta da var.
3. **Rate limit ve gözlemlenebilirlik birinci sınıf özellik.** Dışarıdan bir gateway eklemeye gerek yok.

### Rust'ın üç temel kazancı

1. **Güvenlik kuralları derleyiciye taşınır.** "Doğrulanmamış istek veritabanına ulaşamaz", "kullanıcı girdisi SQL tanımlayıcısı olamaz" gibi kurallar test değil, tip hatasıdır.
2. **Mantığın bir kısmı PostgreSQL'in içine girer.** pgrx ile yazılan opsiyonel `qala` uzantısı RLS yardımcılarını hızlandırır ve güvenlik denetimini SQL'den çağrılabilir yapar.
3. **Güvenli eklenti sistemi.** Kullanıcı hook'ları WebAssembly olarak, bellek ve CPU sınırlı bir kum havuzunda çalışır.

Bedeli: geliştirme belirgin şekilde yavaştır, derleme süreleri uzundur; kodu okuyup bakımını yapabilmek için ciddi Rust öğrenimi gerekir (Java bilen biri için birkaç ay).

## v2: İnceleme sonrası değişiklikler

Gemini ve Qwen incelemelerinden sonra güvenlik temeli değişti: roller proje önekli oldu, bağlantılar global bütçeye girdi, proje oluşturma outbox'a bağlandı. Rust varyantında bu kuralların çoğu tip düzeyinde zorlanıyor.

| Değişiklik | Neden | Rust'ta nasıl zorlanıyor |
| --- | --- | --- |
| Roller `p_<id>_*`, proje başına login rolü | PostgreSQL rolleri küme geneldir; v1'deki ortak `qala_user` izolasyonu bozardı | Rol adları yalnızca `ProjectRoles::for_project(ProjectId)` ile üretilir |
| `REVOKE CONNECT, TEMP ... FROM PUBLIC` | Yeni veritabanı herkese bağlanma izni verir | Provisioning adımları tek fonksiyonda, entegrasyon testli |
| `FORCE ROW LEVEL SECURITY` + açık `WITH CHECK` + kolon yetkileri | Tablo sahibi RLS'ye tabi değildir; tablo düzeyinde açma yetmez | Politika şablonları `qala-policy`'de, linter kuralı |
| Global bağlantı bütçesi + LISTEN refcount | LISTEN veritabanına bağlıdır; proje başına kalıcı bağlantı `max_connections`'ı aşar | `ScopedTx` bir bütçe izni (`BudgetPermit`) olmadan kurulamaz |
| Proje oluşturma / silme outbox + uzlaştırıcı | `CREATE DATABASE` transaction içinde çalışamaz | `qala-jobs` crate'i |
| Tenant migration runner | Mevcut projeler sürüm yükseltmede güncellenmeli | `qala-tenant` crate'i |
| JWT'de proje bazlı `iss` / `aud`, `tv` | Projeler arası token karışması, oturum iptali | `Ctx<Authed>` yalnızca projesi isteğin projesiyle eşleşen `VerifiedClaims`'ten kurulur |
| Refresh token tolerans penceresi (v2.3'te varsayılan 30 sn) | Paralel yenileme yapan mobil istemciler sebepsiz logout olurdu | — |
| Auth rate limit ve minimum API anahtarı Faz 1'de | Yol haritasında sıra hatası | — |
| Realtime için tek kullanımlık ticket | Tarayıcı WebSocket API'si özel başlık gönderemez | — |
| Yerel GCRA birinci hat, Postgres yalnızca kota kiralama | Her istekte veritabanına yazmak ölçeklenmez | `RateStore` trait'i |
| İstek logları Postgres'e yazılmaz, güvenlik olayları partition'lı | Tablo şişmesi | `qala-housekeeping` |
| `qala doctor` + self-managed / managed profilleri | Yönetilen Postgres'te bazı yetkiler yok | `qala-doctor` |

Bu varyantta v1'de zaten bulunanlar: `ScopedTx` ile tek veritabanı kapısı, Argon2 semaforu, realtime'da sınırlı kuyruk ve geri basınç.

**Kaldırılan v1 iddiaları:** "veritabanı izolasyonu sızıntıyı yapısal olarak imkânsız kılar" ve "bir proje diğerlerini yavaşlatamaz". Yeni metinler neyin garanti edildiğini ve neyin edilmediğini açıkça yazıyor.

**Alınmayan öneriler:** realtime veri dağıtımı için Valkey (NOTIFY tüm düğümlere zaten ulaşır); `CONNECTION LIMIT`'in `NOLOGIN` role konması (etkisiz, login rolüne konur); `int8`'in varsayılan string olması (PostgREST uyumu için varsayılan number).

**v0.2 sonrasına bırakılanlar:** kümeler arası yerleştirme, okuma replikası, KVKK için kullanıcı başına anahtar silme, Supabase uyumluluk modu, imzalı claim'ler (pgrx uzantısıyla yapılabilir).

## Mevcut projelerin eksikleri

En büyük açık: Supabase güçlü ama ağır ve güvenliği kullanıcıya bırakıyor; PocketBase hafif ama PostgreSQL değil ve tek sunucuya kilitli; Appwrite ise SQL'i soyutluyor.

| Proje | Eksik | Somut etkisi |
| --- | --- | --- |
| [Supabase](https://www.upguard.com/blog/everything-everywhere-systemic-data-exposure-in-supabase-apps) | Güvenlik RLS'nin doğru kurulmasına bağlı; `public` şemasındaki tablolar varsayılan olarak API'ye açık | Eylül 2026'da UpGuard 16.326 Supabase veritabanında okunabilir tablo buldu ([BleepingComputer](https://bleepingcomputer.com/news/security/misconfigured-supabase-apps-expose-data-in-over-16-000-databases)); Lovable kaynaklı CVE-2025-48757 170+ uygulamayı etkiledi |
| [Supabase](https://adhdecode.com/articles/supabase/supabase-rate-limiting-api/) | Veri API'si için kullanıcı başına / endpoint başına ayarlanabilir rate limit yok | Geliştiriciler Cloudflare, Zuplo gibi harici gateway'ler veya Edge Function proxy'leri eklemek zorunda ([Zuplo](https://www.zuplo.com/blog/2023/01/09/per-user-rate-limit-for-supabase)) |
| [Supabase](https://supabase.com/docs/guides/hosting/docker) | Self-host ağır: 11-12 container, minimum 4 GB RAM | Küçük VPS'te çalışmaz; güncelleme ve bakım yükü yüksek |
| [Supabase](https://github.com/supabase/supabase-js/issues/1581) | Self-host ile cloud arasında özellik farkı (loglar, çoklu proje) | Self-host'ta tek proje; çoklu organizasyon/proje yok |
| [Supabase](https://learnwithhasan.com/guide/self-host-supabase/) | SMTP kurulmadan kayıt akışı çalışmıyor | Kurulumdan hemen sonra signup 500 hatası veriyor |
| [PocketBase](https://news.lavx.hu/article/pocketbase-vs-supabase-architectural-trade-offs-in-backend-as-a-service) | SQLite tabanlı: tek yazıcı, yalnızca dikey ölçekleme | Yazım yükü saniyede birkaç yüz işlemde darboğaz olur; yatay ölçekleme yok |
| [PocketBase](https://www.opentechhub.io/pocketbase/) | PostgreSQL desteği planlanmıyor; tek bakımcı | Postgres eklentileri, ileri SQL, replikasyon kullanılamaz |
| [Appwrite](https://www.rapidevelopers.com/md/vs/appwrite-vs-supabase) | Doküman tarzı soyut veri modeli (MariaDB üzerinde), tam SQL yok | Karışık ilişkisel sorgular ve taşıma zor |
| [Appwrite](https://checkthat.ai/brands/appwrite/alternatives) | Self-host kaynak tüketimi yüksek, ölçekleme zahmetli | 4 GB RAM'li sunucularda sorun raporları var |

Ortak eksik: hiçbiri **"PostgreSQL'in tam gücü + PocketBase hafifliği + varsayılan güvenlik + yerleşik rate limit"** dörtlüsünü birlikte sunmuyor. Qala tam bu boşluğu hedefliyor.

## Farklılaşma: eksiklere karşı çözümler

Her eksik için somut bir tasarım kararı var; bunlar ürünün ana satış noktaları.

| Eksik | Qala'nın çözümü |
| --- | --- |
| Tablolar varsayılan olarak açık, RLS unutulabiliyor | **Deny-by-default:** Yeni tablo API'de görünmez. Tabloyu açmak için en az bir politika seçmek zorunlu (şablonlar: "sadece sahibi", "herkes okur, sahibi yazar", "sadece giriş yapanlar"). RLS açma işi otomatik. |
| Yanlış yapılandırma fark edilmiyor | **Güvenlik denetçisi (linter):** Panelde ve CLI'de sürekli çalışır. Politikasız açık tablo, açık şemada SECURITY DEFINER fonksiyon, `search_path` eksikliği gibi durumlarda uyarır; kritik olanlar yayını engeller. |
| Secret key tarayıcıya sızıyor | **Anahtar ayrımı:** `pk_` (publishable) ve `sk_` (secret) önekleri. `sk_` anahtarı `Origin` başlığı taşıyan (tarayıcıdan gelen) isteklerde reddedilir ve olay audit log'a düşer. Bu bir güvenlik garantisi değil, kazara sızıntı frenidir; asıl koruma kapsamlı (tablo ve işlem kısıtlı), kısa ömürlü ve anında iptal edilebilen sk\_ anahtarlarıdır. |
| Rate limit yok | **Yerleşik rate limit:** IP, proje, anahtar, kullanıcı ve endpoint düzeyinde kurallar paneldan ayarlanır. Redis gerekmez. |
| Realtime ile veri sızıntısı riski | **Realtime RLS ile doğrulanır:** Değişiklik bildirimi yalnızca birincil anahtarı taşır; sunucu satırı her abonenin kendi yetkisiyle yeniden okur. Yetkisi olmayan hiçbir şey görmez. |
| Self-host ağır | **Tek binary:** Auth, API, realtime, storage, panel aynı süreçte. Tek dış bağımlılık PostgreSQL. |
| Self-host'ta tek proje | **Çoklu proje her yerde:** Bir Qala sunucusu sınırsız proje taşır; her proje ayrı PostgreSQL veritabanıdır. |
| SMTP yoksa kayıt bozuk | **Geliştirici gelen kutusu:** SMTP tanımlı değilse e-postalar panelde görüntülenir. Prodüksiyon modunda SMTP zorunlu ve kurulumda kontrol edilir. |
| PostgreSQL yok veya soyutlanmış | **Tam PostgreSQL:** Kullanıcı kendi tablolarını, fonksiyonlarını, eklentilerini kullanır; Qala yalnızca `auth`, `storage`, `qala` şemalarını yönetir. |

Ek farklılaşma fırsatı: panel ve dokümantasyon Türkçe ve Azerbaycanca dahil çok dilli. Rakiplerin hiçbiri bu pazarı hedeflemiyor.

## Rust'ın gücü nerede kullanılıyor

Her Rust özelliği somut bir güvenlik veya performans kazancına bağlanır; "Rust olduğu için" eklenen bir şey yok.

| Rust gücü | Tasarımdaki karşılığı | Kazanç |
| --- | --- | --- |
| Typestate (durum tipi) | `Request<Anon>` → `Request<Authed>` dönüşümü; veritabanı erişimi yalnızca doğrulanmış tipte mümkün | Kimlik doğrulamayı atlayan handler derlenmez |
| Newtype | `ProjectId`, `UserId`, `ApiKeyId` ayrı tipler | Kullanıcı id'si yerine proje id'si geçirmek tip hatası |
| Kurucusu gizli tip (`Ident`) | SQL tanımlayıcısı yalnızca şema önbelleğinden üretilebilir | SQL injection için yapısal koruma |
| `secrecy` + `zeroize` | Anahtarlar ve token'lar `Secret<T>` içinde; log'a yazılamaz, bellekten silinir | Gizli bilgi sızıntısı zorlaşır |
| sqlx derleme zamanı kontrolü | Meta DB ve sistem şemalarına giden sabit sorgular gerçek şemaya karşı derlenir | Kolon adı / tip hatası çalışmadan önce yakalanır |
| Saf (IO'suz) ayrıştırıcı crate | Sorgu dili ayrıştırıcısı ayrı crate, ağ/DB bağımlılığı yok | cargo-fuzz ile milyonlarca rastgele girdiyle test |
| GC'siz bellek yönetimi | Yanıt gövdesi Postgres'ten gelen JSON baytları olarak akışla iletilir | Düşük RAM, sabit gecikme |
| pgrx | Postgres uzantısı Rust ile yazılır | Claim önbelleği ile hızlı RLS, SQL'den güvenlik denetimi |
| wasmtime | Kullanıcı hook'ları WASM kum havuzunda | Herhangi bir dilde güvenli eklenti |
| Cargo feature'ları | `realtime`, `storage`, `hooks`, `oauth` ayrı feature | İhtiyaç olmayan kod binary'ye girmez |
| Tip paylaşımı (ts-rs) | API tipleri Rust'tan TypeScript'e üretilir | SDK ve panel sunucuyla hep uyumlu |

## Teknoloji ve lisanslar

Tüm crate'ler MIT, Apache-2.0 veya benzeri izin verici lisanslı. OpenSSL yerine rustls kullanılır; C bağımlılığı olmadan musl ile tam statik binary üretilir.

| Katman | Crate | Lisans | Not |
| --- | --- | --- | --- |
| Async runtime | tokio | MIT |  |
| HTTP | axum + tower + tower-http | MIT | Middleware'ler `tower::Layer` olarak |
| TLS | rustls | Apache-2.0 / MIT / ISC | OpenSSL yok |
| Postgres | sqlx (postgres, runtime-tokio, rustls) | MIT / Apache-2.0 | Derleme zamanı kontrolü, `PgListener`, `QueryBuilder` |
| Migration | `sqlx::migrate!` | MIT / Apache-2.0 | SQL dosyaları binary'ye gömülü |
| Serileştirme | serde, serde\_json | MIT / Apache-2.0 |  |
| İstek doğrulama | garde | MIT / Apache-2.0 | Sabit biçimli istek gövdeleri: `#[derive(Validate)]` + `serde(deny_unknown_fields)`, hata tek noktadan `ApiError`'a. Dinamik tablo satırları şema önbelleğiyle doğrulanır |
| Şifre hash | argon2 (RustCrypto) | MIT / Apache-2.0 | Argon2id |
| JWT | ring (JWS kompakt biçimi `qala-auth/jwt.rs`'de) | ISC / Apache-2.0 | Yalnızca EdDSA (Ed25519); bkz. D3 |
| Gizli değerler | secrecy, zeroize | MIT / Apache-2.0 |  |
| OAuth | oauth2 | MIT / Apache-2.0 | PKCE |
| Rate limit | governor | MIT | GCRA algoritmasının hazır uygulaması |
| WebSocket | axum `ws` (tokio-tungstenite) | MIT |  |
| Dosya depolama | object\_store | Apache-2.0 | Yerel disk, S3, R2, MinIO tek arayüzle |
| E-posta | lettre | MIT |  |
| WASM hook'ları | wasmtime | Apache-2.0 (LLVM istisnasıyla) | Fuel ve bellek limiti |
| Postgres uzantısı | pgrx | MIT | Opsiyonel `qala` uzantısı |
| Loglama | tracing, tracing-subscriber | MIT | JSON log, span'ler |
| Metrik | metrics, metrics-exporter-prometheus | MIT | `/metrics` |
| Ayar | figment | MIT / Apache-2.0 | env + TOML |
| Hata tipleri | thiserror, anyhow | MIT / Apache-2.0 |  |
| CLI | clap | MIT / Apache-2.0 |  |
| TS tip üretimi | ts-rs | MIT | SDK ve panel tipleri |
| Test | proptest, cargo-fuzz, testcontainers | MIT / Apache-2.0 |  |

Panel **Svelte 5 + Vite** ile ayrı bir uygulama olarak yazılır. Leptos ile tamamen Rust bir panel mümkün ama WASM paketi daha büyük olur ve geliştirme yavaşlar; tip paylaşımı ts-rs ile zaten sağlanıyor.

Sürüm sabitlemeleri "v2.3" bölümündedir. Qala'nın kendi lisansı için öneri: **Apache-2.0** (patent koruması içerir) veya MIT.

## Mimari


Her istek önce aynı güvenlik zincirinden geçer, sonra ilgili modüle gider. Modüller veritabanına yalnızca `ScopedTx` üzerinden, dış hizmetlere ise yalnızca adaptör trait'leri üzerinden ulaşır. İki kapı da tip sistemiyle zorlanır; bir modülün ham bağlantı veya sağlayıcıya özel istemci kullanması mümkün değildir.

## Cargo workspace yapısı

Proje tek bir Cargo workspace içinde küçük crate'lere bölünür. Amaç iki yönlü: derleyici bağımlılık yönünü zorlar (örneğin `qala-query` asla veritabanına erişemez) ve değişmeyen crate'ler yeniden derlenmez.

```text
qala/
├── Cargo.toml                     # [workspace], ortak bağımlılık sürümleri, feature'lar
├── crates/
│   ├── qala-types/                # newtype'lar, Ident, RoleName, VerifiedClaims, Secret sarıcıları,
│   │                              # ApiError + SQLSTATE eşlemesi; ts-rs ile TS tipleri; IO yok
│   ├── qala-query/                # SAF: gramer tabanlı ayrıştırıcı -> AST -> parametreli SQL
│   │   └── fuzz/                  # cargo-fuzz hedefleri
│   ├── qala-db/                   # sqlx: meta DB, TenantPool + global bağlantı bütçesi, ScopedTx,
│   │                              # şema önbelleği (sürüm sayacı + TTL)
│   ├── qala-settings/             # tipli ayar tanımları, JSON Schema, kapsam çözümleme, güvenlik tabanları
│   ├── qala-tenant/               # rol + DB provisioning adımları, tenant migration runner
│   ├── qala-jobs/                 # outbox (pending_ops), SKIP LOCKED işçileri, lider kilidi, uzlaştırıcı
│   ├── qala-housekeeping/         # partition oluşturma, DETACH/DROP, retention politikaları
│   ├── qala-auth/                 # argon2 + semafor, JWT/JWKS (iss/aud/kid/tv), refresh + tolerans, OTP, OAuth
│   ├── qala-ratelimit/            # governor (yerel GCRA), kota kiralama, RateStore trait'i
│   ├── qala-realtime/             # ticket, LISTEN refcount, gruplu okuma, change_log, geri basınç
│   ├── qala-storage/              # object_store, kota, GC, işleme hattı, imzalı URL
│   ├── qala-egress/               # webhook / OAuth / eklenti fetch için SSRF korumalı HTTP istemcisi
│   ├── qala-hooks/                # wasmtime host'u, eklenti manifesti, fuel/bellek limitleri
│   ├── qala-cron/                 # zamanlayıcı ve kullanıcı kuyrukları (qala-jobs üzerine)
│   ├── qala-mcp/                  # AI ajanları için MCP sunucusu
│   ├── qala-messaging/            # e-posta, SMS, push adaptörleri
│   ├── qala-attest/               # Play Integrity, App Attest
│   ├── qala-teams/                # takımlar, üyelikler, davetler
│   ├── qala-fieldcrypto/          # Encrypted<T>, kör indeks, anahtar rotasyonu
│   ├── qala-firewall/             # IP / CIDR / ülke kuralları
│   ├── qala-backup/               # backup / restore / update
│   ├── qala-forms/                # herkese açık formlar, gönderimler, spam kutusu
│   ├── qala-abuse/                # bot koruması: ChallengeToken, PoW, honeypot, risk skoru, CaptchaVerifier
│   ├── qala-mail/                 # lettre + geliştirici gelen kutusu
│   ├── qala-policy/               # RLS şablonları (FORCE + WITH CHECK), kolon yetkileri, linter
│   ├── qala-doctor/               # preflight, küme sağlığı, meta <-> pg_database <-> blob uzlaştırma
│   ├── qala-server/               # axum router, tower katmanları, handler'lar, admin API, graceful shutdown
│   └── qala-cli/                  # clap: serve, migrate, project, keys, admin, gen types, doctor
├── pg-extension/                  # pgrx crate'i: `qala` Postgres uzantısı (ayrı derlenir, opsiyonel)
├── hook-sdk/rust/                 # WASM eklentisi yazmak için SDK + örnekler
├── migrations/{meta,tenant}/      # versiyonlu SQL migration'ları (expand/contract, N-1 uyumlu)
├── console/                       # Qala Console: ayrı Svelte uygulaması, yalnızca Management API'yi kullanır
├── sdk/js/                        # @qala/js; tipleri qala-types'tan üretilir
├── deploy/                        # Dockerfile (scratch + musl), compose, systemd, Caddyfile
├── docs/                          # kullanıcı dokümantasyonu + tehdit modeli + runbook'lar
├── tests/                         # PG 19 testleri, RLS test matrisi, crash-injection, N-1 upgrade
├── deny.toml                      # cargo-deny: lisans ve güvenlik politikası
└── .sqlx/                         # çevrimdışı derleme için sqlx sorgu önbelleği
```

Bağımlılık yönü tek taraflıdır: `qala-types` ← `qala-query` ← `qala-db` ← diğer modüller ← `qala-server` ← `qala-cli`. Modüller birbirini import etmez; ortak ihtiyaçlar `qala-types` veya `qala-db` üzerinden gelir.

Feature örnekleri: `cargo build --release --no-default-features --features auth,rest` yalnızca auth ve REST API'yi içeren en küçük binary'yi üretir.

## Tip sistemiyle güvenlik

Supabase'deki sızıntıların kökü "bir adımı unutmak". Bu varyantta en kritik beş kural unutulamaz, çünkü unutulduğunda kod derlenmez.

### 1. Veritabanına tek kapı: `ScopedTx`

Tenant havuzu dışarıya ham bağlantı vermez. Sorgu çalıştırmanın tek yolu, isteğin bağlamından açılan ve rolü ile claim'leri her zaman ayarlayan bir transaction'dır.

```rust
pub struct Anon;
pub struct Authed { pub user: UserId, pub claims: VerifiedClaims }
pub struct Service { pub key: ScopedKey }        // yalnızca doğrulanmış, kapsamlı sk_ anahtarından

pub trait RoleState { fn role<'r>(&self, roles: &'r ProjectRoles) -> &'r RoleName; fn claims_json(&self) -> Option<String>; }

pub struct Ctx<S: RoleState> { pub project: ProjectId, pub state: S }

impl TenantPool {
    // `acquire()` public değil. Tek kapı bu:
    pub async fn begin<S: RoleState>(&self, ctx: &Ctx<S>) -> Result<ScopedTx<'_>, DbError> {
        let permit = self.budget.acquire_timeout(Duration::from_millis(250)).await?; // yoksa 503
        // BEGIN;
        // SET LOCAL ROLE <p_<id>_anon | _user | _service>;
        // SELECT set_config('request.jwt.claims', $1, true);
        // SET LOCAL search_path = public, auth, storage;
        // SET LOCAL statement_timeout = '8s'; SET LOCAL lock_timeout = '2s';
        // ScopedTx { tx, _permit: permit }  -> drop edilince izin bütçeye döner
    }
}

// Oturum gerektiren handler imzası bunu açıkça ister.
// Oturumsuz istekte axum extractor 401 döner; handler hiç çalışmaz.
async fn update_profile(ctx: Ctx<Authed>, State(app): State<App>, Json(body): Json<ProfilePatch>) -> ApiResult<Json<User>> { ... }
```

Commit edilmeden düşürülen `ScopedTx` otomatik rollback yapar; havuza dönen bağlantının rolü ve claim'leri boş olduğu entegrasyon testiyle doğrulanır.

### 2. SQL tanımlayıcıları: `Ident`

`Ident` tipinin alanı gizlidir ve dışarıdan kurulamaz. Kullanıcının URL'de yazdığı bir adı `Ident`'e çevirmenin tek yolu şema önbelleğinde aramaktır. SQL üretici yalnızca `Ident` kabul eder.

```rust
pub struct Ident(Box<str>);                        // alan private, `From<&str>` yok

impl SchemaCache {
    pub fn table(&self, raw: &str) -> Option<TableRef<'_>> { ... }   // yalnızca açılmış tablolar
}
impl TableRef<'_> {
    pub fn column(&self, raw: &str) -> Option<&Ident> { ... }
}

// Ayrıştırıcı ham adlarla çalışır, çözümleyici bunları Ident'e çevirir:
// parse(url) -> Query<RawName>  --resolve(&cache)-->  Query<Ident>  --build()-->  (sql, params)
```

Sonuç: kullanıcı girdisinin SQL metnine tanımlayıcı olarak girmesi için kodda bilinçli olarak bu kuralı delen bir satır yazılması gerekir; kod incelemesinde hemen görülür.

### 3. Gizli değerler: `Secret<T>`

API anahtarları, refresh token'lar, imza anahtarları ve SMTP şifresi `secrecy::SecretString` içinde taşınır. `Debug` çıktısı `[REDACTED]` yazar, `Serialize` uygulanmaz, bellekten düşerken `zeroize` ile silinir. Veritabanına yazılabilen tek şey `TokenHash([u8; 32])` tipidir; ham tokenı kaydetmeye çalışan kod derlenmez.

### 4. Newtype'lar ve hata tipleri

- `ProjectId`, `UserId`, `SessionId`, `ApiKeyId` ayrı tiplerdir; birbirinin yerine geçirilemez.
- `ApiError` tek bir enum'dur ve `IntoResponse` uygular. İç hata ayrıntıları (SQL hatası, dosya yolu) yalnızca log'a gider; istemci `code` ve `request_id` görür.

### 5. Proje bağlamı: `ProjectRoles` ve `VerifiedClaims`

v2'deki iki kritik kural da tipe bağlıdır: rol adları elle yazılamaz ve bir projenin token'ı başka projede kullanılamaz.

```rust
pub struct RoleName(Box<str>);                     // kurucusu gizli

pub struct ProjectRoles { login: RoleName, anon: RoleName, user: RoleName, service: RoleName,
                          sql: RoleName }  // ayrı login: serbest SQL
// owner alanı yok: API yolu migration rolüne hiçbir şekilde ulaşamaz

impl ProjectRoles {
    pub fn for_project(id: ProjectId) -> Self { /* p_<id>_login, p_<id>_anon, ... */ }
}

pub struct VerifiedClaims { project: ProjectId, sub: UserId, tv: u32, kid: KeyId, exp: UnixTime }

impl JwtVerifier {
    // Tek kurucu. Yalnızca EdDSA, kid zorunlu, iss ve aud isteğin projesine eşit olmalı.
    pub fn verify(&self, token: &str, expected: ProjectId) -> Result<VerifiedClaims, AuthError> { ... }
}
```

`Ctx<Authed>` yalnızca `VerifiedClaims`'ten kurulabildiği için proje eşleşmesi tek bir yerde, her istekte kontrol edilir. `role` claim'i hiçbir tipte yer almaz; rol, anahtar türünden ve oturumdan türetilir.

## Modüller

Her modül ayrı crate'tir, hepsi aynı süreçte çalışır ve veritabanına yalnızca `ScopedTx` üzerinden ulaşır.

### Auth

- **Şifre:** Argon2id (m=19 MiB, t=2, p=1) `spawn_blocking` üzerinde. Semafor izni RAM'e göre hesaplanır (`izin = RAM / (2 × 19 MiB)`); fazlası kısa kuyrukta bekler veya 429 alır. Hash'ten önce IP ve e-posta rate limit; olmayan kullanıcıda sahte hash; uzunluk ve içerik kuralları aşağıdaki parola politikasında.
- **Access token:** 15 dk, yalnızca EdDSA, `kid` zorunlu, `iss = https://<host>/p/<id>`, `aud = <project_id>`, proje bazlı JWKS. Açık anahtarlar `ArcSwap` ile tutulur; rotasyonda eski `kid` en az access token ömrü kadar geçerli kalır.
- **Oturum iptali:** JWT'de `tv`. Şifre değişimi, ban ve "tüm oturumlardan çık" bunu artırır; Qala'nın kendi uçları bellekteki sürümle karşılaştırır. Harici JWKS doğrulamasındaki 15 dk pencere kabul edilmiş risktir.
- **Refresh token:** yalnızca hash saklanır, her kullanımda döner. Aile `FOR UPDATE` ile kilitlenir; eski token tolerans penceresi (varsayılan 30 sn) içinde tekrar gelirse aynı yeni çift döner, pencere dışında tekrar kullanım aileyi iptal eder.
- **Çerez modu:** `__Host-qala_sess_<pid>`, Secure, `Path=/`, `Domain` yok; durum değiştiren isteklerde CSRF token veya `Sec-Fetch-Site` kontrolü.
- **E-posta, OTP, OAuth:** e-posta `citext` + unique; e-posta değişiminde iki adrese de doğrulama; tek kullanımlık kodlar atomik tüketilir (`UPDATE ... WHERE used_at IS NULL RETURNING`); magic link'in son adımı POST (e-posta güvenlik tarayıcıları linke GET atıp token'ı yakamaz); OAuth hesap bağlama yalnızca doğrulanmış e-postayla, PKCE + state + nonce, redirect izin listesi.
- **Admin:** varsayılan şifre yok (`qala admin create`), admin MFA zorunlu.

#### Parola politikası

Qala, [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators) (Temmuz 2025) parola kurallarını izler: uzunluk ve kara liste kontrolü zorunlu, büyük harf / rakam / sembol karışımı zorunlu değil. Kurallar son kullanıcı hesaplarına ve panel admin hesaplarına aynı şekilde uygulanır.

| Kural | Qala'nın uygulaması | Gerekçe |
| --- | --- | --- |
| Minimum uzunluk | Varsayılan **15 karakter**. Proje 8-64 arası ayarlayabilir; 15'in altı yalnızca proje tüm kullanıcılara MFA'yı zorunlu kılıyorsa kabul edilir. Panel admin hesapları: varsayılan 15 + zorunlu MFA | NIST: tek faktörde en az 15, MFA ile en az 8 |
| Maksimum uzunluk | **128 karakter** ve en fazla 1 KB (UTF-8); ayarlanabilir, taban en az 64 | NIST en az 64'e izin verilmesini ister; üst sınır Argon2 üzerinden kaynak tüketme saldırısını önler |
| Karakter türü zorunluluğu | **Yok** (varsayılan); açılması güvenlik tabanı aşımı sayılır | NIST yasaklar; zorunluluk kullanıcıyı `Parola1!` gibi tahmin edilebilir kalıplara iter |
| İzin verilen karakterler | Tüm yazdırılabilir ASCII, boşluk ve Unicode (ə, ı, ş, ğ, emoji dahil); parola cümleleri desteklenir | Uzun ve akılda kalıcı parola, yerel dil |
| Reddedilen karakterler | Kontrol karakterleri (null bayt, satır sonu, sekme) | Görünmez ve tutarsız davranır |
| Uzunluk sayımı ve normalizasyon | Unicode kod noktası başına 1 karakter; hash'ten önce NFC normalizasyonu | Farklı klavye ve cihazlarda aynı parola aynı sonucu verir |
| Kara liste (zorunlu) | Binary'ye gömülü yaygın parola listesi (yaklaşık 100.000, SecLists kaynaklı) + bağlama özel kelimeler: proje adı, site alan adı, kullanıcının e-posta adı, "qala". Parola bütün olarak karşılaştırılır. Proje listeyi genişletebilir | NIST zorunlu kılar |
| Sızdırılmış parola kontrolü | Opsiyonel, varsayılan kapalı: Have I Been Pwned k-anonymity (yalnızca SHA-1 hash'inin ilk 5 karakteri gönderilir) | Gerçek saldırılarda kullanılan parolaları yakalar |
| Süreli değişim | **Yok**; değişim yalnızca sızıntı kanıtında zorlanır | NIST yasaklar |
| İpucu ve güvenlik sorusu | **Yok** | NIST yasaklar |

- **Arayüz (SDK bileşenleri ve panel):** yapıştırma ve parola yöneticileri desteklenir; göster / gizle düğmesi var. Güç göstergesi (zxcvbn-ts) yalnızca rehberdir; reddetme kararını uzunluk ve kara liste verir. Hata mesajları açıktır: "En az 15 karakter olmalı", "Bu parola çok yaygın, başka bir tane seçin".
- **Parola değiştirme:** mevcut parola istenir; başarılı değişim `tv`'yi artırır, diğer oturumları kapatır ve kullanıcıya bildirim e-postası gider.
- **Parola sıfırlama:** 32 bayt rastgele token, 30 dk geçerli, tek kullanımlık, veritabanında yalnızca hash'i; sıfırlama sonrası tüm oturumlar kapanır.
- **Başarısız denemeler:** IP + e-posta rate limit ve artan gecikme. Aynı hesapta art arda 100 başarısız denemede parola ile giriş kilitlenir (NIST üst sınırı); kilit e-postadaki bağlantıyla açılır. Kilit yalnızca parola girişini etkiler; bir saldırganın başkasının hesabını tamamen kullanılamaz hale getirmesi engellenir.
- **Saklama:** Argon2id (m=19 MiB, t=2, p=1) + opsiyonel pepper (ana anahtardan türetilen gizli değerle HMAC). Pepper açıkken yalnızca veritabanı sızarsa hash'ler çevrimdışı denenemez.

**Rust'ta uygulama:** parola çıplak `String` olarak dolaşmaz. Tek kurucu politikayı uygular ve hatayı tip olarak döndürür; hash fonksiyonu yalnızca `Password` kabul eder, yani doğrulanmamış bir parolanın hash'lenmesi derlenmez.

```rust
pub struct Password(SecretString);                 // Debug: [REDACTED], Serialize yok, drop'ta zeroize

pub enum PasswordError { TooShort { min: u8 }, TooLong, ControlChar, Blocklisted, Breached }

impl Password {
    pub fn parse(raw: SecretString, policy: &PasswordPolicy, ctx: &BlocklistCtx) -> Result<Self, PasswordError> {
        // 1) NFC (unicode-normalization)  2) kod noktası sayımı  3) kontrol karakteri
        // 4) gömülü liste + bağlam kelimeleri  5) opsiyonel HIBP
    }
}

pub async fn hash(pw: &Password, pepper: Option<&Pepper>) -> PasswordHash { ... }  // semafor + spawn_blocking
```

Kara liste derleme anında bir `fst` kümesine (MIT / Unlicense) dönüştürülüp binary'ye gömülür; 100.000 parola sıkıştırılmış olarak birkaç yüz KB tutar ve ek bellek ayırmadan sorgulanır.

### Data API

- **Tablo açma:** `ENABLE` + `FORCE ROW LEVEL SECURITY`; şablonlar `USING` ve açık `WITH CHECK` üretir; `auth.uid()` her zaman `(SELECT auth.uid())` olarak sarılır.
- **Tek veritabanı kapısı:** sorgular yalnızca `ScopedTx` ile çalışır; havuza dönen kirli bağlantı imha edilir.
- **Kolon yetkileri:** işlem × kolon matrisi; hassas işaretli kolonlar `INSERT` / `UPDATE` yetkisine girmez.
- **Kaçış yolları kapalı:** view yalnızca `security_invoker = true` ise; materialized view açılamaz; partition'larda yalnızca üst tablo; RPC izin listesiyle, `SECURITY DEFINER` fonksiyonlarda sabit `search_path`.
- **Filtresiz yazma engeli:** filtresiz `PATCH` / `DELETE` reddedilir (`?confirm=all` hariç), etkilenen satır sayısına üst sınır.
- **Sıfır kopya JSON:** sorgu `SELECT coalesce(json_agg(_q), '[]')::text FROM (<sorgu>) _q` ile sarılır; Rust baytları ayrıştırmadan iletir. CSV dışa aktarmada `COPY ... TO STDOUT` akışı doğrudan HTTP gövdesine bağlanır.
- **Sorgu sınırları:** embed derinliği 3, join 5, satır 1.000, gövde 1 MB, süre 8 sn; keyset pagination; toplu insert 65.535 parametre sınırına göre parçalanır; `ETag` / `If-Match`; `Idempotency-Key`.
- **Hata eşlemesi:** SQLSTATE → HTTP tablosu `qala-types` içinde tek bir `match` (örneğin `22P02` → 400, `23505` → 409, `57014` → 504); RLS altındaki unique ihlalleri genel mesaja indirgenir.
- **Şema önbelleği:** event trigger NOTIFY + `qala.schema_version` sayacı + 60 sn TTL; managed profilde yalnızca sayaç sorgulama. sqlx'in hazır sorgu önbelleği DDL sonrası `0A000` verirse temizlenir ve istek bir kez tekrarlanır.
- `qala-query` ayrıştırıcısı IO'suz; fuzz ve property testleri burada yoğunlaşır.

### Rate limiting

- **Birinci hat yerel GCRA:** `governor` crate'inin anahtar bazlı limiter'ı; anahtar başına tek bir 64 bit durum, süresi dolanlar periyodik temizlenir. Tek düğümde veritabanına hiç dokunmaz.
- **Çok düğüm:** `RateStore` trait'inin Postgres uygulaması `UNLOGGED` tablodan limitin yaklaşık %10'u kadar kota kiralar; global ve IP limitleri 16 satıra bölünür. Uzantı kuruluysa paylaşımlı bellek uygulaması (Faz 6).
- **Saat ve IP:** yerelde monotonik saat (`Instant`), paylaşılan depoda veritabanı saati; `X-Forwarded-For` yalnızca güvenilir proxy'lerden, IPv6 /64 gruplama.
- Kural motoru bir `tower::Layer`; kural katmanları ve `RateLimit-*` başlıkları değişmedi.

### Realtime

- **Bağlantı:** `POST /v1/realtime/ticket` → 30 sn geçerli, tek kullanımlık, projeye bağlı ticket (32 rastgele bayt, yalnızca hash'i saklanır); WebSocket URL'inde bu kullanılır.
- **LISTEN refcount:** `PgListener` yalnızca aktif abonesi olan projede açılır, son abone gidince 30 sn sonra kapanır; ayrı ve sert `listen_budget`.
- **Gruplu okuma:** bildirim yalnızca birincil anahtarı taşır; aboneler yetki parmak izine göre gruplanır, grup başına tek okuma (`pk = ANY($1)`), olaylar 20-50 ms birleştirilir.
- **DELETE:** trigger eski satırı `qala.change_log`'a yazar; yetki bu kopya üzerinden değerlendirilir. Aynı tablo webhook kaynağı ve devam noktasıdır.
- **Geri basınç:** abone başına sınırlı kuyruk (`tokio::sync::mpsc` kapasitesi); dolunca olaylar atılır ve resync sinyali gider. Teslim garantisi: en fazla bir kez + resync.
- **NOTIFY kuyruğu:** `pg_notification_queue_usage()` izlenir ve alarm kurulur; dolarsa kümedeki yazmalar hata alır. LISTEN bağlantısı uzun transaction'da tutulmaz.
- **Çok düğüm:** veri değişiklikleri NOTIFY ile zaten tüm düğümlere ulaşır; presence ve broadcast için `UNLOGGED` tablo + heartbeat (Valkey opsiyonel).
- **Yetki değişimi:** token WebSocket üzerinden yenilenir; politika değişince veya kullanıcı banlanınca abonelik düşer.

### Storage

- Yükleme: bekleyen satır → akışlı yazma (dosya belleğe alınmaz) → tamamlama; kota aynı transaction'da atomik düşülür.
- Yetim dosya temizliği ve S3 multipart lifecycle kuralı; proje silinince bloblar outbox ile temizlenir.
- Ağ hataları: tekrar deneme `object_store`'un kendi `RetryConfig`'i ile, zaman aşımı istemci ayarlarıyla yapılır; `StorageBackend`'e ayrı `tower` katmanı sarılmaz. Süre sınırı uzun akışlı yükleme ve indirmeleri kesmemelidir; varsayılanlar kod yazılırken doğrulanır.
- Yerel disk yalnızca tek düğüm; çok düğümde S3 uyumlu depo zorunlu.
- Public bucket'lar ayrı, çerezsiz alan adından; `nosniff`; SVG ve HTML `attachment` olarak.
- Yol kontrolü (`../`, null bayt, unicode normalizasyonu); private nesnelerde `Cache-Control: no-store`; imzalı URL ile indirmede yetki yeniden kontrol edilir; imzalar HMAC-SHA256.
- Dosya işleme hattı ve adaptörler "Entegrasyonlar ve eklenti sistemi" bölümünde.

### WASM eklentileri

- **Olaylar:** `before_signup`, `after_signup`, `before_insert:<tablo>`, `before_update:<tablo>`, özel endpoint'ler (`/v1/fn/{ad}`) ve dosya işleme adımları.
- **Limitler:** çağrı başına fuel, en fazla 16 MB bellek (manifestte artırılabilir), epoch kesmesiyle süre sınırı.
- **Yetki modeli:** yalnızca manifestte izin verilen host fonksiyonları: `qala.query()` (çağıranın `Ctx`'i ve RLS'si ile), `qala.fetch()` (yalnızca izinli alan adlarına ve `qala-egress` SSRF korumasından geçerek), `qala.log()`.
- **`qala.query()` ham SQL kabul etmez** (karar): Data API sorgu dilini ve gövdesini alır; `qala-query` ayrıştırır, adlar şema önbelleğinden `Ident`'e çevrilir ve parametreli SQL üretilir. Fonksiyon çağrısı yalnızca `/v1/rpc` izin listesi ve kurallarıyla yapılır. Hiçbir host fonksiyonu SQL metni almaz: `ScopedTx` içinde tek bir salt okunur ifade bile `set_config('role', ...)` ile `service` rolüne çıkabilir.
- wasmtime havuzlu bellek ayırıcısı ve önceden derlenmiş modüller; `hooks` feature kapalıyken wasmtime binary'ye girmez.

#### Kum havuzu sertleştirmesi (karar: deny-by-default)

- **Core eklentilere WASI bağlanmaz.** `Linker` boş başlar; yalnızca manifestte izin verilen host fonksiyonları `func_wrap` ile eklenir. Dosya sistemi, ortam değişkeni, argüman, stdio ve soket erişimi yoktur. Tanımsız import isteyen modül yüklenmez. Hook SDK'nın hedefi bu yüzden `wasm32-unknown-unknown`'dır.
- **WASI gerekirse** (Y26 component yolu): bağlam boş `WasiCtxBuilder::new()` ile kurulur; `inherit_*`, `preopened_dir`, `env` / `args`, TCP / UDP ve ad çözümleme açılmaz. Bunlardan birini açmak ayrı bir tasarım kararı ve manifest izni ister.
- **Her `Store` için limit zorunlu:** fuel, epoch süresi ve bellek. Değerler manifestten gelir, sunucudaki üst sınırı aşamaz.
- **Kullanılmayan özellikler kapalı:** SIMD ve relaxed SIMD. Reference types **açık kalır**: Rust 1.82 ve sonrası wasm hedeflerinde varsayılan olarak üretir; kapatmak bu derleyiciyle yazılan eklentileri bozabilir.

```rust
let mut config = Config::new();
config.consume_fuel(true);
config.epoch_interruption(true);                  // ayrı bir görev engine.increment_epoch() çağırır
config.wasm_simd(false);
config.wasm_relaxed_simd(false);

// Her çağrıda:
// limits = StoreLimitsBuilder::new().memory_size(max_memory).memories(1).instances(1)
//              .trap_on_grow_failure(true).build();
store.limiter(|s| &mut s.limits);
store.set_fuel(max_fuel)?;                        // ayarlanmazsa 0: hemen trap
store.set_epoch_deadline(deadline_ticks);         // ayarlanmazsa hemen trap
```

Kum havuzu bu ayarlara ek olarak sürüm sabitlemesine (D5) dayanır: fuel ve epoch, derleyici hatasından doğan kaçışları durdurmaz. Güvenilmeyen çok kiracılı kurulumlar için süreç izolasyonu Y27'dedir.

### `qala` Postgres uzantısı (pgrx, opsiyonel)

- **Hızlı RLS yardımcıları:** `auth.uid()` ve `auth.claims()` claim JSON'unu transaction başına bir kez ayrıştırır.
- **SQL'den güvenlik denetimi:** `SELECT * FROM qala.lint();` panel ile aynı kuralları (FORCE RLS, WITH CHECK, security\_invoker, kolon yetkileri) çalıştırır.
- **Kabul edilmiş riskin kapatılması (v0.2 sonrası):** `request.jwt.claims` ayarı SQL ile değiştirilebilir. Uzantı, Qala'nın imzaladığı claim'leri doğrulayarak bu riski kapatabilir; Uzantısız kurulumda bu ancak daha yavaş bir SQL fonksiyonuyla mümkündür.
- **SQL içinden rate limit (Faz 6):** `qala.check_rate(key, rate, burst)`.
- **Geri dönüş:** uzantı kurulamıyorsa (çoğu yönetilen Postgres) aynı adlı saf SQL fonksiyonları kurulur; davranış aynı, yalnızca daha yavaş.

### Qala Console, SDK ve CLI

- Yönetim arayüzü ayrı bir uygulamadır (Qala Console) ve Qala'ya yalnızca Management API üzerinden bağlanır; ayrıntılar "Ayarlar ve Management API" bölümünde. SQL konsolu salt okunurdur, ayrı `p_<id>_sql` bağlantısıyla çalışır ("Serbest SQL yolu"); tehlikeli komutlar kapalı, her sorgu audit'e.
- SQL konsolunda `COPY ... PROGRAM`, `dblink` ve güvensiz PL dilleri kapalıdır.
- Konsol içeriği: projeler, tablo editörü, kullanıcılar, politika oluşturucu, kolon yetkileri, tüm ayarlar, API anahtarları, gelen kutusu, `qala doctor` raporu. Dil: Türkçe, Azerbaycanca, İngilizce.
- API tipleri `qala-types` içinde; `ts-rs` SDK ve konsol için TypeScript tiplerini üretir. SDK token yenilemeyi, realtime ticket'ını ve resync'i kendisi yönetir.
- CLI: `qala serve`, `qala migrate`, `qala project create`, `qala keys create`, `qala admin create`, `qala settings pull / diff / push`, `qala gen types`, `qala doctor`.

## Bot koruması ve herkese açık formlar

İletişim formu gibi oturumsuz yazma noktaları için katmanlı bir bot koruması var; varsayılan olarak üçüncü bir hizmete bağlı değildir. Aynı koruma kayıt, şifre sıfırlama, magic link ve herkese açık tablolara yazma için de kullanılır. Crate'ler: `qala-abuse` ve `qala-forms`.

### Forms modülü

- **Form tanımı panelde:** alanlar ve doğrulama kuralları, hedef (`qala.form_submissions` veya kullanıcının tablosu), bildirim (e-posta, webhook), izinli origin'ler.
- **Uç noktalar:** `GET /v1/forms/{form}/challenge` (imzalı token + PoW görevi), `POST /v1/forms/{form}` (gönderim).
- **Siteye bağlama:** `qala.forms.submit('iletisim', { ad, eposta, mesaj })` veya SDK'sız sade HTML formları için `qala-forms.js` betik.
- **Saklama ve bildirim:** partition'lı tablo, 90 gün; panelde gelen kutusu ve spam kutusu; bildirimler outbox ile, başlık enjeksiyonuna karşı temizlenmiş `Reply-To` ve konu.

### Katmanlı bot koruması

| Katman | Nasıl çalışır | Neyi durdurur |
| --- | --- | --- |
| 1. İmzalı form token'ı | HMAC imzalı {form, zaman, nonce}; 3 sn'den hızlı gönderim reddedilir, 2 saatten eski token geçersiz, nonce tek kullanımlık | Basit betikler, tekrar gönderim |
| 2. Honeypot alanı | Görünmez alan doluysa spam kutusuna | Körlemesine dolduran botlar |
| 3. Proof-of-work (ALTCHA uyumlu) | Tarayıcı Web Worker'da SHA-256 görevi çözer; zorluk risk skoruna göre artar; çerez ve üçüncü taraf yok | Toplu gönderimi pahalılaştırır |
| 4. Rate limit | IP, form ve e-posta başına GCRA (`governor`) | Sel saldırıları |
| 5. İçerik kontrolleri | Bağlantı sayısı sınırı, engelli kelimeler, tek kullanımlık e-posta alan adları, tekrar eden içerik hash'i | Spam içerik |
| 6. Opsiyonel CAPTCHA | `CaptchaVerifier` trait'i: Cloudflare Turnstile, hCaptcha, reCAPTCHA adaptörleri; doğrulama `qala-egress` üzerinden | Yüksek riskli trafikte ek kanıt |

- **Risk skoru:** sinyaller birleşip karar verir: kabul, daha zor PoW, CAPTCHA, spam kutusu veya ret. Şüpheli gönderim silinmez, spam kutusunda bekler.
- **Varsayılan:** katman 1-5 açık, CAPTCHA kapalı; veri üçüncü tarafa gitmez. JavaScript'siz gönderim daha sıkı limitle kabul edilir ve spam kutusuna düşer. IP'ler günlük tuzla hash'lenir.

### Rust'a özgü uygulama

- `ChallengeToken` tipi yalnızca doğrulayıcı tarafından kurulabilir; korumalı uçların handler'ı parametre olarak `Verified<ChallengeToken>` ister. Herkese açık yazma uçları yalnızca `public_write()` router yardımcısıyla kaydedilir; bu yardımcı yalnızca bu parametreyi alan handler'ı kabul eder, korumasız handler verilirse kod derlenmez.
- HMAC ve PoW karşılaştırmaları sabit zamanlı (`subtle` crate'i); PoW doğrulaması `sha2` ile tek hash, sunucuya maliyeti mikro saniyeler mertebesinde.
- Kullanıcıya özel spam kuralları WASM eklentisi olarak yazılabilir (yeni eklenti türü: `abuse-check`); eklenti yalnızca bir risk puanı döndürür, kararı çekirdek verir.

### Aynı korumayı kullanan diğer noktalar

- **Kayıt, şifre sıfırlama, magic link, anonim giriş:** imzalı token + PoW + rate limit + tek kullanımlık e-posta kontrolü; aynı adrese saatte en fazla 3 doğrulama / sıfırlama e-postası.
- **Hesap tespiti:** kayıt ve sıfırlama yanıtları kullanıcı var olsun ya da olmasın aynı.
- **Kimlik bilgisi doldurma:** IP + e-posta rate limit; isteğe bağlı sızdırılmış şifre kontrolü (Have I Been Pwned k-anonymity; varsayılan kapalı).
- **Herkese açık tabloya yazma ve dosya yükleme:** tabloya veya bucket'a "bot koruması gerekli" işareti; istek geçerli challenge token'ı ister.
- **Panelde "Kötüye kullanım" ekranı:** engellenen istekler, spam oranı, katman bazlı istatistik.

## Ek özellikler (v2.1)

Rakip araştırmasından sonra eklenen on bir özellik. İlk beşi v0.1'e girer; diğerleri v0.2'nin kapsamıdır. Fazlara dağılımı Yol haritası bölümündeki tabloda.

### 1. Passkey (WebAuthn) ile parolasız giriş

- Passkey kaydı ve girişi; kullanıcı adı girmeden giriş (discoverable credential). Parola isteğe bağlıdır: hesap yalnızca passkey ile de oluşturulabilir.
- Passkey oltalamaya (phishing) dayanıklı olduğu için MFA olarak da sayılır.
- Tablo `auth.webauthn_credentials`: credential id, açık anahtar, imza sayacı, transport'lar, AAGUID, kullanıcının verdiği ad, son kullanım.
- RP ID projenin alan adıdır; birden fazla origin izin listesiyle desteklenir.
- Hesap kurtarma: e-posta doğrulaması + ikinci passkey eklemeye yönlendirme; panelde kullanıcının passkey'lerini listeleme ve iptal.
- SDK conditional UI'ı destekler (`autocomplete="username webauthn"`), Faz 4.
- Kütüphane: webauthn-rs (MPL-2.0, `deny.toml`'da izinli).

### 2. Apple ve Google ile yerel (native) giriş

- Mobil uygulama, cihazdaki Apple / Google girişinden aldığı kimlik token'ını gönderir: `POST /v1/auth/token?grant_type=id_token` (sağlayıcı, token, nonce). Tarayıcı yönlendirmesi yok.
- Sunucu token'ı sağlayıcının JWKS'i ile doğrular: imza, `iss`, `aud` (uygulamanın client id'si), `exp`, `nonce`.
- Apple e-postayı yalnızca ilk girişte verir; o anda saklanır. "E-postamı gizle" relay adresleri desteklenir.
- Hesap bağlama kuralı OAuth ile aynı: yalnızca doğrulanmış e-postayla.

### 3. Zamanlanmış işler (cron) ve kuyruklar

- **Cron:** `qala.cron_jobs` (ad, cron ifadesi, zaman dilimi, hedef, açık / kapalı) ve partition'lı `qala.job_runs` (14 gün). Hedef bir SQL fonksiyonu, webhook veya WASM eklentisi olabilir. En kısa aralık 1 dakika.
- **Zamanlayıcı Qala'nın içinde:** lider kilidiyle çok düğümde tek kez çalışır. pg\_cron gerektirmediği için uzantı kurdurmayan yönetilen Postgres'te de çalışır.
- **Kuyruklar:** `send`, `read` (görünürlük süresiyle), `delete`, `archive`; `FOR UPDATE SKIP LOCKED`, tekrar deneme sayısı, dead-letter. Erişim RLS ile. SDK: `qala.queue('emails').send({...})`. pgmq kuruluysa opsiyonel adaptör olarak kullanılabilir.
- Altyapı Faz 0'daki outbox ve işçi crate'inin (`qala-jobs`) kullanıcıya açılmış hâlidir; yeni bir motor yazılmaz.
- Panelde iş listesi, son çalışmalar, hata logları ve "şimdi çalıştır" düğmesi.

### 4. AI ajanları için MCP sunucusu

- Binary'ye gömülü `/mcp` ucu (Streamable HTTP). Claude, Cursor gibi araçlar projeye bağlanıp şema tasarlayabilir.
- **Okuma araçları (varsayılan):** tablo ve kolon listesi, politika okuma, ayrı `p_<id>_sql` bağlantısıyla salt okunur SQL (5 sn sınır; "Serbest SQL yolu"), `qala doctor` raporu, log arama, doküman arama.
- **Yazma araçları (ayrı kapsam):** migration uygulama, tablo açma, politika oluşturma. Prodüksiyon projelerinde varsayılan kapalı; açıksa her yazma panelde onay ister.
- **Kimlik:** proje bazlı, kapsamlı (`mcp:read` / `mcp:write`) ve kısa ömürlü yönetim token'ı; her çağrı audit'e yazılır.
- **Prompt injection'a karşı:** tablo içerikleri araç çıktısında "veri" olarak işaretlenir; satır sayısı ve çıktı boyutu sınırlıdır.

### 5. Zamanlanmış yedekleme ve kendini güncelleme

- **`qala backup`:** proje başına `pg_dump` (custom format) + storage manifest, zstd ile sıkıştırılır, age ile şifrelenir, S3 uyumlu depoya veya diske yazılır. Zamanlama cron modülünden; rotasyon varsayılanı 7 günlük + 4 haftalık + 12 aylık. Geri yükleme `qala restore`.
- Küçük kurulumlar için yeterlidir; büyük kurulumlarda PITR önerisi geçerliliğini korur.
- **`qala update`:** yeni sürümü indirir, imzasını doğrular, önce yedek alır, migration uyumunu kontrol eder, sonra yeniden başlatır. Önceki binary geri dönüş için saklanır. Docker kurulumunda kapalıdır (imaj güncellenir).

### 6. Mesajlaşma: e-posta, SMS, push

- `Messenger` adaptörleri: e-posta (SMTP + HTTP API'li sağlayıcılar), SMS (Azerbaycan ve Türkiye'deki yerel sağlayıcılar + global sağlayıcılar), push (FCM HTTP v1, APNs), opsiyonel WhatsApp Business.
- Konu (topic) ve abone modeli; cihaz token kaydı (`messaging.devices`); çok dilli şablonlar (tr, az, en); zamanlanmış gönderim (cron); teslim durumu ve tekrar deneme (outbox).
- **SMS dolandırıcılığına karşı (SMS pumping):** ülke izin listesi, numara ve IP başına limit, proje başına günlük SMS kotası, bot koruması zorunlu.
- Numara öneki / aralık engelleme listesi panelde. Opsiyonel sağlayıcı dolandırıcılık sinyali varsayılan kapalıdır (numaralar üçüncü tarafa gider); tek başına ret nedeni değil, risk skoruna girdidir.
- Auth'a bağlantı: SMS ve WhatsApp ile tek kullanımlık kod (giriş veya MFA).

### 7. Mobil uygulama doğrulaması (attestation)

- `AttestationVerifier` adaptörleri: Android Play Integrity, iOS App Attest / DeviceCheck. Web'de bunun yerine bot koruması kullanılır.
- Akış: mobil SDK doğrulama alır → `POST /v1/attest` → Qala kısa ömürlü (1 saat) bir uygulama token'ı verir → istekler bu token'ı taşır.
- Proje ayarı: önce **izleme modu** (yalnızca loglar), trafik incelendikten sonra **zorunlu mod**. Geliştirme ve CI için debug token'ları.
- Play Integrity: SDK, standard request ve remediation dialog kodlarını destekler; minimum Android API 23 SDK dokümanında belirtilir.
- Tüm kötüye kullanımı durdurmaz; rate limit ve RLS'nin yerine geçmez, üstüne eklenir.

### 8. Takımlar ve organizasyonlar

- Tablolar: `auth.teams`, `auth.team_members` (rol), `auth.invitations` (hash'li token, e-posta, süre).
- Roller: owner, admin, member, viewer + projeye özel roller. Son owner silinemez; sahiplik devri var.
- Üyelik JWT'ye konmaz (token şişer ve bayatlar). Bunun yerine politika yardımcıları: `auth.is_member(team_id)`, `auth.has_role(team_id, 'admin')`; `STABLE` ve sorgu başına bir kez çalışacak şekilde sarılır.
- Hazır politika şablonu: "takım üyeleri okur, adminler yazar". Davet e-postası mesajlaşma modülüyle gider.

### 9. Şifreli kolonlar

- Panelde kolon "şifreli" işaretlenir (örneğin kimlik numarası, telefon). Değer AES-256-GCM ile proje veri anahtarıyla şifrelenip `bytea` olarak saklanır; veri anahtarı ana anahtarla sarılıdır.
- API yalnızca yetkili role çözülmüş değeri döndürür. Veritabanı dökümü sızsa bile bu kolonlar okunamaz.
- Eşitlik araması için opsiyonel "kör indeks" kolonu (HMAC). Sıralama ve aralık sorgusu desteklenmez; bu sınır panelde açıkça yazılır.
- Her şifreli değer sürüm / algoritma baytı ve anahtar kimliği taşır; ileride algoritma değişimi mümkündür, şimdilik ikinci algoritma yoktur.
- Rastgele nonce'lu AES-GCM'de anahtar başına şifreleme sayısı sınırlıdır (NIST SP 800-38D: 2³²); sayaç tutulur ve sınıra yaklaşmadan anahtar döndürülür.
- Anahtar rotasyonu: yeni veri anahtarı + arka planda yeniden şifreleme işi. KVKK için kullanıcı başına anahtar silme (crypto-shredding) ileride bu altyapı üzerine kurulur.

### 10. Güvenlik duvarı kuralları

- Proje başına IP / CIDR izin ve engel listeleri; ilk kontrol olarak, rate limit'ten önce, bellekte çalışır.
- Ülke bazlı kurallar için opsiyonel DB-IP Lite veritabanı (CC BY 4.0).
- DB-IP Lite `.mmdb` dosyası `maxminddb` crate'i ile okunur; atıf (CC BY 4.0) gösterilir, dosya `qala-housekeeping` ile aylık güncellenir (indirme `qala-egress` üzerinden). CIDR ve prefix ağacı crate'i kod yazılırken seçilir.
- Hazır şablonlar: "yönetim paneli yalnızca ofis IP'sinden", "kayıt yalnızca seçili ülkelerden", "bu IP aralığını engelle".

### 11. Geliştirici deneyimi

- **OpenAPI 3.1:** şemadan otomatik `/v1/openapi.json`; panelde API gezgini.
- **`qala db pull / diff / push`:** şemayı SQL migration dosyalarına çeker, fark üretir, yıkıcı değişiklikte onay ister.
- **Önizleme kopyası (branch):** `qala project branch`; yalnızca şema veya şema + veri; süre dolunca otomatik silinir.
- **İçe aktarma:** `qala import supabase | pocketbase`. Kullanıcıların bcrypt hash'leri korunur ve ilk girişte Argon2id'ye yeniden hash'lenir; tablolar ve storage taşınır.

### Rust'ta uygulama

| # | Özellik | Rust'ta uygulama |
| --- | --- | --- |
| 1 | Passkey (WebAuthn) | webauthn-rs (MPL-2.0, `deny.toml`'da izinli); kayıt ve doğrulama durumu tipli (`PasskeyRegistration` / `PasskeyAuthentication`) |
| 2 | Apple / Google yerel giriş | Sağlayıcı JWKS'i `ArcSwap` önbelleğinde; `VerifiedIdToken` yalnızca doğrulayıcıdan çıkar |
| 3 | Cron ve kuyruklar | `qala-jobs` üzerine `qala-cron`; zamanlayıcı tokio görevi, lider kilidiyle tek düğümde |
| 4 | MCP sunucusu | Resmi Rust MCP SDK'sı; SQL aracı `SandboxTx` ile `p_<id>_sql` bağlantısında çalışır |
| 5 | Yedekleme ve güncelleme | age crate (MIT / Apache-2.0); Docker kurulumunda `update` kapalı |
| 6 | Mesajlaşma | `Messenger` trait'i, adaptörler ayrı feature (`sms`, `push`) |
| 7 | Mobil attestation | `AttestationVerifier` trait'i; `Ctx` içinde opsiyonel `AttestedApp` |
| 8 | Takımlar | Roller `TeamRole` enum'u; pgrx uzantısı kuruluysa üyelik kontrolü transaction başına önbelleklenir |
| 9 | Şifreli kolonlar | aes-gcm crate (RustCrypto); değer `Encrypted<T>` tipinde taşınır, çözme yalnızca `DecryptCapability` olan rolle mümkün; düz metnin yanlışlıkla serileştirilmesi derlenmez |
| 10 | Güvenlik duvarı | Bellekte prefix ağacı; ilk `tower::Layer` |
| 11 | Geliştirici deneyimi | OpenAPI şeması `qala-types` tiplerinden üretilir; parola doğrulayıcı bcrypt'i yalnızca okuma için kabul eder |

## Ayarlar ve Management API (v2.2)

Qala'daki her davranış bir ayardır ve tümü, Qala'ya bağlanan ayrı bir arayüz olan **Qala Console** üzerinden değiştirilir. Qala binary'si arayüz içermez; yalnızca API sunar.

### Mimari

- **Management API (`/admin/v1/...`):** konsolun yaptığı her şey bir API çağrısıdır. Aynı API'yi CLI, MCP sunucusu ve ileride bir Terraform sağlayıcısı kullanır; konsolun özel bir arka kapısı yoktur.
- **Qala Console:** ayrı bir Svelte uygulaması. Statik dosya olarak herhangi bir yerde, Qala'dan farklı bir alan adında barındırılır. Tek konsoldan birden fazla Qala sunucusu yönetilebilir.
- **Kimlik:** admin oturumu (Argon2id + zorunlu MFA, passkey önerilir) veya kapsamlı yönetim token'ı (alan × okuma / yazma, proje bazlı, süreli). Konsolun origin'i sunucu ayarında izin listesindedir; çerez `__Host-` önekli ve CSRF korumalı.
- **Yönetim rolleri:** sunucu sahibi, proje admin'i, proje geliştiricisi (ayarları okur, şemayı değiştirir), salt okunur. Her ayar alanı rol bazlı kilitlenebilir.

### Ayar modeli

- **Tipli kayıt defteri (registry):** her ayar kodda bir kez tanımlanır: anahtar (`auth.password.min_length`), tip, varsayılan, izinli aralık, kapsam, uygulanma biçimi (anında / yeniden başlatma), güvenlik sınıfı, açıklama (tr / az / en).
- **Konsol formları otomatik:** `GET /admin/v1/settings/schema` kayıt defterini JSON Schema olarak döndürür; konsol formları bundan üretir. Sunucuya yeni bir ayar eklendiğinde konsolu değiştirmek gerekmez.
- **Kapsam hiyerarşisi:** sunucu → proje → kaynak (tablo, bucket, form, endpoint). Alt kapsam üsttekini ezer; konsol her değerin nereden geldiğini gösterir.
- **Saklama:** meta veritabanında `settings` (kapsam, anahtar, değer, sürüm) ve `settings_history` (kim, ne zaman, eski ve yeni değer, gerekçe).
- **Değişiklik akışı:** doğrulama → sürüm kontrolü (`If-Match`; iki admin birbirinin değişikliğini ezmez) → yazma → NOTIFY → tüm düğümler bellek snapshot'ını yeniler → audit. Ayarların çoğu yeniden başlatma olmadan anında etkili olur.
- **Önizleme ve geri alma:** kaydetmeden önce etkisi gösterilir; her ayar geçmişteki bir sürüme tek adımda döndürülebilir.
- **Ayarlar kod olarak:** `qala settings pull / diff / push` ile YAML; geliştirme ortamından prodüksiyona kopyalama.
- **Gizli değerler** (SMTP şifresi, OAuth secret, S3 anahtarı): yalnızca yazılabilir, zarf şifreli saklanır; konsolda yalnızca "ayarlı" ve son 4 karakter görünür.
- **Önyükleme ayarları** (veritabanı adresi, ana anahtar, port): veritabanından önce gerektiği için yalnızca ortam değişkeni veya dosyadan okunur; konsolda salt okunur görünür.

### Rust'ta uygulama

Ayarlar metin anahtarlarla değil, tipli yapılarla tanımlanır. JSON Schema, sınırlar ve güvenlik tabanları aynı tanımdan üretilir; konsol formları `GET /admin/v1/settings/schema` çıktısından otomatik oluşur.

```rust
#[derive(Settings, Serialize, Deserialize, JsonSchema)]   // schemars (MIT) ile JSON Schema
pub struct PasswordSettings {
    #[setting(default = 15, range = 8..=64, floor = 15, floor_with_mfa = 8, scope = "project")]
    pub min_length: u8,
    #[setting(default = 128, range = 64..=1024, floor_min = 64)]
    pub max_length: u16,
    #[setting(default = false, unsafe_if = true)]          // açmak güvenlik tabanı aşımı
    pub require_char_classes: bool,
}

// Okuma kilitsizdir: modüller ArcSwap<Settings> üzerinden tipli değer alır.
let min = settings.load().project(pid).password.min_length;
```

- Kullanım yerlerinde metin anahtar olmadığı için yanlış yazılmış bir ayar adı derlenmez.
- Güvenlik tabanı aşımı ayrı bir tipten geçer: `UnsafeOverride` yalnızca MFA ile yeniden doğrulanmış bir admin oturumu ve yazılı gerekçeyle kurulabilir.
- Bir ayarın adı migration yazılmadan değiştirilirse ayar test paketi başarısız olur.

### Güvenlik tabanları

Tüm ayarlar değiştirilebilir. Güvenliği düşüren yöndeki ayarların bir taban değeri vardır; tabanın altına inmek mümkündür ama bilinçli bir adım ister: MFA ile yeniden doğrulama ve yazılı gerekçe. Sonrasında konsolda kalıcı kırmızı uyarı görünür, `qala doctor` WARN verir, değişiklik audit'e yazılır ve sunucu sahibine e-posta gider.

| Ayar | Varsayılan | Güvenlik tabanı |
| --- | --- | --- |
| Parola minimum uzunluğu | 15 | 15; MFA zorunluysa 8 |
| Parola maksimum uzunluğu | 128 | En az 64 |
| Karakter türü zorunluluğu | Kapalı | Açmak taban aşımıdır (NIST'e aykırı) |
| Admin hesaplarında MFA | Zorunlu | Kapatmak taban aşımıdır |
| Access token süresi | 15 dk | En fazla 60 dk |
| Refresh tolerans penceresi | 30 sn | En fazla 60 sn |
| Argon2id bellek parametresi | 19 MiB | En az 19 MiB |
| Ardışık başarısız deneme kilidi | 100 | En fazla 100 (NIST üst sınırı) |
| Herkese açık formlarda bot koruması | Katman 1-5 açık | En az imzalı token + rate limit |
| `statement_timeout` | 8 sn | En fazla 60 sn |
| Audit saklama süresi | 90 gün | En az 30 gün |

### Ayar olmayan kurallar (mimari değişmezler)

Bunlar bir değer değil, kodun yapısıdır. Bir ayarla kapatılabilselerdi tasarımın güvenlik iddiası geçersiz olurdu; bu yüzden konsolda görünmezler:

- veritabanına yalnızca tek kapıdan (`ScopedTx`) erişim;
- açılan tabloda `FORCE ROW LEVEL SECURITY`;
- yalnızca parametreli SQL;
- `role` claim'inin istemciden kabul edilmemesi;
- parolaların ve token'ların yalnızca hash olarak saklanması;
- proje önekli roller ve `REVOKE CONNECT FROM PUBLIC`;
- HS256 (paylaşılan gizli anahtarlı JWT) sunulmaz.

Bu kurallar tiplerle zorlandığı için bir ayarla kapatılmaları zaten mümkün değildir.

### Ayar kataloğu (özet)

| Alan | Örnek ayarlar |
| --- | --- |
| Auth | Kayıt açık / kapalı, e-posta doğrulama zorunluluğu, access ve refresh süreleri, tolerans penceresi, anonim giriş, OAuth sağlayıcıları, passkey RP ayarları |
| JWT | İmza algoritması (EdDSA veya ES256), anahtar rotasyon periyodu, **harici JWT sağlayıcıları** (Clerk, Auth0, Keycloak, Firebase: JWKS adresi, beklenen `iss` ve `aud`, kullanıcı kimliği claim'i; bu token'lar doğrulanıp `auth.uid()`'e bağlanır) |
| Parola | Minimum / maksimum uzunluk, kara liste ekleri, HIBP, kilit eşiği, Argon2 parametreleri, pepper |
| MFA | Zorunluluk (herkes, adminler, rol bazlı), izinli yöntemler |
| Data API | Satır, gövde ve süre limitleri, embed derinliği, `int8` biçimi, filtresiz yazma onayı |
| Rate limit | Tüm kurallar (IP, proje, anahtar, kullanıcı, endpoint), güvenilir proxy listesi |
| Bot koruması | Katmanlar, PoW zorluğu, CAPTCHA sağlayıcısı, içerik kuralları |
| Realtime | Ticket süresi, abone kuyruk boyutu, listen bütçesi |
| Storage | Backend'ler, kotalar, bucket işleme hatları, imzalı URL süresi |
| Bağlantılar | Global bütçe, proje başına üst sınır, boşta kapanma süresi |
| Saklama süreleri | Audit, webhook teslimleri, `change_log`, form gönderimleri, `job_runs` |
| Diğerleri | Mesajlaşma, cron, yedekleme, güvenlik duvarı, CORS, e-posta şablonları, dil |

## Entegrasyonlar ve eklenti sistemi

Depolama, sıkıştırma, görsel işleme, virüs taraması, e-posta gibi her dış yetenek bir **adaptör** olarak takılır. Çekirdek kod hiçbir sağlayıcıyı doğrudan bilmez; yalnızca trait'leri bilir.

### Üç bağlanma yolu

| Yol | Nasıl eklenir | Ne için uygun | Güvenlik |
| --- | --- | --- | --- |
| Yerleşik adaptör | Rust trait uygulaması, Cargo feature ile derlenir; panelde ayarla seçilir | S3, SMTP, zstd, görsel işleme gibi yaygın ihtiyaçlar | Kod Qala'nın kendisi, en hızlı yol |
| WASM eklentisi | `.wasm` dosyası + `qala-plugin.toml` manifesti; panelden veya `qala plugin add` ile yüklenir, yeniden derleme yok | Özel dönüşümler: filigran, özel sıkıştırma, içerik doğrulama | Kum havuzu; yalnızca manifestte izin verilen yetenekler |
| Harici işçi | Postgres iş kuyruğunu dinleyen ayrı bir süreç, her dilde yazılabilir | Ağır işler: video dönüştürme (ffmpeg), OCR, PDF üretme | Ayrı süreç; yalnızca kendi iş tablosuna erişir |

### Adaptör noktaları

| Nokta (trait) | Hazır uygulamalar | Crate |
| --- | --- | --- |
| `StorageBackend` | Yerel disk, AWS S3, Cloudflare R2, MinIO, Google Cloud Storage, Azure Blob | object\_store |
| `Compressor` | zstd, brotli, gzip | zstd, brotli, flate2 |
| `FileProcessor` | Görsel yeniden boyutlandırma ve WebP/AVIF dönüşümü, EXIF temizleme, küçük resim | image |
| `ContentInspector` | MIME tespiti (dosya içeriğinden), boyut ve uzantı kuralları | infer |
| `VirusScanner` | ClamAV (`clamd` TCP protokolü) | küçük yerleşik istemci |
| `Mailer` | SMTP, HTTP tabanlı e-posta API'leri | lettre, reqwest |
| `RateStore` | Bellek, Postgres, Valkey | governor, sqlx |
| `JobQueue` | Postgres (`FOR UPDATE SKIP LOCKED`) | sqlx |
| `TelemetryExporter` | Prometheus, OpenTelemetry | metrics, opentelemetry |

Her proje kendi adaptörlerini seçebilir: blog projesi dosyalarını yerel diskte, mağaza projesi R2'de tutabilir.

### Dosya işleme hattı (bucket başına)

Her bucket için panelde sıralı bir hat tanımlanır. Hat akış üzerinde çalışır; dosya tamamen belleğe alınmaz.

1. **Denetim:** boyut sınırı, gerçek MIME tipinin içerikten tespiti, izinli türler.
2. **Tarama (opsiyonel):** ClamAV; virüslü dosya reddedilir ve audit log'a düşer.
3. **Dönüşüm:** görsel boyutlandırma, format dönüşümü, EXIF temizleme veya bir WASM eklentisi.
4. **Sıkıştırma:** yalnızca sıkıştırılabilir türlerde (metin, JSON, CSV, SVG). Zaten sıkıştırılmış türler (JPEG, PNG, MP4, ZIP) atlanır.
5. **Yazma:** seçili `StorageBackend`'e.
6. **Arka plan işleri:** küçük resim, video dönüşümü gibi uzun işler kuyruğa atılır; yükleme hemen döner, iş bitince realtime olayı ve webhook gönderilir.

Örnek bucket ayarı:

```toml
[buckets.avatars]
backend   = "r2-main"
max_size  = "5MB"
allow     = ["image/jpeg", "image/png", "image/webp"]
pipeline  = ["scan:clamav", "image:strip-exif", "image:resize(1024)", "image:to-webp"]
variants  = { thumb = "image:resize(128)" }

[buckets.exports]
backend   = "local"
pipeline  = ["compress:zstd"]
```

### Teslim taraflı özellikler

- **HTTP sıkıştırma:** tüm API yanıtları `tower-http` CompressionLayer ile istemcinin desteklediği biçimde (zstd, br, gzip) sıkıştırılır.
- **Sıkıştırılmış saklanan dosyalar:** istemci destekliyorsa olduğu gibi `Content-Encoding` ile gönderilir, desteklemiyorsa akış sırasında açılır.
- **Anında görsel varyantı:** `/v1/storage/render/{bucket}/{yol}?preset=thumb`. Yalnızca tanımlı preset'ler kabul edilir (keyfi boyut DoS'a açık olur); üretilen varyant önbelleğe yazılır.
- **Toplu indirme:** bir klasör, belleğe alınmadan akışlı ZIP olarak indirilebilir.

Güvenlik notları: adaptörlerin, webhook'ların ve eklentilerin tüm dış istekleri `qala-egress` istemcisinden geçer (özel, loopback ve link-local adresler reddedilir, DNS sonucu sabitlenir, her yönlendirmede yeniden kontrol edilir). Yerel disk adaptörü yalnızca tek düğümlü kurulumda kullanılabilir. Public bucket'lar API'den ayrı, çerezsiz bir alan adından sunulur.

### Rust'ta adaptör sözleşmesi

```rust
#[async_trait]
pub trait StorageBackend: Send + Sync {
    async fn put(&self, key: &ObjectKey, body: ByteStream, meta: &ObjectMeta) -> Result<PutResult, StorageError>;
    async fn get(&self, key: &ObjectKey, range: Option<ByteRange>) -> Result<ByteStream, StorageError>;
    async fn delete(&self, key: &ObjectKey) -> Result<(), StorageError>;
    async fn presign(&self, key: &ObjectKey, op: PresignOp, ttl: Duration) -> Result<Url, StorageError>;
}

#[async_trait]
pub trait FileProcessor: Send + Sync {
    fn id(&self) -> &'static str;                       // "image:resize"
    fn accepts(&self, mime: &Mime) -> bool;
    async fn process(&self, input: ByteStream, ctx: &ProcessCtx) -> Result<ProcessOutput, ProcessError>;
}
```

Yeni bir sağlayıcı eklemek = bu trait'lerden birini uygulayan küçük bir crate yazmak ve bir feature ile kayıt etmek. Çekirdekte tek satır değişmez.

### WASM eklenti manifesti

```toml
# qala-plugin.toml
name        = "watermark"
version     = "0.1.0"
kind        = "file-processor"          # file-processor | hook | endpoint
accepts     = ["image/*"]

[permissions]
storage     = ["read:assets"]           # yalnızca 'assets' bucket'ını okuyabilir
net         = []                        # ağ erişimi yok
max_memory  = "32MB"
max_fuel    = 500_000_000
```

Panel, eklenti yüklenirken izinleri kullanıcıya gösterir ve onay ister. Manifestte olmayan bir yeteneği çağıran eklenti hata alır.

## API uç noktaları

Proje iki şekilde adreslenir: alt alan adı (`blog.api.ornek.com/v1/...`) veya yol (`api.ornek.com/p/blog/v1/...`). HTTP isteklerinde `apikey` başlığı, oturum varsa `Authorization: Bearer <jwt>` gönderilir. WebSocket bağlantısı başlık taşıyamadığı için tek kullanımlık ticket kullanır.

| Yöntem | Yol | İşlev |
| --- | --- | --- |
| POST | `/v1/auth/signup` | Kayıt |
| POST | `/v1/auth/token?grant_type=password` | Giriş |
| POST | `/v1/auth/token?grant_type=refresh_token` | Token yenileme (30 sn tolerans penceresiyle) |
| POST | `/v1/auth/logout` | Oturumu veya tüm oturumları kapatma (`tv` artırılır) |
| GET / PATCH | `/v1/auth/user` | Mevcut kullanıcıyı okuma / güncelleme |
| POST | `/v1/auth/recover`, `/v1/auth/verify` | Şifre sıfırlama, e-posta doğrulama (son adım POST) |
| GET | `/v1/auth/oauth/{provider}` | OAuth başlatma ve geri dönüş |
| GET | `/p/{id}/.well-known/jwks.json` | Proje bazlı açık anahtarlar |
| GET / POST / PATCH / DELETE | `/v1/rest/{tablo}` | Veri CRUD (filtresiz PATCH / DELETE reddedilir) |
| POST | `/v1/rpc/{fonksiyon}` | İzin listesindeki Postgres fonksiyonları |
| PUT / GET / DELETE | `/v1/storage/{bucket}/{yol}` | Dosya yükleme, indirme, silme |
| POST | `/v1/storage/sign/{bucket}/{yol}` | İmzalı URL üretme |
| POST | `/v1/realtime/ticket` | 30 sn geçerli WebSocket ticket'ı |
| GET (WS) | `/v1/realtime?ticket=...` | WebSocket bağlantısı |
| GET | `/v1/meta/capabilities` | Sunucunun sürümü ve açık özellikleri (SDK uyumu için) |
| — | `/admin/v1/...` | Management API: projeler, ayarlar, kullanıcılar (Qala Console, CLI ve MCP bunu kullanır) |
| GET | `/health`, `/ready` | Canlılık; hazır olma (meta erişilebilir, migration tamam) |
| GET | `/metrics` | Prometheus; yalnızca iç port veya token ile |

Hata biçimi her yerde aynı: `{"error": {"code": "rate_limited", "message": "...", "request_id": "..."}}`.

## Güvenlik ilkeleri

Tehdit modeli: proje yöneticisi kendi veritabanında yetkilidir; sunucuya (host) ve diğer projelere erişemez. Son kullanıcı yalnızca politikaların izin verdiği satır ve kolonlara erişir.

1. **Deny-by-default:** açıkça açılmamış tablo, kolon, fonksiyon ve bucket'a erişim yok. Açılan tabloda `ENABLE` + `FORCE ROW LEVEL SECURITY` zorunlu.
2. **Tek veritabanı kapısı (`ScopedTx`):** her sorgu rolü ve claim'leri ayarlanmış bir transaction içinde. CI testi: her istekten sonra bağlantıda `current_user = p_<id>_login` ve claim'ler boş. Tek istisna serbest SQL'dir: ayrı `p_<id>_sql` bağlantısı ve `SandboxTx` ("Serbest SQL yolu").
3. **Proje izolasyonu:** proje önekli roller, `REVOKE CONNECT FROM PUBLIC`, JWT'de proje bazlı `iss` / `aud`. Veritabanının sahibi yönetim rolüdür; kullanıcı SQL'i yönetim bağlantısında çalışmaz.
4. **Yalnızca parametreli SQL:** tanımlayıcılar şema önbelleğinden doğrulanıp tırnaklanır; değerler her zaman parametre.
5. **Anahtar hijyeni:** anahtarlar ve refresh token'lar yalnızca hash olarak saklanır. `sk_` anahtarları kapsamlı (tablo, işlem, IP), kısa ömürlü ve anında iptal edilebilir. Tarayıcıdan gelen `sk_` isteğinin reddi (`Origin` / `Sec-Fetch-Site`) yalnızca kazara sızıntı frenidir, garanti değildir. İmza anahtarları ve rol şifreleri zarf şifrelemesiyle saklanır; ana anahtar rotasyonu ucuzdur, kaybı için kurtarma prosedürü yazılıdır.
6. **Kaynak sınırları:** global bağlantı bütçesi, proje başına bağlantı limiti, `statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout`, satır ve gövde limitleri. Bunlar etkiyi azaltır; aynı kümede tam kaynak izolasyonu garanti edilmez.
7. **Dış istekler (SSRF):** webhook, OAuth ve eklentilerin dış istekleri tek bir korumalı istemciden geçer: özel, loopback ve link-local adresler reddedilir, DNS sonucu sabitlenir, her yönlendirmede yeniden kontrol edilir, süre ve boyut sınırı var.
8. **Panel:** ayrı origin, sıkı CSP, zorunlu admin MFA, salt okunur SQL konsolu (`p_<id>_sql`).
9. **Kabul edilmiş riskler (açıkça yazılı):** (a) harici JWKS doğrulamasında 15 dk iptal gecikmesi; (b) `request.jwt.claims` ayarı SQL ile değiştirilebilir, bu yüzden RPC yalnızca izin listesindeki ve dinamik SQL içermeyen fonksiyonlarla sınırlıdır. Düşman tenant modeli gerekirse imzalı claim'ler v0.2 sonrası eklenir.
10. **Gözlem ve loglar:** e-posta, token ve sorgu değerleri loglarda maskelenir; `request_id` SQL'e `application_name` olarak taşınır; `/metrics` korumalı.
11. **Geliştirme / prodüksiyon modu:** `QALA_ENV=production` iken HTTPS, SMTP, CORS listesi ve `sslmode=verify-full` zorunlu; eksikse sunucu başlamaz ve nedenini yazar.

## Multi-tenancy ve veri modeli

v2 kararı: proje başına ayrı veritabanı (`p_<id>`), proje önekli roller, outbox ile provisioning, global bağlantı bütçesi.

Neyin garanti edildiği: bir projenin login rolü başka projenin veritabanına bağlanamaz. Neyin garanti edilmediği: aynı kümedeki projeler CPU, disk, WAL ve autovacuum'u paylaşır; bu risk limitlerle azaltılır, sıfırlanmaz.

### Rol modeli (örnek id = 42)

| Rol | Özellik | Görev |
| --- | --- | --- |
| `p_42_login` | LOGIN, NOINHERIT, CONNECTION LIMIT 10 | Proje havuzu yalnızca bu rolle bağlanır |
| `p_42_anon` / `p_42_user` | NOLOGIN | `pk_` anahtarı / geçerli JWT |
| `p_42_service` | NOLOGIN, BYPASSRLS (managed profilde politika tabanlı) | Kapsamlı `sk_` anahtarı |
| `p_42_sql` | LOGIN, NOINHERIT, CONNECTION LIMIT 2; **hiçbir role üye değil** | Yalnızca serbest SQL: SQL konsolu ve MCP SQL aracı |
| `p_42_owner` | NOLOGIN | Kullanıcı nesnelerinin sahibi (`public` ve kullanıcının şemaları); yalnızca `p_42_migrator`'a verilir. Veritabanının sahibi değildir |
| `p_42_migrator` | LOGIN yalnızca migration süresince, NOINHERIT, CONNECTION LIMIT 1; tek üyeliği `p_42_owner` | Kullanıcı migration'ları ("Kullanıcı migration'ları") |
| `p_42_system` | NOLOGIN; küme yetkisi yok, hiçbir login rolüne verilmez | `auth`, `storage`, `qala` şemalarının ve içindeki `SECURITY DEFINER` fonksiyonların sahibi |

`CONNECTION LIMIT` login rollerine konur. `NOLOGIN` rollere konan limit işlemez, çünkü bağlantı her zaman bir login rolüyle açılır.

### Provisioning SQL'i

```sql
-- küme düzeyi (Qala yönetim bağlantısı: superuser değil; CREATEROLE + CREATEDB + BYPASSRLS)
-- küme kurulumunda bir kez, superuser ile:  GRANT pg_signal_backend TO <yönetim rolü>;
CREATE ROLE p_42_login    LOGIN   NOINHERIT CONNECTION LIMIT 10 PASSWORD :'pw';
CREATE ROLE p_42_sql      LOGIN   NOINHERIT CONNECTION LIMIT 2  PASSWORD :'sql_pw';  -- hiçbir üyelik verilmez
CREATE ROLE p_42_migrator NOLOGIN NOINHERIT CONNECTION LIMIT 1;                      -- LOGIN yalnızca migration süresince
CREATE ROLE p_42_system   NOLOGIN;
CREATE ROLE p_42_owner    NOLOGIN;
CREATE ROLE p_42_anon     NOLOGIN;
CREATE ROLE p_42_user     NOLOGIN;
CREATE ROLE p_42_service  NOLOGIN BYPASSRLS;
GRANT p_42_anon, p_42_user, p_42_service TO p_42_login;
GRANT p_42_owner TO p_42_migrator WITH INHERIT FALSE, SET TRUE;
GRANT p_42_owner, p_42_system TO CURRENT_USER WITH INHERIT TRUE, SET TRUE;

-- veritabanının sahibi yönetim rolüdür
CREATE DATABASE p_42 TEMPLATE template0 ENCODING 'UTF8';
REVOKE CONNECT, TEMP ON DATABASE p_42 FROM PUBLIC;
GRANT  CONNECT ON DATABASE p_42 TO p_42_login, p_42_sql, p_42_migrator;
GRANT  CREATE  ON DATABASE p_42 TO p_42_owner;        -- kullanıcı şemaları ve güvenilir eklentiler

-- p_42 içinde
\c p_42
ALTER SCHEMA public OWNER TO p_42_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
-- IN SCHEMA eklenmez: şema bazlı REVOKE, küresel PUBLIC EXECUTE varsayılanını kaldırmaz
ALTER DEFAULT PRIVILEGES FOR ROLE p_42_owner  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE p_42_system REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE SCHEMA auth    AUTHORIZATION p_42_system;
CREATE SCHEMA storage AUTHORIZATION p_42_system;
CREATE SCHEMA qala    AUTHORIZATION p_42_system;
GRANT USAGE ON SCHEMA auth TO p_42_owner, p_42_anon, p_42_user, p_42_service;

-- fail-closed yardımcı: claim yoksa NULL döner, politika reddeder
SET ROLE p_42_system;
CREATE FUNCTION auth.uid() RETURNS uuid
LANGUAGE sql STABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
  SELECT (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid  -- '' (anon/service) → NULL
$$;
GRANT EXECUTE ON FUNCTION auth.uid() TO p_42_owner, p_42_anon, p_42_user, p_42_service;
RESET ROLE;

-- auth.users'ı oluşturan tenant migration'ı ayrıca verir:
--   GRANT REFERENCES (id) ON auth.users TO p_42_owner;
```

Rol şifreleri meta veritabanında zarf şifrelemesiyle (proje başına veri anahtarı, ana anahtarla sarılı) saklanır.

### Serbest SQL yolu (karar)

Serbest SQL, `SET ROLE` ile kısıtlanmış bir havuz bağlantısında **çalıştırılmaz**. PostgreSQL `SET ROLE` iznini o anki role göre değil [oturumu açan role göre](https://www.postgresql.org/docs/current/sql-set-role.html) denetler: `p_42_login` üzerinden açılan bağlantıda `anon`'a geçilmiş olsa bile `RESET ROLE` veya `set_config('role', 'p_42_service', true)` ile `BYPASSRLS` yetkili role çıkılabilir.

- **Ayrı bağlantı:** `p_42_sql` ile açılır, `qala-db` içindeki ayrı `SandboxTx` tipiyle kullanılır, global bağlantı bütçesinden izin alır ve kullanım sonunda kapatılır.
- **Sınırlar:** tek ifade (extended protocol), `BEGIN READ ONLY`, her zaman `ROLLBACK`, `statement_timeout` 5 sn ve istemci tarafında ayrıca süre sınırı, satır ve çıktı boyutu sınırı.
- **Yetki:** varsayılan olarak hiçbir tabloya erişemez. Okuma için tablo / kolon bazında `SELECT` yetkisi ve role özel politika ayrıca verilir. `SECURITY DEFINER` fonksiyonlarda `EXECUTE` verilmez.
- **Claim'e güvenilmez:** bu rolde `request.jwt.claims` yine değiştirilebilir. Politika şablonları rolleri açıkça yazar (`TO p_<id>_user` gibi), `PUBLIC` kullanmaz; linter, `p_<id>_sql`'e claim'e dayalı politikayla erişim veren her durumu kritik sayar.
- **Sonuç:** SQL konsolu salt okunurdur; şema ve veri değişiklikleri konsolun diğer ekranlarından (Management API) veya migration ile yapılır.
- Managed profilde rol, önceden oluşturulan rol havuzunun parçasıdır; proje silinince diğer rollerle birlikte silinir.

### Kullanıcı migration'ları (karar)

Kullanıcıdan gelen veya kullanıcı nesnelerine dokunan her DDL / DML bu yoldan çalışır: `qala db push`, konsolun tablo editörü ve politika oluşturucusu, MCP yazma araçları, Y33 `--apply` ve Qala'nın kullanıcı tablolarına eklediği nesneler (realtime trigger'ı, arama ve embedding kolonları, indeksler). **Yönetim bağlantısında `SET ROLE p_42_owner` ile çalıştırılmaz:** SQL `RESET ROLE` ile `CREATEROLE` + `CREATEDB` yetkili role dönebilir.

1. `qala_meta`'da proje kimliğiyle advisory lock alınır ("Migration kilidi"); aynı projede tek migration çalışır.
2. Yönetim bağlantısı `ALTER ROLE p_42_migrator RESET ALL` çalıştırır, ardından rolü tek kullanımlık rastgele şifre ve kısa `VALID UNTIL` ile `LOGIN` yapar.
3. Ayrı bir bağlantı `p_42_migrator` olarak açılır, `SET ROLE p_42_owner` yapılır ve SQL çalıştırılır. `RESET ROLE` yalnızca yetkisiz migrator rolüne döner.
4. Bağlantı kapatılır ve rol `NOLOGIN` yapılır. Rol kendi şifresini değiştirebilir; `NOLOGIN` bu yolu da kapatır. Çökme sonrası uzlaştırıcı açık kalan rolü kapatır ve kalan oturumunu `pg_terminate_backend` ile sonlandırır; `NOLOGIN` açık oturumu kapatmaz.

- **Migration kilidi:** kilit proje veritabanında **alınmaz**. Advisory lock veritabanına özgüdür; `p_<id>` içinde kullanıcı rolleri de aynı anahtarı alıp migration'ları engelleyebilir. Kilit `qala_meta` bağlantısında oturum düzeyinde alınır, iş bitene kadar tutulur ve sistem runner'ı ile kullanıcı migration'ları aynı anahtarı kullanır. `qala_meta`'da `PUBLIC CONNECT` kapatılır.
- **Güvenlik ağı:** commit'ten önce linter çalışır, kritik bulguda geri alınır. Ayrıca şema önbelleği, `FORCE ROW LEVEL SECURITY` olmayan açık tabloyu sunmaz (fail-closed); böylece transaction'ı kendisi bitiren SQL de tabloyu dışarı açamaz.
- **Backfill:** `FORCE` altında tablo sahibi satır görmez. Veri değiştiren migration geçici politikayı aynı transaction içinde ekler ve kaldırır; owner'a kalıcı politika verilmez.
- **Yönetim bağlantısı kuralı:** kullanıcı SQL'i veya kullanıcı fonksiyonu çalıştırmaz, kullanıcı nesnelerinde DDL / DML yapmaz, kullanıcı tablolarının referans verdiği satırları değiştirmez (cascade kullanıcı trigger'larını tetikler). `search_path = pg_catalog` ile ve şema nitelikli adlarla çalışır.
- **Managed profil:** `CREATEROLE` yoksa rol açılıp kapatılamaz. Migrator `LOGIN` kalır, şifresi zarf şifreli saklanır, PostgreSQL portu kullanıcılara kapalı olmalıdır; `qala doctor` FALLBACK raporlar.

### Meta veritabanı (`qala_meta`)

| Tablo | İçerik |
| --- | --- |
| `admins` | Panel yöneticileri (Argon2id hash, zorunlu MFA) |
| `projects` | id, slug, `db_name = p_<id>`, durum (`provisioning`, `warming`, `active`, `deleting`, `deleted`), `schema_version` |
| `api_keys` | proje, tür (`pk` / `sk`), kapsam (tablo, işlem, IP), önek, SHA-256 hash, son kullanım |
| `project_settings` | JSONB ayarlar + sürüm sayısı (bellek snapshot'ı bu sürümle yenilenir) |
| `signing_keys` | Proje başına Ed25519 anahtarları, `kid` ile, zarf şifreli |
| `pending_ops` | Outbox: proje oluşturma/silme, webhook, e-posta, blob temizliği işleri |
| `usage_daily` | Günlük sayaclar; bellekte toplanıp 5 sn'de bir artımlı yazılır |

### Her proje veritabanı

| Şema | İçerik |
| --- | --- |
| `auth` | `users` (e-posta `citext` + unique), `identities`, `sessions`, `refresh_tokens`, `one_time_tokens`, `mfa_factors` |
| `storage` | `buckets`, `objects`, `quotas` |
| `qala` | `exposed_tables`, `exposed_columns`, `change_log` (partition'lı), `audit_log` (partition'lı), `webhook_deliveries`, `schema_version` |
| `public` | Kullanıcının kendi tabloları |

### Rust'ta havuz ve bütçe

| Konu | Uygulama |
| --- | --- |
| Global bütçe | `tokio::sync::Semaphore`; `global_budget = max_connections − ayrılmış − meta − listen_budget − işçiler`. İzin `ScopedTx` içinde taşınır, drop edilince geri döner |
| Kabul sınırı | İzin 250 ms içinde alınamazsa `503 + Retry-After` |
| Havuz kaydı | `DashMap<ProjectId, Arc<TenantPool>>`; ilk istekte tembel açılış (`OnceCell`), 5 dk boşta kapanış |
| Açık bağlantı tavanı | Bütçe yalnızca eşzamanlı transaction sayar; boştaki bağlantılar 60 sn kalır. Kayıttaki havuz sayısı `max_pools` ile sınırlıdır (önerilen: bütçe / `max_connections_per_pool`): tavan doluyken yeni proje en eski boştaki havuzu kapatır, boşta havuz yoksa `503 + Retry-After` |
| LISTEN | Ayrı semafor (`listen_budget`), proje başına refcount |
| Silme | `deleting` durumu → tüm düğümlerde havuz kapatılır → `DROP DATABASE ... WITH (FORCE)` (açık oturum kaldıysa `pg_signal_backend` gerekir) → roller → blob temizliği (outbox adımları) |
| Tavan | Tek kümede tahminen birkaç yüz proje; ötesi için kümeler arası yerleştirme v0.2 sonrası |

### Tenant migration runner

- Meta'daki `schema_version` ile tenant karşılaştırılır; eksikler arka planda uygulanır, proje bu sırada `warming` (`503 + Retry-After`).
- Bu runner yalnızca Qala'nın sistem şemalarını günceller (yönetim bağlantısı, `SET ROLE p_<id>_system`). Kullanıcı migration'ları ayrı yoldur ("Kullanıcı migration'ları").
- `qala_meta`'da proje başına advisory lock ("Migration kilidi"), `lock_timeout` + tekrar deneme, expand/contract ve N-1 uyumu, `CREATE INDEX CONCURRENTLY` transaction dışında, ayrılmış ad çakışması kontrolü. İlk istekte satır içi migration yapılmaz; yarım kalan geçersiz index tespit edilip yeniden oluşturulur.

## Kalite: test, fuzzing, lisans denetimi

Her pull request aşağıdaki kontrollerden geçmeden birleştirilmez. v2'de eklenenler: RLS test matrisi, bağlantı hijyeni, crash-injection, sürüm uyumu ve Postgres sürüm matrisi.

| Kontrol | Araç | Ne yakalar |
| --- | --- | --- |
| Biçim ve lint | `cargo fmt --check`, `cargo clippy -D warnings` | Stil ve yaygın hata kalıpları |
| Unsafe yasağı | `#![forbid(unsafe_code)]` (pgrx crate'i hariç) | Bellek güvenliğini delen kod |
| Birim + property testleri | `cargo test`, proptest | Ayrıştırıcı ve SQL üreticinin her girdide parametreli SQL üretmesi |
| Fuzzing | cargo-fuzz (`qala-query`, JWT, çerez) | Panik, sonsuz döngü, beklenmeyen kabul |
| RLS test matrisi | Üretilmiş testler: şablon × işlem × aktör (anon, A, B, service) × nesne (tablo, view, partition, fonksiyon) × filtre | Kullanıcı A'nın B'nin verisine hiçbir yoldan erişememesi; view / partition / definer kaçışları |
| Bağlantı hijyeni | Entegrasyon testi | Her istekten sonra `current_user = p_<id>_login`, claim'ler boş; `p_A_login` ile `p_B`'ye bağlanma reddedilir |
| Serbest SQL kaçışı | Entegrasyon testi | `p_<id>_sql` bağlantısında `RESET ROLE`, `SET ROLE`, `set_config('role', ...)` ve yazma denemeleri yetki kazandırmaz |
| Migration kaçışı | Entegrasyon testi | Migrator bağlantısında `RESET ROLE` sonrası da rol / veritabanı oluşturma, `ALTER DATABASE`, sistem şemalarına erişim ve başka role geçiş reddedilir; iş bitince rol bağlanamaz |
| Silme ve migration kilidi | Entegrasyon testi | Açık proje oturumu varken veritabanı silinebilir; kalan migrator oturumu sonlandırılır; `p_<id>` içindeki kullanıcı kilidi migration'ı engellemez |
| Eklenti sorgusu | Entegrasyon testi + RLS matrisi | `qala.query()` SQL metni kabul etmez; eklenti çağıranın yetkisini aşamaz |
| Bağlantı kopması ve gecikme | Entegrasyon testi: bağlantıyı sonlandırma, ağ gecikmesi enjeksiyonu | Rollback ve yeniden deneme hataları (üründe `chaos` komutu yoktur) |
| Crash-injection | Provisioning ve yükleme süreçleri rastgele noktada 100 kez öldürülür | Yetim veritabanı veya blob kalmaması |
| Postgres matrisi | testcontainers ile PG 19; self-managed ve managed profil | Sürüm ve yetki farkları |
| Sürüm uyumu | N-1 binary + N şema | Rolling deploy sırasında kırılma |
| Yük testleri | 100 paralel giriş, 2 paralel refresh, 1.000 realtime abonesi, yavaş WS istemcisi | RAM tavanı, sebepsiz logout, fan-out maliyeti, bellek şişmesi |
| Sorgu önbelleği | `cargo sqlx prepare --check` | `.sqlx/` önbelleğinin şemayla güncel olması |
| Lisans ve güvenlik | `cargo deny check` (`deny.toml`) | İzinli olmayan lisans, bilinen açıklı crate sürümleri |
| Tip uyumu | ts-rs çıktısının SDK'yla farkı | Sunucu ve SDK arasında tip kayması |
| Performans | criterion benchmark'ları | Ayrıştırıcı, rate limiter ve JWT doğrulamada gerileme |

`deny.toml` şu an MIT, MIT-0, Apache-2.0 (LLVM istisnası dahil), BSD-2/3, ISC, Unicode-3.0, Zlib ve CDLA-Permissive-2.0 lisanslarına izin verir; MPL-2.0 webauthn-rs eklendiğinde (Faz 4) listeye girer. Sürümler imzalı yayınlanır ve SBOM üretilir.

## Kalıcı mekanizmalar ve operasyon

Aynı problemler (çift yazma, sıcak satır, şişen tablo, çok düğüm) mimarinin birçok yerinde tekrar ediyor. Her biri için tek bir mekanizma yazılır ve her yerde o kullanılır.

| Mekanizma | Çözdüğü problem | Kullanıldığı yerler | Crate |
| --- | --- | --- | --- |
| Outbox + işçi + uzlaştırıcı (`pending_ops`, `FOR UPDATE SKIP LOCKED`, lease, dead-letter) | Meta, tenant ve dosya deposu arasında ortak transaction yok | Proje oluşturma / silme, webhook, e-posta, blob temizliği, kota düzeltme | `qala-jobs` |
| Deterministik adlar (`p_<id>`) + idempotent adımlar | Çökme sonrası tekrar çalıştırma | Provisioning, migration | `qala-tenant` |
| Lider kilidi (`pg_try_advisory_lock`) | Çok düğümde zamanlanmış işin tek kez çalışması | Retention, GC, uzlaştırma | `qala-jobs` |
| Partition + `DETACH` / `DROP` | `DELETE` ile temizlik şişme ve vacuum borcu üretir | `audit_log` 90 g, `webhook_deliveries` 14 g, `change_log` 2 g, `one_time_tokens` 1 g, `refresh_tokens` süre + 7 g | `qala-housekeeping` |
| Bellek snapshot'ı + sürüm sayısı | Her istekte meta veritabanına gitmek | API anahtarları, ayarlar, imza anahtarları (meta geçici olarak ulaşılamazsa son geçerli ayarla hizmet sürer) | `qala-db` (`ArcSwap`) |
| Bellekte toplama + artımlı toplu yazma (5 sn) | Sıcak satır ve kilit kuyruğu | `usage_daily`, istek sayacı | `qala-server` |
| İstek loglarını Postgres'e yazmama | Log tablosunun disk tüketmesi | İstek logları stdout'a (Loki vb.), yalnızca güvenlik olayları `audit_log`'a | `qala-server` |

### `qala doctor` ve kurulum profilleri

Yönetilen PostgreSQL hizmetleri (RDS, Cloud SQL, Azure) bazı yetkileri vermez. Qala iki profille çalışır ve eksik yetkide sessizce bozulmak yerine belgelenmiş bir geri dönüş yoluna geçer.

| Yetenek | Self-managed | Managed profilde geri dönüş |
| --- | --- | --- |
| Event trigger | Var | Şema önbelleği sürüm sayacı sorgulamasıyla yenilenir |
| `BYPASSRLS` | Var | `p_<id>_service` için açık politikalar |
| `pg_signal_backend` | Var | Verilebildiği doğrulanmadı; verilemiyorsa silme ve migrator temizliği tüm havuzlar kapanıp oturumlar bitene kadar bekler ve tekrar dener |
| `CREATE ROLE` / `CREATE DATABASE` | Var | Önceden oluşturulmuş rol ve veritabanı havuzu |
| Eklentiler | Kurulu olan her şey | Sağlayıcının izin verdiği alt küme |

`qala doctor` bunları ve sağlık durumunu kontrol eder; her madde için `OK / WARN / FALLBACK / FAIL` ve makine okunur JSON çıktı verir:

- **Yetki ve eklentiler:** yukarıdaki tablo; `pg_available_extensions` ile izinli eklentiler. Panelden tek tıkla açılabilenler: `pg_trgm`, `citext`, `pgcrypto`, `uuid-ossp` ve sunucuda kuruluysa `vector` (pgvector).
- **Kapasite:** `max_connections`, hesaplanan global bütçe, `listen_budget`, proje veritabanı sayısı.
- **Küme sağlığı:** en eski `age(datfrozenxid)` değerleri (wraparound riski), NOTIFY kuyruk doluluk oranı, atıl replikasyon slotları, collation sürüm uyumsuzluğu, disk boş alanı, uzun süren transaction'lar.
- **Uzlaştırma:** meta ↔ `pg_database` ↔ dosya deposu farkı; dead-letter iş sayısı.
- pgrx uzantısı kuruluysa kontrollerin bir kısmı `qala.lint()` ile SQL'den de çalışır.
- **Küme bağlantı yetkisi:** `postgres`, `template1` ve `qala_meta` veritabanlarında `PUBLIC CONNECT` açıksa WARN; proje rolleri varsayılan olarak bu veritabanlarına bağlanabilir. Kurulumda `REVOKE CONNECT ... FROM PUBLIC` önerilir.
- **Oturum sonlandırma:** yönetim rolü `pg_signal_backend` üyesi değilse FALLBACK. Yetki olmadan, açık proje oturumu varken `DROP DATABASE ... WITH (FORCE)` başarısız olur. Üyelik, kümedeki superuser olmayan her oturumu sonlandırma yetkisi verir.
- **PG 19 bakım kontrolleri:** bloat tahmini ve `REPACK (CONCURRENTLY)` önerisi, `pg_stat_autovacuum_scores` özeti, `pg_stat_lock` kilit dağılımı, MD5 parola kullanımı uyarısı.

### Yedekleme

- Birincil: küme düzeyinde zaman noktasına geri dönüş (PITR, pgBackRest ile WAL arşivi).
- İkincil: `qala project export` (şema + veri + storage manifest + şifreli anahtar paketi).
- İmza anahtarları geri yüklenmezse tüm oturumlar geçersiz olur; bu runbook'ta açıkça yazılıdır.
- Yılda en az bir geri yükleme tatbikatı; RPO ve RTO hedefleri sayıyla belirlenir.

### Çalıştırma ayrıntıları

- `/health` ve `/ready` ayrı; Postgres hazır değilken uygulama çöküp yeniden başlamak yerine bekler.
- Graceful shutdown: yeni istek alma durur, süren transaction'lar biter, WebSocket'ler kapatılır, havuzlar kapanır.
- `scratch` + musl imajı; sürümler imzalı yayınlanır ve SBOM üretilir.
- "Boşta < 25 MB" hedefinin ölçüm tanımı: 1 proje, 5 dk boşta, WebSocket yok, RSS. Ayrıca proje başına marjinal bellek maliyeti ölçülür; önbelleklerin boyut tavanı ve LRU'su vardır.

## v2.3: Qwen ve DeepSeek incelemesi

İki inceleme (DeepSeek, 28 Kasım; Qwen, 29 Kasım 2026) bu bölüme işlendi. Çelişki olursa aşağıdaki sürüm tablosu ve plan tabloları geçerlidir; ayrıntı alt bölümleri bunlara göre uyarlanmıştır. Önceki turda kaynaklarından doğrulanan kritik iddialar: PostgreSQL 19 (19 Kasım 2026), Wasmtime CVE-2026-115889 / 115893 (CVSS 9.9, 19 Ekim 2026) ve rmcp CVE-2026-64684 (CVSS 6.8) gerçek. Plan tabloları yalnızca alınanları gösterir; v2'nin değişmezleri (tek binary, deny-by-default, `ScopedTx`, `Ident`, `Secret<T>`, `VerifiedClaims`, `qala-egress`) aynen korunur. `[K..]` atıfları doküman sonundaki Qwen kaynaklarıdır.

### Sürüm sabitleme ve CI kuralları (ilk sprint)

| Bağımlılık | Karar | Gerekçe |
| --- | --- | --- |
| `wasmtime` | LTS ≥ 48.0.7 (veya ≥ 50.0.0); `deny.toml` eski sürümleri yasaklar | Cranelift kaynaklı iki sandbox kaçışı; fuel/epoch bu hatalara karşı koruma sağlamaz |
| `rmcp` | ≥ 2.1.0; istemci taşıması `qala-egress` üzerinden | Özel başlıklar cross-origin redirect'te sızıyordu (Qala çoğunlukla MCP sunucusu, etkisi sınırlı) |
| TLS sağlayıcısı | `rustls` + `ring`, workspace genelinde `default-features = false`; CI: `cargo tree -i aws-lc-rs` boş olmalı | `aws-lc-rs` C/cmake ister, statik musl hedefini bozar |
| `sqlx` | 0.9 serisi; runtime ve TLS feature'ları ayrı | Feature adları değişti; tam adlar kod yazılırken doğrulanır |
| `jsonwebtoken` | 10.x, `rust_crypto` backend | Backend seçimi zorunlu; saf Rust Ed25519 musl ile uyumlu |
| `pgrx` | 0.20.x | Nihai PG 19 desteği |
| PostgreSQL sürümü | 19 (tek hedef; 19 öncesi desteklenmez) | PG 19 (19 Kasım 2026) temel sürüm: REPACK, ON CONFLICT DO SELECT ve WAIT FOR LSN çekirdekte; `qala doctor` PG 19'dan eski sürümde FAIL verir |
| `axum` | 0.8 serisi | Kararlı hat [K36] |
| `tower-http` | 0.6 serisi | axum 0.8.9 `^0.6.8` ister; 0.7 eklemek iki sürümü birlikte derletebilir |
| Rust | edition 2024 | Yeni projede geçiş maliyeti yok |

CI'a iki zorunlu kontrol eklenir: `cargo deny check advisories` (wasmtime ve rmcp için sıfır tolerans) ve ring disiplini kontrolü. Refresh token tolerans penceresinin varsayılanı 10 sn'den **30 sn**'ye çıkar (mobil paralel yenileme); güvenlik tabanı 60 sn olarak kalır.

PG 19'a özel yollar (`COPY (FORMAT JSON)`, `ON CONFLICT DO SELECT`) artık temel sürümün parçasıdır: sürüm kapılı çift yol yoktur, tek kod yolu PG 19'dur. Etkisi: sıfır kopya JSON akışı, tek turlu upsert ve idempotency (Y16), bloat temizliği için \`REPACK (CONCURRENTLY)\` (qala-housekeeping), okuma replikası için \`WAIT FOR LSN\` (v0.3). Yönetilen Postgres hizmetlerinde PG 19 yaygınlaşana kadar kurulum Docker veya self-managed olarak önerilir.

### v0.1.1'e alınanlar

| Kod | Özellik | Faz | Özet |
| --- | --- | --- | --- |
| Y2 | Proje geri dönüşüm kutusu | 0 | `soft_deleted` (varsayılan 7 gün, taban 1 gün) → `deleting`; soft-delete anında havuz kapanır, API 410 döner; `qala project restore <id>` ile geri alınır |
| Y3 | Oturum ve cihaz yönetimi | 1 | `GET /v1/auth/sessions`, `DELETE /v1/auth/sessions/{id}`; iptal refresh ailesini kapatır ve `tv` artırır, tolerans penceresinde bile yenileme yapamaz |
| FK | Yabancı anahtar lint kuralı | 2 | Referans bütünlüğü kontrolleri RLS'yi atlar; kullanıcı başkasının satır kimliğine FK vererek varlık yoklayabilir. `qala.lint()` ve `qala-policy` bileşik FK `(owner_id, id)` ister; RLS matrisine "A kullanıcısı B'nin satırına FK ile bağlanamaz" eklenir |
| Y7 | Aggregate sorgular | 2 | `?select=amount.sum()&group_by=`; tablo başına `aggregates_enabled`, **varsayılan kapalı**; grup ≤ 1.000; kolon yetkisi matrisine tabi; fuzz hedefleri genişler |
| Y8 | Tam metin arama yardımcıları | 2 | Panelde "arama kolonu" → `tsvector` + GIN şablonu; `?fts=` → parametreli `websearch_to_tsquery`; Türkçe `regconfig` |
| Y13 | Taranabilir anahtar biçimi | 3 | `qala_sk_<v1>_<proje>_<rastgele>_<crc32>`: proje kimliği DB'ye gitmeden çözülür, yanlış projede anında ret; `qala secrets scan <dizin>` repo taraması; eski anahtarlar geçerli kalır |
| Y14 | Anahtar yaşam döngüsü | 3 | `expires_at`, `last_used_at` (bellekte toplanır), rotasyonda ≤ 24 saatlik çakışma penceresi, IP/CIDR bağlama, anahtar başına rate limit |
| Y15 | Kullanım ölçümü ve kotalar | 3 | `usage_daily` + saatlik rollup; `GET /admin/v1/usage`; yumuşak (uyarı) ve sert (429/507) kota; auth girişleri kota dışı |
| Y16 | `Idempotency-Key` deposu | 3 | 24 saat retention, gövde parmak izi uyuşmazsa 422, tekrarda `Idempotent-Replay: true`; forms ve webhook tetiklerine de bağlanır |
| Y11 | RLS politika simülatörü | 4 | `SimulationTx` tipinde `commit()` yok, Drop'ta rollback: simülatörden yazma derlenmez |
| Y17 | MCP stateless hizalama | 4 | MCP 2026-07-28 hedefi (oturumsuz Streamable HTTP, çok düğümde yapışkan oturum gerekmez), RFC 9728 metadata, `readOnlyHint` / `destructiveHint`; Tasks extension uygulanmaz, uzun işler `qala-jobs` iş kimliğiyle |
| Y18 | Güvenlik Merkezi + audit dışa aktarımı | 4 | `qala.lint()` bulguları, `UnsafeOverride` sicili, cihazlar, anahtar sağlığı; `GET /admin/v1/audit/export` akışlı JSON/CSV |
| Y21 | Replay cursor | 5 | `change_log` üzerinde opak cursor `(partition_id, seq)`; `GET /v1/realtime/replay?since=`; RLS uygulanır; retention dışıysa `resync_required` |
| Y25 | Realtime kanal yetkilendirmesi | 5 | Broadcast/presence kanalları `ScopedTx` ile denetlenir; presence yalnızca kendi `UserId`'si adına yazılabilir (tip düzeyinde) |
| D12 | Storage tamamlamada koşullu yazma | 5 | Son adım `If-None-Match: *` / ETag `If-Match`; çökme sonrası çift blob oluşmaz; crash-injection'a "tamamlama anında öldürme" noktası eklenir |
| — | Küçük eklemeler | 0–4 | `utoipa` ile `/v1/openapi.json` (tipler `qala-types`'tan); `tracing-opentelemetry` ile opsiyonel OTLP ihracatı (`otel` feature, her `ScopedTx` için span); ayrıştırıcıya "üretilen SQL'e hiçbir `RawName` girmez" property testi |

### v0.2'ye alınanlar

| Kod | Özellik | Özet |
| --- | --- | --- |
| Y5 | Step-up doğrulama | JWT'ye `amr` ve `auth_time`; e-posta değiştirme, passkey ekleme, anahtar oluşturma, hesap silme taze doğrulama ister; `StepUp<T>` yalnızca doğrulayıcıdan kurulur |
| Y6 | Genel OIDC köprüsü | Keycloak/Authentik/Zitadel için code + PKCE girişi; yalnızca doğrulanmış e-postayla hesap bağlama; istekler `qala-egress`'ten |
| Y9 / Y10 | Vektör arama ve embedding hattı | pgvector ≥ 0.8; `ScopedTx` içinde `hnsw.iterative_scan = strict_order`: RLS filtresi adayları elerken bile k sonuç garantisi; embedding işleri outbox + `EmbeddingProvider` adaptörü, tüm istekler `qala-egress`'ten |
| Y27 | Opsiyonel süreç izolasyonu | `hooks.isolation = "process"`: güvenilmeyen çok kiracılı kurulumlarda eklentiler seccomp'lu ayrı işçi süreçlerde çalışır; varsayılan `in-process` (boşta RAM hedefi korunur) |
| Y28 | İmzalı eklentiler | `qala plugin add --verify` (sigstore); imzasız eklenti reddi politikası; güncellemede izin farkı için yeniden onay; SBOM |
| Y29 | Webhooks v2 | Standard Webhooks başlıkları (`webhook-id`, `-timestamp`, `-signature`); `POST /admin/v1/webhooks/{id}/replay`; uç nokta başına devre kesici; teslimatlar `delivery_id` ile idempotent |
| Y30 | Yedekleme v2 | PG 17+ artımlı yedek, `qala restore --as-project`, çeyreklik otomatik geri yükleme tatbikatı (RPO/RTO raporu) |
| Y31 | Crypto-shredding + DSAR | Kullanıcı başına DEK; `qala user forget` DEK'i imha eder (step-up zorunlu); `POST /v1/auth/user/export` asenkron iş, imzalı URL; KVKK/GDPR için |
| Y32 | Anonimleştirilmiş branch/export | `qala project branch --anonymize`; deterministik maskeleme; branch TTL |
| Y19 | Forms v2 | İmzalı bildirim webhook'ları (Y29), dosya alanı (storage hattı + karantina) |
| Y22–Y24 | SSE yedek taşıması, tus kesintili yükleme, presigned doğrudan yükleme | WS'nin geçmediği ağlar, büyük dosyalar, Qala bant genişliği tasarrufu |

### Sonraya bırakılanlar ve alınmayanlar

- **v0.3 veya sonrası:** adaptif kabul kontrolü (Y1, önce sabit eşiğin yetersizliği ölçülmeli), DBSC (Y4, yalnız Chrome'da ve yeni), indeks danışmanı (Y12), Terraform sağlayıcısı (Y20), Component Model eklentileri (Y26, WASI 0.3 genç), sıfır kesinti migration planlayıcısı (Y33), okuma replikaları (Y34), offline senkronizasyon araştırması (Y35).
- **v0.3 veya sonrası (ek):** uygulama içi bildirim merkezi (kullanıcı tablosu + realtime ile bugün de kurulabilir); kullanıcı tabloları için retention ve arşivleme (veri sildiği için ayrı tasarım ister: varsayılan kapalı, arşiv doğrulanmadan `DROP` yok).
- **Alınmayanlar:** `fastauth` / `rullst-auth` (genç crate'leri auth yoluna sokmak tasarıma ters); `casbin` / `oso` ile RLS üretimi (RLS tek doğruluk kaynağı kalmalı); `DashMap` ile düğümler arası rate limit durumu (süreç içidir, paylaşım `RateStore` ile Postgres'ten); GraphQL, SAML, Valkey, Citus, io\_uring (gerekçeler v2'de ve önceki turda aynı).

### Araştırmanın en kritik bulguları

1. **PostgreSQL 19 çıktı (19 Kasım 2026).** `COPY (FORMAT JSON, FORCE_ARRAY)` sıfır kopya JSON yolunu basitleştirir; `REPACK (CONCURRENTLY)` bloat temizliğini çekirdeğe taşır; `WAIT FOR LSN` okuma replikası kararını (v2'de ertelenmişti) somutlaştırır; `INSERT ... ON CONFLICT DO SELECT` upsert ve idempotency'yi tek turda çözer; LISTEN/NOTIFY çok kanallı ölçeklenmesi iyileşir. (Karar: tek hedef PG 19.) [K1, K2, K5, K35]
2. **Wasmtime'da iki kritik sandbox kaçışı (CVE-2026-115889, CVE-2026-115893; CVSS 9.9, Ekim 2026).** Cranelift kaynaklı; 36.0.19 / 48.0.7 / 49.0.4 / 50.0.0 ile kapatıldı. `qala-hooks` LTS hattına (≥48.0.7) sabitlenmeli, `cargo-deny` eski sürümleri yasaklamalı; güvenilmeyen çok kiracılı kurulumlar için opsiyonel süreç izolasyonu eklenmelidir (Y27). [K10, K11]
3. **Resmi Rust MCP SDK'sında (rmcp) CVE-2026-64684:** yönlendirmedede özel başlıkların yeni origin'e sızması; 2.1.0'da düzeltildi. Ayrıca **MCP 2026-07-28 spesifikasyonu stateless çekirdeğe geçti** — Qala'nın çok düğümlü mimarisi için ideal; `qala-mcp` bu sürümü hedeflemelidir (Y17). [K14, K15, K17]
4. **Sürüm kaymaları:** sqlx 0.9.1 (feature adları değişti, TLS sağlayıcısı seçimi ayrıldı), jsonwebtoken 10.x (kripto backend'i zorunlu seçim), rustls'in varsayılan `aws-lc-rs` sağlayıcısı cmake/C gerektirir — **"C bağımlılığı olmadan musl statik binary" hedefi için `ring` sağlayıcısı açıkça sabitlenmelidir**. [K7, K8, K9]
5. **DBSC (Device Bound Session Credentials) Chrome 146 ile gönderildi (Nisan 2026).** Çerez modundaki oturumları cihaz anahtarına bağlayarak infostealer çerez hırsızlığını etkisiz kılar; Qala'nın çerez moduna opsiyonel DBSC desteği eklenmelidir (Y4). [K21]

### Faz 0 — Temel

#### A) Araştırma bulguları

**PostgreSQL 19 (19 Kasım 2026)** — provisioning, bakım ve doctor'ı doğrudan etkiler: [K1, K2]

- `REPACK` / `REPACK (CONCURRENTLY)`: `VACUUM FULL`/`CLUSTER`'ın kilitleyen bloat temizliğini okuma/yazma engellemeden yapar; `pg_repack` uzantısına gerek kalmaz.
- Autovacuum: paralel indeks vacuum'u (`autovacuum_max_parallel_workers`), öncelik puanlaması, okuma sırasında visibility-map işaretleme; yeni `pg_stat_autovacuum_scores`, `pg_stat_lock`, `pg_stat_recovery` görünümleri.
- `EXPLAIN (ANALYZE, IO, WAL)` ve `auto_explain.log_io`: PG 18 AIO etkinliğinin gözlemlenebilirliği.
- JIT artık varsayılan kapalı; LZ4 destekli derlemelerde TOAST varsayılanı `lz4`; `md5` kimlik doğrulaması başarılı olduktan sonra uyarı verir (PG 18'de deprecated); sunucu taraflı SNI (`pg_hosts.conf`).
- Mantıksal çoğaltma: ilk slot oluşturulunca `wal_level` otomatik `logical` olur (`effective_wal_level`); `retain_dead_tuples` abonelik seçeneği; dizi (sequence) çoğaltması.
- `INSERT ... ON CONFLICT DO SELECT`: çakışan mevcut satırı `RETURNING` ile döndürür — "get or create" tek ağ turu.

**PostgreSQL 18 (25 Eylül 2025)** — PG 19'a taşınan özellikler: [K3, K4]

- AIO alt sistemi (`io_method=worker|io_uring`); PG 19'da işçi sayısı `io_min_workers`/`io_max_workers` ile otomatik ayarlanır.
- `uuidv7()` yerleşik; sanal (virtual) generated column'lar; yükseltmede korunan planlayıcı istatistikleri; OAuth 2.0 kimlik doğrulama altyapısı (libpq device flow).

**sqlx 0.9.1** (18 Kasım 2026): Postgres sürücüsü saf Rust, `forbid(unsafe_code)`; runtime ve TLS feature'ları ayrıldı; `.sqlx` çevrimdışı önbellek akışı aynı. [K7]

**PG 14 EOL Kasım 2026** (son küçük sürüm 14.25, 12 Kasım 2026); Qala zaten PG 19'dan eski sürümde `qala doctor` FAIL verir. [K35]

#### B) v2 tasarımına düzeltmeler

- **D1 — Test matrisi:** `tests/` PG 19 + self-managed / managed; pgrx 0.20.x ile uzantı CI'ı da PG 19. [K1, K13]
- **D2 — sqlx 0.9 göçü:** workspace bağımlılığı `sqlx = { version = "0.9", default-features = false, features = ["runtime-tokio", "tls-rustls-ring-webpki", "postgres", "migrate", "json", "uuid"] }`; `.sqlx/` önbelleği yeniden üretilir. [K7]
- **D4 — ring disiplini:** tüm TLS taşıyan crate'lerde (sqlx, reqwest, lettre, tokio-tungstenite) `default-features = false` + ring; CI `cargo tree -i aws-lc-rs` boş kontrolü. [K9]
- **D10 — doctor PG 19 kontrolleri:** bloat tahmini + `REPACK (CONCURRENTLY)` önerisi , `pg_stat_autovacuum_scores` özeti, `pg_stat_lock` kilit dağılımı, md5 kullanımı uyarısı, `age(datfrozenxid)` (mevcut). Çıktı yine OK/WARN/FALLBACK/FAIL + JSON.
- **D11 — uuidv7 kimlikler:** `job_id`, `request_id` ve webhook teslim kimlikleri uuidv7 (zaman sıralı → indeks yerelliği, keyset pagination). Rust tarafı `uuid` crate v7 feature; DB tarafı yerleşik `uuidv7()`. `ProjectId` tam sayı kalır (rol öneki `p_<id>_` değişmez). Realtime ticket **uuidv7 değildir**: tek başına erişim sağlayan bir değerdir ve [RFC 9562](https://www.rfc-editor.org/rfc/rfc9562.html) UUID'lerin bu amaçla kullanılmasını yasaklar; 32 rastgele bayttır.

#### C) Yeni özellikler

##### Y1 — Adaptif kabul kontrolü (CoDel/AIMD) · v0.3+ (ertelendi: önce sabit eşiğin yetersizliği ölçülmeli) · S

v2'de bütçe izni 250 ms içinde alınamazsa 503 verilir. Sabit eşik, yük profilinden bağımsızdır: kısa süreli patlamalarda gereksiz ret, uzun kuyrukta ise gereksiz bekletme üretir. `BudgetPermit` bekleme süresinin EWMA'sı ölçülür; kuyruk gecikmesi hedefin (örn. 20 ms) üzerine çıkarsa AIMD ile eşzamanlılık tavanı düşürülür, erken `503 + Retry-After` verilir; normale dönünce tavan yavaşça artırılır. Mekanizma `qala-db` içinde, `ScopedTx` sözleşmesi değişmez.

```rust
pub struct Admission { ewma: Ewma, limit: AtomicU32 }   // qala-db, izinsiz dışarı sızmaz
// begin() önce Admission::try_acquire() — erken ret; sonra bütçe semaforu.
```

**Kabul kriteri:** yük testinde kuyruk bekleme p99'u hedefin altında kalır; ret oranı sabit-eşikli taban çizgisinden kötü değildir; RAM şişmez.

##### Y2 — Proje geri dönüşüm kutusu · Faz 0 · v0.1.1 · S

`deleting` durumu iki aşamaya ayrılır: `soft_deleted` (varsayılan 7 gün, ayarlanabilir taban 1 gün) → `deleting`. Soft-delete anında tüm düğümlerde havuz kapatılır ve API 410 döner; `DROP DATABASE` outbox adımı gecikmeli çalışır. `qala project restore <id>` ve `POST /admin/v1/projects/{id}/restore` durumu geri alır; uzlaştırıcı, süresi dolan soft-deleted projeleri normal silme akışına devreder.

**Kabul kriteri:** crash-injection 100 turda yetim veritabanı/blob yok; restore sonrası bağlantı hijyeni testi geçer; soft-delete süresince kota düşülmez ama disk kullanımı raporlanır.

### Faz 1 — Auth

#### A) Araştırma bulguları

- **NIST SP 800-63B-4 (Temmuz 2025):** v2'nin parola politikası (15 karakter taban, kara liste zorunlu, karakter türü yasağı, süreli değişim yok) güncel sürümle uyumludur; değişiklik gerekmez.
- **jsonwebtoken 10.x:** kripto backend'i trait'e taşındı; `rust_crypto` seçimi Ed25519'u saf Rust (RustCrypto) ile doğrular — musl hedefiyle uyumlu. [K8]
- **DBSC — Chrome 146 (Nisan 2026):** oturum çerezleri cihazda TPM destekli anahtara bağlanır; çalınan çerez kanıt üretmeden kullanılamaz. Üretim deneyimleri (Ağustos 2026) kayıt challenge'ının yanıt başlığıyla taşındığını, kısa ömürlü çerez + yenileme uç noktası modelinin infostealer saldırılarını pratikte etkisiz kıldığını raporlar. [K21]
- **FIDO Credential Exchange (CXP/CPF):** passkey'lerin sağlayıcılar arası taşınması için Ekim 2024'te yayımlanan taslaklar; 2026 itibarıyla ekosistem desteği hâlâ erken aşamada — uygulama değil, izleme kalemi. [K22]
- **webauthn-rs** aktif bakımda (Ekim 2026 sürümü); 1Password'ın `passkey-rs`'i WebAuthn L3 istemci tarafı için alternatif, sunucu tarafında webauthn-rs uygun kalır. [K23]
- **RFC 9700 (BCP 240, Ocak 2025)** OAuth güvenlik en iyi pratikleri; **RFC 9449 DPoP** token bağlama — OAuth akışları (Faz 6) bu ikisine göre denetlenir.

#### B) v2 tasarımına düzeltmeler

- **D3 — jsonwebtoken 10.x `rust_crypto`:** `JwtVerifier` tek kurucusu değişmez; backend feature'ı workspace'te sabitlenir. [K8]
  - **Uygulamada değişti (2026-12-09):** `rust_crypto` özelliği `rsa` crate'ini çeker (RUSTSEC-2023-0071, düzeltilmiş sürüm yok; `cargo deny` reddeder). Qala yalnızca EdDSA kabul ettiği için imza / doğrulama ağaçta zaten olan `ring` ile yapılır; JWS ayrıştırması ~60 satır, tek algoritma (`alg: none` / algoritma karıştırma yapısal olarak yok). Harici doğrulayıcılar için JWKS yine standart Ed25519 (`OKP`) yayımlar.
- Passkey kayıt/törenlerinde **conditional UI** (autocomplete="username webauthn") SDK tarafında desteklenir; webauthn-rs sürümü CI'da güncel tutulur. [K23]

#### C) Yeni özellikler

##### Y3 — Oturum ve cihaz yönetimi · Faz 1 API + Faz 4 konsol · v0.1.1 · S

Refresh aileleri zaten `auth` şemasında; meta veri eklenir: cihaz adı (UA'dan), IP hash'i (günlük tuz, formlardakiyle aynı), oluşturulma/son kullanım, `tv` ilişkisi. Uçlar: `GET /v1/auth/sessions` (kullanıcının kendi aileleri), `DELETE /v1/auth/sessions/{id}` (aile iptali + `tv` artışı). Konsolda "Cihazlar" sekmesi; "bu cihaz dışındakileri kapat" tek tık.

**Kabul kriteri:** iptal edilen aile, 30 sn tolerans penceresi içinde bile yenileme yapamaz; liste yalnızca `Ctx<Authed>` sahibinin ailelerini gösterir (RLS test matrisine eklenir).

##### Y4 — DBSC: cihaza bağlı oturumlar · v0.3+ (ertelendi: yalnız Chrome'da ve yeni) · M

Çerez modu açan projelerde opsiyonel. Kayıt: başarılı giriş yanıtında DBSC challenge başlığı; tarayıcı cihaz anahtarı üretir ve oturumu kayıt uç noktasına bağlar. Yenileme: `__Host-qala_sess_<pid>` çerezi kısa ömürlü (örn. 15 dk) olur; tarayıcı, kanıt imzalı yenileme isteğiyle çerezi tazeler — refresh token ailesiyle aynı rotasyon/tolerans kuralları geçerlidir. Desteklemeyen tarayıcılarda mevcut davranış aynen sürer (özellik algılama, zorunlu değil).

```rust
pub struct DbscSession { family: SessionId, key_thumbprint: [u8; 32] }
// Yenileme handler'ı: Verified<DbscProof> extractor'ı — kanıtsız istek derlemede reddedilir.
```

**Güvenlik tabanı:** DBSC açıldığında çerez ömrü tabanı 60 dk; kapatmak taban aşımı sayılmaz (opsiyonel özellik). **Kabul kriteri:** çerez + kanıt ayrık yakalandığında (çalınan çerez senaryosu) yenileme reddedilir ve aile iptal edilir; Chrome dışı tarayıcıda regresyon yok. [K21]

##### Y5 — Step-up doğrulama (ACR/AMR) · Faz 7 · v0.2 · M

v2'de yalnızca admin `UnsafeOverride` için MFA yeniden doğrulaması var. Genelleştirilir: JWT'ye `amr` (yöntemler) ve `auth_time` claim'leri eklenir; hassas kullanıcı uçları (e-posta değiştirme, passkey ekleme, API anahtarı oluşturma, hesap silme) taze doğrulama ister.

```rust
pub struct StepUp<T> { pub inner: T, pub at: UnixTime }   // yalnızca doğrulayıcı kurar
// extractor: auth_time ≤ 5 dk VE amr ⊇ {mfa} değilse 401 + WWW-Authenticate: step_up
```

SDK `step_up` akışını yönetir (passkey/TOTP/OTP). **Kabul kriteri:** bayat `auth_time` ile hassas uç 401 döner; `VerifiedClaims` kurucusu dışında `StepUp` üretilemez (tip testi).

##### Y6 — Genel OIDC köprüsü · Faz 6 · v0.2 · M

v2'de harici JWT **doğrulama** var (Clerk, Auth0, Keycloak, Firebase JWKS). Eksik olan, Qala'nın kendisinin OIDC **giriş akışı** başlatması: kendi Keycloak/Authentik/Zitadel'ini kullanan kurumsal kullanıcılar için `GET /v1/auth/oidc/{provider}/authorize` → code+PKCE → token → hesap bağlama. `oauth2` + `openidconnect` crate'leri (MIT/Apache-2.0); redirect izin listesi, `state`+`nonce`, yalnızca doğrulanmış e-postayla bağlama kuralları OAuth ile birebir aynıdır; tüm dış istekler `qala-egress`'ten geçer. RFC 9700 denetim listesi CI'a eklenir.

**Kabul kriteri:** Keycloak entegrasyon testi (testcontainers) geçer; e-postası doğrulanmamış OIDC hesabı mevcut Qala hesabına bağlanamaz.

### Faz 2 — Data API

#### A) Araştırma bulguları

- **PG 19 `COPY (FORMAT JSON, FORCE_ARRAY)`:** `COPY (sorgu) TO STDOUT (FORMAT JSON, FORCE_ARRAY)` tek bir JSON dizisini **akışla** üretir (NDJSON modu da var). `json_agg` sarmalayıcısının bellek/toplama maliyeti olmadan, Rust tarafı baytları ayrıştırmadan iletmeye devam eder. [K1, K5, K6]
- **PG 19 `ON CONFLICT DO SELECT`:** upsert'te çakışan satırı döndürmek için ikinci sorgu gerekmez. [K1]
- **PG 18 sanal generated column'lar:** saklama maliyeti olmadan hesaplanan kolonlar; indekslenemezler, INSERT/UPDATE hedefi olamazlar — şema önbelleği bunu bilmelidir. [K3, K4]
- **PostgREST:** aggregate fonksiyonları v12'den beri var (`?select=amount.sum()`); v14'ten itibaren MAJOR.PATCH sürümleme (yalnız çift majörler yayınlanır). Qala'nın PostgREST-uyumlu sorgu dili için parity hedefi netleşir. [K20]
- **pgvector 0.8+:** iterative index scan (`hnsw.iterative_scan = strict_order`) filtre + ANN birleşiminde "yeterli satır dönmemesi" sorununu çözer — **RLS altında vektör aramasının doğruluğu için kritik**: politika filtresi HNSW'den dönen adayları elerken indeks yeterli sonuç bulana kadar taramaya devam eder. `halfvec`, binary quantization, hybrid (BM25/RRF) desenleri olgunlaştı. [K18, K19]

#### B) v2 tasarımına düzeltmeler

- **D7 — Sıfır kopya JSON:** `COPY (sorgu) TO STDOUT (FORMAT JSON, FORCE_ARRAY)` akışı tek kod yoludur; Data API modülündeki `json_agg` sarmalayıcısının yerini alır. CSV dışa aktarma zaten COPY akışıydı. `statement_timeout` / `lock_timeout` COPY için de `SET LOCAL` ile geçerlidir. [K5]
- **D8 — Upsert:** `Prefer: resolution=merge-duplicates|ignore-duplicates` (PostgREST uyumu); PG 19'da `ON CONFLICT DO SELECT ... RETURNING` ile "get or create" tek tur. `Idempotency-Key` deposu (Y16) aynı mekanizmayı kullanır.
- **Şema önbelleği:** generated/identity kolonları işaretlenir; sanal kolonlar yazma hedefi olarak `Ident` çözümlemesinde reddedilir (tip hatası değil, çözümleme hatası — ama tek kapıdan).

#### C) Yeni özellikler

##### Y7 — Aggregate sorgular · Faz 2 · v0.1.1 · M

PostgREST parity: `?select=total:amount.sum(),count(),price.avg()&group_by=category`. `qala-query` gramerine `aggregate` düğümü eklenir (saf crate, fuzz hedefleri genişler). Tablo başına `aggregates_enabled` ayarı, **varsayılan kapalı** (deny-by-default); RLS her zaman uygulanır; grup sayısı üst sınırı 1.000, `count(*)` dışındaki aggregate'ler kolon yetkisi matrisine tabidir. `?having=` ilk sürümde yok (kapsam disiplini).

**Kabul kriteri:** RLS test matrisi aggregate × aktör kombinasyonlarını kapsar; fuzzer 1 saat panik bulmaz; aggregate sorguları da 8 sn süre sınırına tabidir.

##### Y8 — Tam metin arama yardımcıları · Faz 2 · v0.1.1 · S

Şablon: panelde "arama kolonu" işaretlenince `tsvector` generated column + GIN indeksi migration'ı üretilir (`qala-policy` şablonu). Sorgu: `?fts=websearch:<kullanıcı metni>` → `websearch_to_tsquery` (parametreli), sıralama `ts_rank` ile sabit ifade. Dil, proje ayarı (Türkçe dahil `regconfig` listesi). Highlight için RPC şablonu (`ts_headline`). Keyset pagination ile uyumlu.

**Kabul kriteri:** kullanıcı metni hiçbir koşulda SQL metnine girmez (parametre testi); Türkçe `regconfig` ile örnek sorgu doğru kök bulur.

##### Y9 — Vektör arama (pgvector) · Faz 7 · v0.2 · L

`pgvector` uzantı izin listesine alınır (doctor: kurulu mu, sürüm ≥ 0.8 mi). `vector`/`halfvec` kolonları şema önbelleğinde tipli; sorgu dili `?order=embedding.cosine_distance` + `?vector=embedding:[0.1,...]` + `?k=20` (veya `POST /v1/rpc/vector_search` şablonu). `ScopedTx` içinde `SET LOCAL hnsw.iterative_scan = 'strict_order'` ve `hnsw.max_scan_tuples` üst sınırı — **RLS filtresi altında k sonuç garantisi**. Filtreli arama, embed derinliği ve join sınırları aynen geçerli; brute-force fallback süreye tabidir.

**Kabul kriteri:** RLS matrisi vektör kolonunu kapsar; "kullanıcı A'nın görebildiği ≥ k satır varken sorgu k sonuç döndürür" testi (iterative scan doğruluğu); indeks yokken 8 sn sınırında kesilir. [K18, K19]

##### Y10 — Embedding iş hattı · Faz 7 · v0.2 · L

Kolon "embedding kaynağı" olarak işaretlenir (örn. `body` → `body_emb`). INSERT/UPDATE trigger'ı outbox'a iş yazar; `qala-jobs` işçisi `EmbeddingProvider` adaptörünü çağırır (OpenAI-uyumlu HTTP, yerel Ollama/TEI; hepsi `qala-egress` üzerinden, alan adı izin listesi). Sonuç yalnızca hedef kolona yazılır (servis rolü, kolon yetkisiyle daraltılmış); kota (token/gün), retry + dead-letter, `qala embeddings backfill <tablo>` komutu. MCP'ye `qala.search` aracı eklenir (salt okunur, Y9 yolunu kullanır).

```rust
#[async_trait]
pub trait EmbeddingProvider: Send + Sync {
    fn id(&self) -> &'static str;
    async fn embed(&self, texts: &[&str], model: &ModelId) -> Result<Vec<Vec<f32>>, EmbedError>;
}
```

**Kabul kriteri:** sağlayıcı kesintisinde kuyruk şişmez (sınırlı bekleyen iş); dead-letter panelde görünür; embedding metni log'a yazılmaz (Secret disiplini, PII).

##### Y11 — RLS politika simülatörü · Faz 4 konsol · v0.1.1 · M

"Bu satırı neden göremiyorum?" — panelde aktör (anon / kullanıcı A / servis) ve isteğe bağlı satır seçilir; sunucu, o aktörün rolü ve claim'leriyle **yalnız geri alma yapabilen** bir transaction açar, sorguyu çalıştırır ve hangi politikanın elediğini raporlar (`EXPLAIN` + politika adım adım değerlendirme).

```rust
pub struct SimulationTx<'a> { tx: ScopedTx<'a> }   // commit() YOK — tip düzeyinde salt okunur
impl SimulationTx<'_> { pub async fn explain_access(&self, q: &Query<Ident>) -> AccessReport { ... } }
// Drop → rollback. Simülatörden yazma denemesi derlenmez.
```

**Kabul kriteri:** simülatör hiçbir durumda veri değiştiremez (tip testi + entegrasyon testi); rapor, RLS test matrisindeki senaryolarla birebir aynı kararı verir.

##### Y12 — Sorgu içgörüleri ve indeks danışmanı · v0.3+ (ertelendi) · M

Konsola proje bazlı "Performans" sekmesi: `pg_stat_statements` (doctor: `shared_preload_libraries` kontrolü, managed profilde FALLBACK), yavaş sorgu listesi, `auto_explain` örnekleme (opsiyonel, `log_min_duration` tabanı 500 ms). İndeks danışmanı: `pg_qualstats` + **HypoPG** ile "ne olurdu" analizi — indeks önerisi gerçek maliyet tahminiyle gösterilir, oluşturma tek tık (`CREATE INDEX CONCURRENTLY`, kullanıcı migration yolundan). PG 19'da `pg_plan_advice`/`pg_stash_advice` ile plan sabitleme ileri seviye seçenek olarak sunulur. [K32, K1]

**Kabul kriteri:** önerilen hipotez indeks gerçek indeks oluşturmadan maliyet farkı raporlar; managed profilde uzantı yoksa danışman EXPLAIN tabanlı sezgisel moda düşer ve bunu açıkça etiketler.

### Faz 3 — Rate limit + anahtarlar

#### A) Araştırma bulguları

- `governor` (GCRA) tasarımı geçerli; PG 19'un UNLOGGED tablo ve LISTEN/NOTIFY iyileştirmeleri kota kiralama yolunu rahatlatır. Değişiklik gerekmez.
- **Gizli veri tarama (secret scanning) ekosistemi:** GitHub ve benzeri tarayıcılar, sağlayıcı öneki + sağlama toplamı içeren anahtar biçimlerini çevrimdışı doğrulayabilir. Qala'nın `pk_`/`sk_` önekleri zaten var; sağlama toplamı eklenirse sızan anahtarlar repo taramasında yakalanır.
- **Standard Webhooks** spesifikasyonu (webhook-id/-timestamp/-signature başlıkları, HMAC-SHA256, çoklu imza listesi) sektör standardı hâline geldi — Y29 ve Y19 bunu kullanır. [K27]
- **RFC 9700** OAuth BCP: anahtar/token uçlarının denetim listesi.

#### B) v2 tasarımına düzeltmeler

- Kota kiralama ve GCRA aynen korunur; `RateStore` Postgres uygulaması PG 19'da test edilir.
- Anahtar biçimi değişikliği geriye uyumlu yapılır: eski anahtarlar geçerli kalır, yeni üretilenler yeni biçimde olur.

#### C) Yeni özellikler

##### Y13 — Taranabilir anahtar biçimi · Faz 3 · v0.1.1 · S

Yeni biçim: `qala_sk_<v1>_<proje>_<base62(24 bayt)>_<crc32>` — proje kimliği veritabanına gitmeden çözülür (yanlış projede anında ret); sürüm alanı ve CRC32 sağlama toplamı (base62) sayesinde tarayıcılar rastgele dizeleri eleyip gerçek anahtarları çevrimdışı doğrular. `qala secrets scan <dizin>` komutu (regex + checksum, `crc32fast` MIT/Apache) repo/CI taraması yapar; GitHub secret scanning partner programına başvuru opsiyonel. Eski anahtarlar süresiz geçerli, rotasyonda yeni biçim önerilir.

**Kabul kriteri:** tarayıcı test anahtarlarını fixture repoda bulur; 1 MB rastgele korpusta sıfır yanlış pozitif; anahtarın kendisi hâlâ yalnızca `TokenHash` olarak saklanır.

##### Y14 — Anahtar yaşam döngüsü · Faz 3 · v0.1.1 · S

`api_keys`'e: `expires_at` (opsiyonel, varsayılan süresiz; panelde 90 gün önerisi), `last_used_at` (bellekte toplama + 5 sn artımlı yazma, mevcut mekanizma), rotasyon için **çakışma penceresi** (aynı kapsamda iki aktif `sk_`, eski anahtar için ayarlanabilir 24 saate kadar geçerlilik), anahtar başına rate limit override ve opsiyonel IP/CIDR bağlama (güvenlik duvarı modülüyle aynı prefix ağacı). Tümü audit'li.

**Kabul kriteri:** süresi dolan anahtar 401; rotasyon penceresi dışında eski anahtar 401; `last_used` yazımı istek başına DB yazması üretmez.

##### Y15 — Kullanım ölçümü ve kotalar · Faz 3 (ölçüm) + Faz 7 (faturalama adaptörü) · v0.1.1 · M

`usage_daily` zaten var; saatlik rollup eklenir ve `GET /admin/v1/usage?project=&from=&to=` ile dışa açılır (istek, egress bayt, storage bayt, realtime bağlantı-dakika, SMS, embedding token). Proje başına **yumuşak/sert kotalar**: yumuşakta uyarı (e-posta + Standard Webhooks bildirimi), sertte ilgili modül 429/507. Faturalama hazır dışa aktarma: Stripe meter event adaptörü (opsiyonel feature, `qala-egress` üzerinden) — çekirdek faturalama yapmaz, yalnız ölçüm verir.

**Kabul kriteri:** kota aşımında yalnız ilgili modül durur (auth girişleri kota dışıdır); ölçüm yazımı sıcak satır üretmez (mevcut toplama mekanizması); usage API'si Management API yetki modeliyle korunur.

##### Y16 — Idempotency-Key deposu · Faz 3 · v0.1.1 · S

Data API'de anılan `Idempotency-Key` somutlaştırılır: `qala.idempotency_keys(project, key, fingerprint, response, created_at)` — 24 saat retention (housekeeping partition'ı). `INSERT ... ON CONFLICT DO SELECT` ile atomik "get or create". Gövde parmak izi uyuşmazsa 422; tekrar isteğinde kayıtlı yanıt `Idempotent-Replay: true` başlığıyla döner. Aynı mekanizma forms gönderimi ve webhook tetikleme uçlarına da bağlanır.

**Kabul kriteri:** 100 paralel aynı-anahtar isteği tek yanıt üretir (yük testi); fingerprint uyuşmazlığı reddedilir; retention sonrası anahtar yeniden kullanılabilir.

### Faz 4 — SDK + Console + Forms + MCP

#### A) Araştırma bulguları

- **MCP 2026-07-28 spesifikasyonu:** protokol çekirdeği **stateless** — oturum el sıkışması ve `Mcp-Session-Id` başlığı kaldırıldı; her istek bağımsız, yatay ölçekleme ve yük dengeleme basitleşti. 2025-11-25'teki deneysel Tasks primitifi SEP-2663 (Nisan 2026) ile çekirdekten çıkarılıp extension'a taşındı. [K15, K16]
- **rmcp (resmi Rust SDK):** 2026-07-28'i uyguluyor, 2025-11-25 ve öncesiyle uyumlu. **CVE-2026-64684:** `StreamableHttpClientTransport` özel başlıkları cross-origin redirect'te yeni origin'e taşıyordu; 2.1.0'da düzeltildi. [K17, K14]
- **MCP yetkilendirme:** OAuth resource-server modeli, RFC 9728 Protected Resource Metadata ve RFC 8707 Resource Indicators — Qala'nın proje bazlı `iss`/`aud` JWT'siyle doğal uyum.
- **ALTCHA:** PoW tabanlı çekirdek aynı; **Sentinel** (self-hosted, ticari) kurumsal seçenek olarak ortaya çıktı — adaptör olarak eklenebilir, çekirdeğe bağımlılık yok. [K33]
- Panel: Svelte 5 (runes) kararlı; ts-rs tip üretimi değişmedi.

#### B) v2 tasarımına düzeltmeler

- **D6 — rmcp ≥ 2.1.0** sabitlenir; MCP istemci taşıması (uzak MCP sunucularına bağlanma senaryosu) `qala-egress` istemcisiyle değiştirilir veya redirect politikası kapatılır — CVE deseninin yapısal çözümü zaten egress kapısıdır. [K14]
- **D13 — qala-mcp hedefi 2026-07-28** (stateless Streamable HTTP) + 2025-11-25 uyum modu. Tasks extension'ı **uygulanmaz** (deneysel); uzun işler `qala-jobs` üzerinden iş kimliği döndüren araçlarla çözülür — stateless çekirdekle uyumlu.
- MCP token'ları: proje bazlı kısa ömürlü token (v2) + `aud` bağlaması (`VerifiedClaims` zaten tek kurucudan) + RFC 9728 metadata uç noktası.

#### C) Yeni özellikler

##### Y17 — MCP v3 hizalaması · Faz 4 · v0.1.1 · M

`/mcp` stateless Streamable HTTP; `/.well-known/oauth-protected-resource` (RFC 9728) proje bazlı yayınlanır. Araç anotasyonları: okuma araçları `readOnlyHint=true`, yazma araçları `destructiveHint=true` + panel onayı (v2 kuralı) + elicitation ile kullanıcıdan açık onay isteme (2025-06-18+ istemcilerde). Şema, MCP **resource** olarak sunulur (`qala://schema/<tablo>`); başlangıç **prompt** şablonları eklenir. Tablo içerikleri "veri" işaretli kalır (prompt injection savunması, v2).

**Kabul kriteri:** iki düğüm arkasında yapışkan oturum olmadan MCP istemci testi geçer; yazma aracı onaysız çalışmaz; rmcp sürüm denetimi CI'da yeşil. [K14, K15, K17]

##### Y18 — Konsol Güvenlik Merkezi + audit dışa aktarımı · Faz 4 · v0.1.1 · M

Dağınık güvenlik ekranları tek merkezde: `qala.lint()` bulguları (FORCE RLS, WITH CHECK, security_invoker, kolon yetkileri), `UnsafeOverride` sicili (gerekçe + kalıcı uyarı), cihazlar (Y3), kötüye kullanım istatistikleri (mevcut), anahtar sağlığı (Y14). **Audit dışa aktarımı:** `GET /admin/v1/audit/export?format=json|csv` (partition'lı `audit_log`'dan akışlı) ve SIEM webhook'u (Standard Webhooks imzalı, `qala-egress` üzerinden, alan adı izin listesi). Retention tabanı 30 gün (v2) korunur.

**Kabul kriteri:** dışa aktarma akışlıdır (belleğe alınmaz); SIEM webhook'u imza doğrulamasından geçer; export yetkisi salt-okunur rolde yoktur.

##### Y19 — Forms v2 · Faz 4 (imza) + Faz 7 (dosya alanı) · v0.2 · M

- Form bildirim webhook'ları **Standard Webhooks** imzalı (Y29 altyapısı). [K27]
- **Dosya yükleme alanı:** form tanımına `file` alanı; gönderim, storage hattından geçer (MIME tespiti, boyut, opsiyonel ClamAV) ve bot koruması işaretli bucket kuralına tabidir; spam kutusuna düşen gönderimin dosyası karantinada tutulur.
- **ALTCHA Sentinel adaptörü** (opsiyonel `CaptchaVerifier` uygulaması, self-hosted kurulumlar için); varsayılan katman 1–5 değişmez, veri üçüncü tarafa gitmez. [K33]
- Form analitiği: dönüşüm oranı, katman bazlı ret/spam istatistikleri (mevcut "Kötüye kullanım" ekranıyla birleşik).

**Kabul kriteri:** dosyalı form gönderimi PoW + imzalı token olmadan reddedilir; virüslü dosya spam kutusuna değil, karantinaya gider ve audit'e düşer.

##### Y20 — Terraform sağlayıcısı + GitOps · v0.3+ (ertelendi) · M

Management API zaten CLI/MCP/Terraform için tasarlanmıştı. `terraform-provider-qala` (ayrı repo, Go — Terraform ekosistemi gereği; MPL-2.0, izin listesinde): `qala_project`, `qala_settings`, `qala_bucket`, `qala_form`, `qala_api_key` kaynakları; import desteği. `qala settings push --plan` kuru çalıştırma diff'i üretir (Terraform plan benzeri); drift tespiti `qala settings diff` ile CI'da çalışır. Gizli değerler state'e düz yazılmaz (write-only argümanlar + zarf şifreli saklama).

**Kabul kriteri:** `terraform apply` ile sıfırdan proje + ayar + bucket kurulur; `plan` boş diff verir (idempotent); state dosyasında ham secret bulunmaz.

### Faz 5 — Realtime + Storage

#### A) Araştırma bulguları

- **PG 19 LISTEN/NOTIFY:** çok kanallı iş yüklerinde ölçeklenme iyileştirmeleri — v2'nin NOTIFY tabanlı fan-out kararını güçlendirir. [K1]
- **WALRUS (Supabase Realtime):** mantıksal çoğaltma slot'u + WAL üzerinden RLS denetimi; 8 KB NOTIFY sınırı ve kuyruk taşması riski yok, teslim kalıcılığı yüksek; bedeli slot yönetimi, WAL birikmesi riski ve karmaşıklık. PG 19 ilk slotla `wal_level`'i otomatik yükseltir ve `retain_dead_tuples` ekler — maliyet düşüyor ama sıfırlanmıyor. **Karar: v0.1'de NOTIFY + change_log korunur; WAL tabanlı teslim v0.3 araştırma kalemi (Y35 ile birlikte).** [K26, K1]
- **S3/R2 koşullu yazmalar:** `If-None-Match` / `If-Match` PutObject'te atomik değerlendirilir (R2 docs, Kasım 2026) — yükleme tamamlama ve tekilleştirme için yapı taşı. [K25]
- **tus (resumable upload):** Rust tarafında `tus-rs` (tipli header/storage/locking/hook trait'leri) ve `fileloft-axum` (Nisan 2026, kompozabl crate'ler) olgunlaşıyor; lisans denetiminden sonra adaptör veya yerleşik uygulama. [K34]

#### B) v2 tasarımına düzeltmeler

- **D12 — Storage tamamlama koşullu yazma:** bekleyen satır → akışlı yazma → tamamlama akışının son adımı `If-None-Match: *` (veya ETag `If-Match`) ile yapılır; çökme sonrası tekrar denemede çift blob/üzerine yazma yapısal olarak engellenir. Crash-injection testine "tamamlama anında öldürme" noktası eklenir. [K25]
- **Public bucket CDN önbelleği:** içerik adresli anahtarlarda `Cache-Control: public, max-age=31536000, immutable`; üzerine yazılabilir anahtarlarda kısa TTL + surrogate-key purge (yazma sonrası outbox adımı). **Silme de purge tetikler** (dosya, proje veya KVKK silmesi); CDN purge desteklemiyorsa `immutable` kullanılmaz, kısa TTL uygulanır. Render preset önbelleği (mevcut) aynı kurallara bağlanır. Çerezsiz ayrı alan adı kuralı değişmez.
- Realtime: NOTIFY kuyruk alarmı (`pg_notification_queue_usage()`) aynen korunur.

#### C) Yeni özellikler

##### Y21 — Devam noktası (cursor) ve replay API · Faz 5 · v0.1.1 · S

`change_log` zaten webhook kaynağı ve devam noktasıydı; resmileştirilir: opak cursor `(partition_id, seq)` base64. `GET /v1/realtime/replay?table=&since=<cursor>&limit=` — RLS uygulanır (DELETE yetkisi eski satır kopyasından, mevcut kural), retention 2 gün (v2). SDK resync'i tam yeniden çekme yerine replay ile yapar; abonelik düşüşlerinde yalnız kaçan olaylar alınır.

**Kabul kriteri:** 1.000 abone + ağ kesintisi senaryosunda replay, kaçan olayları eksiksiz ve yetki filtreli getirir; cursor retention dışındaysa temiz `resync_required` sinyali döner.

##### Y22 — SSE yedek taşıması · Faz 7 · v0.2 · M

`GET /v1/realtime/stream?ticket=<tek kullanımlık>` → `text/event-stream`; WebSocket'in geçmediği proxy/mobil ağlarda yedek. `Last-Event-ID` başlığı Y21 cursor'ı ile devam eder. Aynı gruplu okuma, geri basınç ve yetki değişimi kuralları geçerli (tek yönlü olduğu için broadcast/presence istemciden istemez). Bağlantı bütçesi ve rate limit WS ile paylaşılır.

**Kabul kriteri:** SSE istemcisi WS ile aynı olay sırasını görür; yavaş SSE istemcisi bellek şişirmez (sınırlı kuyruk + resync); ticket tek kullanımlık.

##### Y23 — tus ile kesintili yükleme · Faz 7 · v0.2 · M

`/v1/storage/tus` (creation, HEAD, PATCH, DELETE): oluşturma anında kota **rezerve** edilir (atomik, mevcut kota transaction'ı); PATCH akışları S3 multipart'a eşlenir (yerel diskte append); tamamlama D12 koşullu yazmayla; süresi dolan yarım yüklemeler housekeeping GC'siyle temizlenir (multipart lifecycle kuralı zaten vardı). Bot koruması işareti bucket'ta zorunluysa creation uç noktası `Verified<ChallengeToken>` ister. `tus-rs` trait sözleşmesi adaptör olarak veya yerleşik uygulama (lisans denetimi sonrası). [K34, K25]

**Kabul kriteri:** 100 MB yükleme 10 kez kesilip devam eder, tek blob oluşur; kota rezervasyonu çökme sonrası sızdırmaz (crash-injection); yarım yükleme 24 saatte GC edilir.

##### Y24 — Presigned doğrudan yükleme · Faz 7 · v0.2 · M

`POST /v1/storage/upload-url` → kısa ömürlü (≤ 15 dk) presigned PUT + bekleyen satır; istemci baytları **doğrudan S3/R2'ye** gönderir (Qala bant genişliği harcanmaz). Tamamlama: istemci `POST /v1/storage/complete` → sunucu HEAD ile boyut/MIME doğrular, kota düşer, işleme hattı asenkron çalışır (mevcut kuyruk). `StorageBackend::presign` trait'i zaten vardı; yerel disk adaptöründe bu uç 501 döner (çok düğümde S3 zorunlu kuralıyla tutarlı).

**Kabul kriteri:** presigned URL ile yüklenen dosya hatadan geçer; boyut aşımı tamamlamada reddedilir ve blob GC edilir; imzalı URL süresi dolunca yükleme yapılamaz.

##### Y25 — Realtime kanal yetkilendirmesi · Faz 5 · v0.1.1 · S

Broadcast/presence kanalları için RLS destekli yetki: `qala.realtime_channels` tablosu (kanal adı deseni, okuma/yazma politikası) veya politika fonksiyonu; abonelik ve yayın sırasında `ScopedTx` ile denetlenir (postgres_changes zaten RLS'liydi). Kanal başına yayın rate limit'i (governor) ve presence sahteciliği savunması (presence durumu yalnızca kendi `UserId`'si adına yazılabilir — tip düzeyinde).

**Kabul kriteri:** kullanıcı A, B'nin özel kanalına abone olamaz/yayın yapamaz (RLS matrisine realtime kanal kolonu eklenir); presence başkası adına yazılamaz.

### Faz 6 — Rust'a özgü genişletmeler

#### A) Araştırma bulguları

- **Wasmtime CVE-2026-115889 ve CVE-2026-115893 (Ekim 2026, CVSS 9.9):** Cranelift derleyici hataları kötü niyetli WASM modülünün kum havuzundan kaçmasına izin veriyordu (biri ARM64'e özgü). 19–20 Ekim'de 36.0.19, 48.0.7, 49.0.4, 50.0.0 ile kapatıldı; desteklenmeyen hatlar yama almadı. **LTS politikası:** her 12. sürüm LTS (24, 36, 48, …), 24 ay güvenlik desteği; diğer sürümler 2 ay. [K10, K11]
- **WASI 0.3 (11 Haziran 2026):** async, Component Model'e yerleşik; Wasmtime 45/46+ destekler, Rust bağlamaları `wasip3` crate'inde. Component Model ile Rust dışı dillerde (JS: componentize-js, Python: componentize-py) eklenti yazmak pratikleşti. [K12]
- **pgrx 0.20.1:** nihai PG 19 desteği; `cargo pgrx package` çapraz platform paketleme. [K13]
- **Standard Webhooks:** imza başlıkları ve çoklu imza (anahtar rotasyonu) standardı. [K27]
- **PG 17 artımlı yedekleme:** `pg_basebackup --incremental` + `pg_combinebackup` — pgBackRest birincil kalmak kaydıyla hafif alternatif.

#### B) v2 tasarımına düzeltmeler

- **D5 — wasmtime LTS sabitlemesi:** workspace `wasmtime = "48.0.7"` (LTS) veya daha yeni destekli hat; `deny.toml`'a `wasmtime < 48.0.7` ve `rmcp < 2.1.0` ban; güvenlik bülteni aboneliği (Bytecode Alliance) operasyon runbook'una eklenir. Önceden derlenmiş modül önbelleği sürüm değişiminde geçersiz kılınır (mevcut AOT önbellek anahtarına wasmtime sürümü eklenir). Fuel + epoch + bellek limiti aynen korunur. [K10, K11]
- **D9 — pgrx 0.20.x:** uzantı CI'ı PG 19; saf SQL geri dönüş fonksiyonları değişmez. [K13]
- Eklenti manifestine `abi` alanı eklenir (Y26, ertelendi); mevcut manifestler `abi = "core"` varsayılır (geriye uyumlu).

#### C) Yeni özellikler

##### Y26 — Component Model eklentileri (WASI 0.3) · v0.3+ (ertelendi: WASI 0.3 genç) · L

`qala-plugin.toml`'a `abi = "core" | "component"` eklenir. Component yolunda host arayüzü WIT ile tanımlanır:

```wit
// wit/qala-plugin.wit
package qala:plugin@0.3.0;
interface host {
  query: func(request: string, body: option<string>) -> result<string, error>; // Data API sorgu dili, ham SQL değil; çağıranın Ctx'i + RLS
  fetch: func(req: request) -> result<response, error>;                        // manifest izinleri + egress
  log: func(level: level, msg: string);
}
world hook { import host; export handle: func(event: event) -> result<action, error>; }
```

SDK'lar: Rust (`wasip3` + `wit-bindgen`), TypeScript (componentize-js), Python (componentize-py) — aynı konformans test paketi üç dilde de geçer. Fuel/epoch/bellek limitleri component'lerde de uygulanır (wasmtime desteği mevcut); `hooks` feature'ı kapalıyken hiçbir şey binary'ye girmez. Çekirdek wasm (MVP) yolu v0.1 eklentileri için korunur. [K12]

**Kabul kriteri:** aynı filigran eklentisi üç dilde derlenip konformans testinden geçer; manifest dışı yetenek çağrısı hata alır; 16 MB bellek ve fuel aşımı kesme ile durdurulur.

##### Y27 — Opsiyonel süreç izolasyonu · Faz 6 · v0.2 · M

CVE-2026-115889/115893 sonrası savunma derinliği: güvenilmeyen (çok kiracılı SaaS) eklentiler için `hooks.isolation = "process"` ayarı. Eklenti, havuzlanmış ayrı işçi süreçlerde çalıştırılır (Unix socket IPC, `seccompiler` ile seccomp-bpf, no-new-privs, RLIMIT); ana süreçte wasmtime yine fuel/epoch uygular. Varsayılan `in-process` (güvenilir, tek kiracılı kurulumlar; RAM hedefi < 25 MB korunur); süreç başına ~+8 MB maliyet dokümante edilir. Ayar kapsamı: sunucu → proje.

**Kabul kriteri:** işçi süreç öldürüldüğünde istek temiz hata alır, ana süreç etkilenmez; seccomp profili ihlal denemesi audit'e düşer; varsayılan modda boşta RAM ölçümü değişmez. [K10]

##### Y28 — İmzalı eklentiler ve kayıt politikası · Faz 7 · v0.2 · M

`qala plugin add --verify` cosign/sigstore imzası doğrular (`sigstore-rs`, Apache-2.0); sunucu politikası: imzasız eklenti reddi (varsayılan kapalı, kurumsal profilde açık), organizasyon izin listesi, eklenti SBOM'u ve güncellemede **izin diff'i** (yeni yetenek isteyen sürüm yeniden onay ister — mevcut manifest onayı genişler). Eklenti deposu (registry) v0.3'e bırakılır; v0.2'de imza + politika yeterli.

**Kabul kriteri:** imzasız eklenti politikası açıkken yüklenemez; izin genişleten güncelleme onaysız etkinleşmez; SBOM `cargo cyclonedx` ile üretilir.

##### Y29 — Webhooks v2 (Standard Webhooks) · Faz 6 · v0.2 · M

Teslim biçimi standarda taşınır: `webhook-id`, `webhook-timestamp`, `webhook-signature` (HMAC-SHA256, `v1,<base64>`; rotasyonda çoklu imza listesi). `standardwebhooks` crate (MIT) veya yerleşik eşdeğer. Yeni: **replay** (`POST /admin/v1/webhooks/{id}/replay` — `webhook_deliveries` partition'ından, 14 gün), uç nokta başına devre kesici (ardışık N başarısızlıkta askıya alma + bildirim), olay kataloğu tipleri ts-rs'den üretilir. SSRF koruması (`qala-egress`) ve retry/backoff (v2) aynen korunur. [K27]

**Kabul kriteri:** standardın referans doğrulayıcısı imzaları kabul eder; replay aynı `webhook-id` ile gider (tüketici tekilleştirmesi); devre kesici askıya alma e-postası gönderir.

##### Y30 — Yedekleme v2 · Faz 6 · v0.2 · M

- **Artımlı yedekleme** (PG 17 ile geldi) seçeneği (`pg_basebackup --incremental` + `pg_combinebackup`); pgBackRest PITR birincil kalır, küçük kurulumlar için hafif yol.
- **Yeni projeye geri yükleme:** `qala restore --as-project <yeni-ad>` — yedekten yeni `p_<id>` veritabanı + roller (provisioning adımları yeniden kullanılır); anahtarlar yeni projede yeniden üretilir (eski imza anahtarları taşınmaz, oturumlar geçersiz — v2 notuyla tutarlı).
- **Otomatik geri yükleme tatbikatı:** yılda bir (v2) → çeyreklik otomatik doğrulama (testcontainers'ta geri yükleme + bütünlük sorguları + RPO/RTO ölçümü raporu). İmza anahtarlarının yedekteki zarf şifreli saklaması (v2) korunur.

**Kabul kriteri:** artımlı zincirden geri yükleme tatbikatı geçer; `--as-project` sonrası bağlantı hijyeni ve RLS matrisi yeni projede yeşil; tatbikat raporu RPO/RTO sayılarını içerir.

### Faz 7 — v0.2 özellikleri

#### A) Araştırma bulguları

- **Play Integrity 1.5.0 (Ağustos 2025) / 1.6.0 (Kasım 2025):** yeni **remediation dialog** kodları (`GET_INTEGRITY`, `GET_STRONG_INTEGRITY`) ve `IntegrityManager.showDialog` — kullanıcı, cihaz bütünlüğü sorunlarını uygulama içinden düzeltebilir; token yanıtındaki eski `showDialog` deprecated; Standard ve Classic istekler için minimum Android API 23. [K28]
- **SMS pumping / AIT:** Twilio Advanced SMS Pumping Protection gibi sağlayıcı taraflı sinyaller olgunlaştı; Qala'nın ülke listesi + numara/IP limiti + günlük kota kontrolleri (v2) doğru katmanlar, sağlayıcı sinyal adaptörü eklenmeli. [K29]
- **Senkronizasyon motorları (2026):** TanStack DB, ElectricSQL, Zero okuma-yolu senkronizasyonunda; PowerSync offline-yazma destekli. Hiçbiri Qala'nın RLS-öncelikli modeline kutudan uymaz — adaptör/araştırma kalemi (Y35). [K30]
- **PostgreSQL Anonymizer 2.0 (Ocak 2025):** dinamik maskeleme, statik maskeleme, anonim dump, maskeleme görünümleri — anonim branch/export için hazır yapı taşı (PostgreSQL License). [K31]
- **pgroll:** sürümlü şema görünümleriyle expand/contract otomasyonu, otomatik backfill, anında geri alma — `qala db push --plan` için ilham (araç Go; Qala planlayıcısı Rust'ta yerleşik yazılır). [K24]

#### B) v2 tasarımına düzeltmeler

- **D14 — Attestation:** `AttestationVerifier` Play Integrity adaptörü standard request + remediation dialog kodlarını SDK'ya taşır; izleme → zorunlu mod geçişi (v2) korunur; minimum API 23 notu SDK dokümanına eklenir. App Attest/DeviceCheck tarafı değişmedi. [K28]
- **D15 — Mesajlaşma AIT sertleştirme:** `Messenger` SMS adaptörlerine opsiyonel sağlayıcı dolandırıcılık sinyali (örn. Twilio Verify risk skoru) eklenir; ülke listesi + numara/IP limiti + günlük kota (v2) korunur; numara öneki/aralık engelleme listesi panele eklenir. Sinyal "ret" değil, risk skoruna girdi olur (qala-abuse karar modeli). [K29]

#### C) Yeni özellikler

##### Y31 — Crypto-shredding + DSAR (KVKK/GDPR) · Faz 7 · v0.2 · L

v2'de ertelenen "kullanıcı başına anahtar silme" somutlaşır. Anahtar hiyerarşisi: proje KEK (zarf şifreli, mevcut) → **kullanıcı DEK** (opsiyonel, kolon `Encrypted<T>` işaretinde "kullanıcı kapsamlı" seçilir). `qala user forget <id>` / `POST /v1/auth/user/forget` (step-up Y5 zorunlu): kullanıcı DEK'i ve kör indeks tuzu imha edilir → tüm şifreli kolonlar ve kör indeksler okunamaz hâle gelir; düz metin kolonlar için silme/anonimleştirme politikası ayrıca tanımlanır (panelde kolon bazlı). Denetim izi tombstone olarak kalır (içerik değil, olay).

**DSAR export:** `POST /v1/auth/user/export` → asenkron iş (qala-jobs), şema önbelleğinden kullanıcıya bağlı tüm tablolar taranır (FK grafiği + `user_id` kolon işareti), JSON paketi + imzalı URL (7 gün). Rate limit: kullanıcı başına günde 1.

**Kabul kriteri:** forget sonrası veritabanı dökümünde kullanıcının şifreli verisi okunamaz (döküm testi); export paketi RLS matrisindeki kullanıcı tablolarının tamamını kapsar; DEK imhası outbox ile atomik ve crash-injection güvenli.

##### Y32 — Anonimleştirilmiş branch ve export · Faz 7 · v0.2 · M

`qala project branch --anonymize` (v2'deki branch'in genişlemesi): `CREATE DATABASE ... TEMPLATE` kopyası sonrası maskeleme kuralları uygulanır — yerleşik maskeleme fonksiyonları (e-posta, ad, telefon, adres faker'ları) veya uzantı varsa PostgreSQL Anonymizer kuralları. `qala project export --anonymize` aynı kuralları kullanır. Planlı yenileme (cron: "her gece staging branch'ini tazele") ve branch TTL + kota (disk) eklenir. Kullanım: CI test verisi, staging, analitik — gerçek PII kopyalanmaz. [K31]

**Kabul kriteri:** anonim branch'te maskeli kolonlarda gerçek değer kalmaz (örneklem testi); maskeleme kuralları deterministic seed ile tekrar üretilebilir; branch TTL sonunda outbox temizliği çalışır.

##### Y33 — Sıfır kesinti migration planlayıcısı · v0.3+ (ertelendi) · L

`qala db push --plan` şema diff'inden **expand/contract planı** üretir (pgroll yaklaşımı): her kırıcı değişiklik için sürümlü görünüm (N-1 uygulaması eski görünümle çalışmaya devam eder), otomatik backfill işi (qala-jobs, parti boyutu ve süre sınırı), kilit analizi lint'i (`ACCESS EXCLUSIVE` gerektiren adımlar açıkça işaretlenir ve alternatif önerilir), geri alma penceresi. `--apply` planı kullanıcı migration yolundan geçirir (advisory lock, lock_timeout, expand/contract ve N-1 uyumu zaten v2'de vardı — bu özellik onu **kullanıcı şemalarına** da taşır). [K24]

**Kabul kriteri:** kolon yeniden adlandırma senaryosunda N-1 binary + N şema testi kesintisiz geçer; backfill 1M satırda süre sınırına uyar; plan `--dry-run` çıktısı insan onaylıdır.

##### Y34 — Okuma replikaları · Faz 8 · v0.3 · L

v2'de ertelenmişti; PG 19 `WAIT FOR LSN` ile somut plan: ayrı salt-okunur sqlx havuzu (`ReadPool`, yalnızca `SELECT` — tip düzeyinde `ReadOnlyTx`), yazma sonrası LSN token'ı (`pg_current_wal_lsn()` → istemciye `X-Qala-LSN`), okuma isteği `WAIT FOR LSN <token> TIMEOUT '2s'` ile read-your-writes bekler, zaman aşımında primary'ye düşer. `Prefer: max-staleness=<sn>` ile bilinçli bayat okuma; yönlendirme yalnızca anon/servis GET'lerinde. doctor: replika gecikmesi, slot birikmesi izleme. Küme başına replika adresi meta'da; proje bazlı açma/kapama. [K1]

**Kabul kriteri:** yaz-sonra-oku testi replikada tutarlı (LSN bekleme); replika düşerse trafik primary'ye kayar, hata oranı artmaz; `ReadOnlyTx`'ten yazma denemesi derlenmez.

##### Y35 — Offline senkronizasyon araştırması · Faz 8 · v0.3 · araştırma

Karar kapısı (kod yok): Qala'nın `change_log` cursor'ı (Y21) + replay API'si üzerine yerleşik "shape subscription" protokolü mü, yoksa Electric/PowerSync adaptörü mü? Ölçütler: RLS doğruluğu (şekil başına yetki), çakışma politikası (sunucu kazanır / LWW / özel WASM hook), mobil RAM, teslim garantisi. WAL tabanlı realtime (WALRUS deseni) aynı araştırmada değerlendirilir — PG 19'un otomatik `wal_level` yükseltmesi maliyeti düşürdü. Çıktı: v0.3 tasarım notu + prototip. [K26, K30]

### Reddedilen / ertelenen öneriler (gerekçeli)

| Öneri | Karar | Gerekçe |
|---|---|---|
| GraphQL çekirdeğe (async-graphql / pg_graphql) | Reddedildi | Yeni ayrıştırıcı saldırı yüzeyi + RLS doğruluk matrisi iki katına çıkar; özel endpoint WASM eklentisi (Y26) aynı ihtiyacı kum havuzunda çözer |
| io_uring runtime (monoio/glommio) | Reddedildi | tokio ekosistem uyumu (sqlx, axum, wasmtime) kırılır; PG 18/19 AIO zaten DB tarafında kazancı veriyor |
| HTTP/3 (quinn/h3) | Ertelendi | Proxy/CDN desteği ve karmaşıklık; SSE (Y22) mobil ağ sorununu daha ucuz çözer |
| Valkey realtime fan-out | Reddedildi (v2 teyidi) | NOTIFY tüm düğümlere ulaşıyor; PG 19 çok kanal ölçeklenmesi iyileşti [K1] |
| SAML SSO çekirdeğe | Reddedildi | OIDC köprüsü (Y6) + harici JWKS doğrulama kurumsal ihtiyaçları kapsar; SAML isteyen Keycloak/Authentik köprüsü kurar |
| OpenFGA/SpiceDB (ReBAC) | Ertelendi | Takımlar + `auth.is_member()`/`auth.has_role()` (v2) yeterli; ayrı hizmet operasyon yükü getirir |
| Citus / şardlama | Reddedildi | Kümeler arası yerleştirme (v2, v0.3) aynı ölçek sorununu operasyonel olarak daha basit çözer |
| MCP Tasks extension | Ertelendi | Deneysel; SEP-2663 ile extension'a taşındı; uzun işler qala-jobs + iş kimliği döndüren araçlarla çözülüyor [K16] |
| FIDO CXP uygulaması | İzlemede | Taslak aşamasında; ekosistem oturana kadar passkey kurtarma akışı (v2) yeterli [K22] |
| Supabase tam uyum modu | Ertelendi (v2 teyidi) | PostgREST parity (Y7, D8) ile kademeli uyum; tam uyum ayrı bakım yükü |
| Süreç izolasyonu varsayılan | Reddedildi | < 25 MB boşta RAM hedefi korunur; izolasyon opsiyonel (Y27), güvenilmeyen çok kiracılı profilde önerilir |
| `fastauth` / `rullst-auth` (DeepSeek 4) | Reddedildi | Genç crate'leri auth yoluna sokmak tasarıma ters |
| `casbin` / `oso` ile RLS üretimi (DeepSeek 18) | Reddedildi | RLS tek doğruluk kaynağı kalmalı |
| `DashMap` ile düğümler arası rate limit durumu (DeepSeek 9) | Reddedildi | Süreç içidir; paylaşım `RateStore` ile Postgres'ten |

### Diğer önerilerin kararları (30 Kasım 2026)

DeepSeek numaraları özgün rapordaki sıradır. 15 numara (WASM sertleştirmesi) "WASM eklentileri" bölümündedir.

| Öneri | Karar | Koşul veya gerekçe |
| --- | --- | --- |
| 1. Edition 2024 | Alındı | Sürüm tablosu |
| 1. `tower-http 0.7` | Alınmadı | axum 0.8.9 `0.6` serisini ister |
| 2. İstek gövdesi doğrulama | Alındı (`garde`) | Yalnızca sabit biçimli gövdeler |
| 11. MCP araç ayrıntıları | Değiştirilerek alındı | 5 sn sınır; `anon` rolü yerine ayrı `p_<id>_sql` bağlantısı |
| 13. `broadcast` + `DashMap` | Alınmadı | Gruplu okuma ve sınırlı `mpsc` yeterli; Faz 5 yük testinde ölçülür |
| 14. Depolamada tekrar ve zaman aşımı | Değiştirilerek alındı | `object_store` `RetryConfig`; `tower` katmanı yok |
| 17. İkinci şifreleme algoritması | Alınmadı | Yerine sürüm baytı ve anahtar başına kullanım sınırı |
| 19. IP / ülke kütüphaneleri | Kısmen alındı | `maxminddb` + DB-IP Lite; ağaç crate'i sonra |
| 20. Bildirim merkezi | Ertelendi (v0.3+) | Mevcut parçalarla kurulabiliyor |
| 21. Retention ve arşivleme | Ertelendi (v0.3+) | Kullanıcı verisi siler; ayrı tasarım |
| 23. `qala chaos` | Alınmadı | Kopma ve gecikme testleri test altyapısında |
| D10. `doctor` kontrolleri | Alındı | PG 19 görünümleri ve MD5 uyarısı |
| D11. uuidv7 | Değiştirilerek alındı | Realtime ticket hariç |
| D14. Attestation | Alındı (v0.2) | SDK işi |
| D15. SMS dolandırıcılık sinyali | Alındı (v0.2) | Varsayılan kapalı |
| CDN önbellek kuralları | Değiştirilerek alındı | Silme de purge tetikler |
| Passkey conditional UI | Alındı (Faz 4) | SDK |

## Yol haritası

Geri dönülemez kararlar Faz 0'da, API anahtarı ve auth rate limit Faz 1'de; Rust'a özgü parçalar (WASM eklentileri, pgrx uzantısı) en sonda.

| Faz | Kapsam | Kabul kriteri | v2.3 eklemeleri |
| --- | --- | --- | --- |
| 0. Temel | Workspace, `qala-settings` (tipli ayarlar + sürümlü depo), `qala-types` (newtype, `Ident`, `RoleName`, `VerifiedClaims`, `Secret`, `ApiError`), meta DB, rol modeli + provisioning, `TenantPool` + global bütçe + `ScopedTx`, outbox + uzlaştırıcı, migration runner iskeleti, `qala doctor` ilk sürüm, `/health` + `/ready`, CI hattı | Crash-injection: 0 yetim veritabanı; bağlantı hijyeni ve migration kaçış testleri geçer; `ScopedTx` dışında veritabanına erişim yolu yoktur | D1, D2, D4, D10, D11; Y2 geri dönüşüm kutusu; edition 2024, `garde` |
| 1. Auth | Argon2 + semafor, JWT (`iss` / `aud` / `kid` / `tv`), refresh + tolerans, OTP + POST onayı, çerez + CSRF, **minimum API anahtarı + auth rate limit**, geliştirici gelen kutusu, auth uçları için bot koruması (imzalı token + PoW + e-posta limiti) | 100 paralel giriş RAM tavanını aşmaz; aynı refresh token'la 2 paralel istek logout üretmez | D3; Y3 oturum / cihaz API |
| 2. Data API | `qala-query` + fuzz, şema önbelleği, sıfır kopya JSON, `FORCE` RLS + `WITH CHECK`, kolon yetkileri, view / partition / RPC kuralları, filtresiz yazma engeli, SQLSTATE eşlemesi, güvenlik denetçisi | RLS test matrisi tamamen yeşil; kaçış testleri negatif; fuzzer 1 saatte panik ve injection bulmaz | D7, D8; FK lint, Y7 aggregate, Y8 tam metin arama |
| 3. Rate limit + anahtarlar | governor kural katmanı, kota kiralama, kapsamlı `sk_`, CORS, güvenilir proxy, retention zamanlayıcısı | Yük testinde veritabanına yazma oranı < istek / 100; 429 başlıkları doğru | Y13–Y16 |
| 4. SDK + panel v1 | ts-rs tipleri, `@qala/js`, Management API + ayrı Qala Console v1 (şemadan üretilen ayar formları), salt okunur SQL konsolu, Forms modülü + spam kutusu + CAPTCHA adaptörleri, `qala project export` | Örnek site 10 satırdan az kodla bağlanır; export → import sonrası veri eşit; serbest SQL kaçış testi geçer. **İlk açık kaynak sürüm (v0.1).** | D6, D13; Y11, Y17, Y18; serbest SQL rolü, passkey conditional UI |
| 5. Realtime + Storage | Ticket, LISTEN refcount, gruplu okuma, `change_log`, geri basınç; object\_store adaptörleri, atomik kota, GC, dosya işleme hattı, Postgres iş kuyruğu | 1.000 abone / 1 olay → grup sayısı kadar sorgu; yavaş istemci bellek şişirmez; yetim blob kalmaz | D12; Y21, Y25; CDN purge kuralları, depolama tekrar / zaman aşımı |
| 6. Rust'a özgü genişletmeler | WASM eklentileri (manifest + izin onayı), `qala` pgrx uzantısı + saf SQL geri dönüşü, ClamAV, OAuth, TOTP MFA, webhook (SSRF korumalı), PITR tatbikatı, çok düğüm | RPO / RTO hedefleri tatbikatta ölçüldü; manifest dışı import, dosya, ortam değişkeni ve ağ erişimi reddedilir; fuel, süre ve bellek aşımı eklentiyi durdurur; `qala.query()` ham SQL kabul etmez | D5, D9; v0.2: Y6, Y27, Y29, Y30 |
| 7. v0.2 | Aşağıdaki v2.1 tablosundaki v0.2 özellikleri | Supabase'den içe aktarma ölçütü (aşağıda) | Y5, Y9, Y10, Y19, Y22–Y24, Y28, Y31, Y32; D14, D15 |
| 8. v0.3+ | Ertelenenler | — | Y1, Y4, Y12, Y20, Y26, Y33–Y35, kümeler arası yerleştirme, eklenti deposu, bildirim merkezi, retention / arşivleme |

v2.1 eklemelerinin fazlara dağılımı:

| Özellik | Faz |
| --- | --- |
| Cron ve kuyruklar (kullanıcı API'si) | 3 |
| Passkey, OpenAPI belgesi, MCP sunucusu (okuma araçları), `qala backup` / `restore` / `update` | 4 (v0.1) |
| Apple / Google yerel giriş | 6 (OAuth ile birlikte) |
| MCP yazma araçları, mesajlaşma, mobil attestation, takımlar, şifreli kolonlar, güvenlik duvarı, `db pull / diff / push`, branch, içe aktarma | 7 (v0.2) |

Faz 7'nin kabul kriteri: Supabase'den içe aktarılan örnek proje kullanıcıları parolalarını değiştirmeden giriş yapabilir; şifreli kolonlar veritabanı dökümünde okunamaz; SMS kotası aşımında gönderim durur.

v0.2 kabul kriterine eklenenler: vektör araması RLS altında k sonuç garantisi verir; forget sonrası döküm okunamaz; anonim branch'te PII kalmaz.

Akış: önce Faz 0 kodu yazılır; çalıştırılıp onaylandıkça sonraki faza geçilir.

Gerçekçi beklenti: Rust'ta geliştirme uzun sürer; buna karşılık v2'nin en kritik kuralları (tek DB kapısı, bütçe izni, proje eşleşmesi, rol adları) derleyici tarafından korunur.

v2 revizyonunun girdileri: Gemini'nin "Qala — Mimari İnceleme ve Gözden Kaçan Kritik Noktalar" ve Qwen'in "Qala — Kapsamlı Mimari Denetim ve Kalıcı Çözümler (v2)" incelemeleri (17 Kasım 2026).

## Hızlı kazanımlar (ilk sprint)

1. `deny.toml`: wasmtime ≥ 48.0.7, rmcp ≥ 2.1.0 ban kuralları; `cargo deny check advisories` CI'da zorunlu. [K10, K14]
2. Workspace TLS disiplini: ring sağlayıcısı + `cargo tree -i aws-lc-rs` boş kontrolü. [K9]
3. sqlx 0.9.1 + jsonwebtoken 10.x `rust_crypto` göçü; `.sqlx/` yeniden üretim. [K7, K8]
4. Test matrisi PG 19 (pgrx 0.20.x hazır). [K1, K13]
5. PG 19'da `COPY (FORMAT JSON, FORCE_ARRAY)` yolu. [K5]
6. `ON CONFLICT DO SELECT` ile upsert/idempotency tek-tur yolu. [K1]
7. Storage tamamlamada `If-None-Match` koşullu yazma + crash-injection noktası. [K25]

## Kaynaklar

### Rakip analizi ve v2 incelemeleri

- [UpGuard: Everything Everywhere — Systemic Data Exposure in Supabase Apps](https://www.upguard.com/blog/everything-everywhere-systemic-data-exposure-in-supabase-apps)
- [BleepingComputer: Misconfigured Supabase apps expose data in over 16,000 databases](https://bleepingcomputer.com/news/security/misconfigured-supabase-apps-expose-data-in-over-16-000-databases)
- [GuardLayer: Supabase security breaches (CVE-2025-48757)](https://www.guardlayer.io/blog/supabase-security-breaches)
- [Supabase Docs: Self-Hosting with Docker](https://supabase.com/docs/guides/hosting/docker)
- [DreamHost: Supabase or plain Postgres (container sayısı)](https://www.dreamhost.com/guides/supabase/supabase-or-plain-postgres/)
- [supabase-js issue #1581: self-host / cloud özellik farkı](https://github.com/supabase/supabase-js/issues/1581)
- [Learn with Hasan: Self-host Supabase SMTP sorunu](https://learnwithhasan.com/guide/self-host-supabase/)
- [adhdecode: Supabase rate limiting](https://adhdecode.com/articles/supabase/supabase-rate-limiting-api/)
- [Zuplo: Per-user rate limiting for Supabase](https://www.zuplo.com/blog/2023/01/09/per-user-rate-limit-for-supabase)
- [PocketBase vs Supabase: Architectural Trade-offs](https://news.lavx.hu/article/pocketbase-vs-supabase-architectural-trade-offs-in-backend-as-a-service)
- [OpenTechHub: PocketBase profili](https://www.opentechhub.io/pocketbase/)
- [RapidDev: Appwrite vs Supabase 2026](https://www.rapidevelopers.com/md/vs/appwrite-vs-supabase)
- [CheckThat: Appwrite alternatives](https://checkthat.ai/brands/appwrite/alternatives)

v2 revizyonunun girdileri: Gemini'nin "Qala — Mimari İnceleme ve Gözden Kaçan Kritik Noktalar" ve Qwen'in "Qala — Kapsamlı Mimari Denetim ve Kalıcı Çözümler (v2)" incelemeleri (17 Kasım 2026).

### v2.3 araştırması (Qwen)

- **K1** — PostgreSQL 19 Released! (19 Kasım 2026): https://www.postgresql.org/about/news/postgresql-19-released-3449/
- **K2** — PostgreSQL 19 Release Notes: https://www.postgresql.org/docs/19/release-19.html ; CYBERTEC özeti: https://www.cybertec-postgresql.com/en/postgresql-19/
- **K3** — PostgreSQL 18 Released! (25 Eylül 2025): https://www.postgresql.org/about/news/postgresql-18-released-3142/
- **K4** — Xata, "Postgres 18 Features: Async I/O, UUIDv7, OAuth and More": https://xata.io/blog/going-down-the-rabbit-hole-of-postgres-18-features
- **K5** — PG 19 COPY dokümanı (FORMAT JSON, FORCE_ARRAY): https://www.postgresql.org/docs/current/sql-copy.html
- **K6** — Neon, "PostgreSQL 19 JSON COPY TO": https://neon.com/postgresql/postgresql-19/json-copy-to
- **K7** — sqlx sürüm geçmişi (0.9.0 Mayıs 2026, 0.9.1 Kasım 2026) ve TLS feature'ları: https://lib.rs/crates/sqlx
- **K8** — jsonwebtoken CHANGELOG (10.0.0, 2025-09-29; backend seçimi): https://github.com/Keats/jsonwebtoken/blob/master/CHANGELOG.md
- **K9** — rustls sağlayıcı dokümanı (aws-lc-rs cmake bağımlılığı): https://docs.diesel.rs/main/rustls/index.html ; aws-lc-rs no_std tartışması: https://github.com/aws/aws-lc-rs/issues/190
- **K10** — Wasmtime sandbox kaçışları (CVE-2026-115889/115893, Ekim 2026): https://thehackernews.com/2026/10/two-critical-wasmtime-flaws-could-let.html ; düzeltilmiş sürümler: https://aviatrix.ai/threat-research-center/two-critical-wasmtime-flaws-sandbox-escape-cve-2026-115889-cve-2026-115893/
- **K11** — Wasmtime LTS politikası (her 12. sürüm, 24 ay): https://bytecodealliance.org/articles/wasmtime-lts ; https://docs.wasmtime.dev/stability-release.html
- **K12** — WASI 0.3 (11 Haziran 2026): https://bytecodealliance.org/articles/WASI-0.3 ; https://wasi.dev/releases/wasi-p3
- **K13** — pgrx sürümleri (0.20.1, PG 19 nihai desteği): https://github.com/tcdi/pgx/releases
- **K14** — CVE-2026-64684 (rmcp < 2.1.0, redirect başlık sızıntısı): https://nvd.nist.gov/vuln/detail/CVE-2026-64684 ; GHSA-9g45-5xwm-f3wc: https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-9g45-5xwm-f3wc
- **K15** — MCP 2026-07-28 spesifikasyonu (stateless çekirdek): https://blog.modelcontextprotocol.io/posts/2026-07-28/ ; değişiklik listesi: https://modelcontextprotocol.io/specification/2026-07-28/changelog
- **K16** — MCP 2025-11-25 (Tasks, OAuth, extensions): https://workos.com/blog/mcp-2025-11-25-spec-update ; SEP-2663 Tasks extension: https://modelcontextprotocol.io/seps/2663-tasks-extension
- **K17** — Resmi Rust MCP SDK (rmcp, 2026-07-28 + geriye uyum): https://github.com/modelcontextprotocol/rust-sdk
- **K18** — pgvector (0.8.0 iterative index scans): https://github.com/pgvector/pgvector
- **K19** — Crunchy Data, "Hybrid Search Patterns with Postgres and pgvector" (Temmuz 2026): https://www.crunchydata.com/blog/hybrid-vector-search
- **K20** — PostgREST CHANGELOG (v14 sürümleme) ve v12 aggregate dokümanı: https://github.com/PostgREST/postgrest/blob/main/CHANGELOG.md ; https://docs.postgrest.org/en/v12/references/api/tables_views.html
- **K21** — DBSC Chrome 146 (Nisan 2026): https://www.helpnetsecurity.com/2026/04/10/google-chrome-device-bound-session-credentials/ ; üretim deneyimi (Ağustos 2026): https://scotthelme.co.uk/everything-i-learned-shipping-device-bound-session-credentials/
- **K22** — FIDO Credential Exchange taslakları (Ekim 2024): https://mjtsai.com/blog/2024/10/16/passkeys-credential-exchange/
- **K23** — webauthn-rs (Ekim 2026 sürümü): https://crates.io/crates/webauthn-rs ; passkey-rs (1Password, WebAuthn L3): https://github.com/1Password/passkey-rs
- **K24** — pgroll (sıfır kesinti migration): https://github.com/xataio/pgroll ; https://xata.io/open-source/pgroll
- **K25** — Cloudflare R2 koşullu işlemler (If-Match/If-None-Match atomik): https://developers.cloudflare.com/r2/api/s3/conditional-operations/
- **K26** — Supabase WALRUS: https://github.com/supabase/walrus ; Realtime mimarisi: https://supabase.com/docs/guides/realtime/architecture
- **K27** — Standard Webhooks spesifikasyonu: https://www.standardwebhooks.com/ ; https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md
- **K28** — Play Integrity API kütüphane sürüm notları (1.5.0/1.6.0): https://developer.android.com/google/play/integrity/reference/com/google/android/play/core/release-notes
- **K29** — Twilio Advanced SMS Pumping Protection: https://help.twilio.com/articles/55716554034075 ; AIT analizi (Kasım 2026): https://www.zafeconnect.com/blog/sms-pumping-artificially-inflated-traffic
- **K30** — Local-first sync karşılaştırması (Eylül 2026): https://kanopylabs.com/blog/tanstack-db-vs-electricsql-vs-zero-sync ; PowerSync + Supabase: https://powersync.com/blog/offline-first-apps-made-simple-supabase-powersync
- **K31** — PostgreSQL Anonymizer 2.0 (Ocak 2025): https://www.postgresql.org/about/news/postgresql-anonymizer-20-better-faster-safer-2993/
- **K32** — HypoPG + pg_qualstats indeks danışmanı (Eylül 2026): https://www.integrationplumbers.io/resources/postgresql-index-advisor-hypopg-pg-qualstats
- **K33** — ALTCHA ve Sentinel: https://altcha.org/docs/ ; https://altcha.org/docs/sentinel/
- **K34** — tus-rs: https://github.com/sagikazarmark/tus-rs ; fileloft-axum (Nisan 2026): https://crates.io/crates/fileloft-axum/0.3.0
- **K35** — PostgreSQL 14 EOL (Kasım 2026, son sürüm 14.25): https://pgpedia.info/postgresql-versions/postgresql-14.html
- **K36** — axum 0.8.9 (2026): https://ftp.rpmfind.net/linux/RPM/epel/10.3/aarch64/Packages/r/rust-axum+tower-log-devel-0.8.9-1.el10_3.noarch.html
