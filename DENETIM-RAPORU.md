# Qala — Proje Denetim Raporu

Tarih: 8 Aralık 2026 · Kapsam: `qala/` reposunun tamamı (kod, testler, migration, CI, deploy, dokümanlar)

## Bu repo ne yapar

Qala, PostgreSQL üzerinde çalışan, tek binary'lik açık kaynak bir backend platformudur (Supabase benzeri).
Her proje kendi veritabanında (`p_<id>`) ve kendi rolleriyle (`p_<id>_anon`, `_user`, `_service` …) yaşar.
Şu an Faz 0'dadır: tipler, meta veritabanı, şifreli proje sırları, proje başına bağlantı havuzu, bağlantı bütçesi
ve proje kurma/silme yazıldı; HTTP API ve CLI komutları henüz yok.

**Varsayılan yük:** bugün tek geliştirici ve testler. Tasarımın hedefi: tek PostgreSQL kümesinde birkaç yüz
proje ve her birinde çok sayıda eşzamanlı kullanıcı. Bulgular bu hedefe göre değerlendirildi.

Okunanlar: tüm Rust kaynağı (~3.300 satır), entegrasyon testleri, `migrations/meta`, `Cargo.toml`/`Cargo.lock`,
`deny.toml`, CI, `deploy/`, `scripts/`, `README.md`, `docs/plan-faz0.md` ve `docs/design.md`'nin mimari,
workspace, tip güvenliği, multi-tenancy, operasyon, Faz 0 ve yol haritası bölümleri.

Durum sütunu: **Düzeltildi** = bu denetimde kodda/dokümanda düzeltildi. **Açık** = karar veya iş bekliyor.

---

## Hemen düzeltilmeli

### 1. `auth.uid()` anonim ve servis isteklerinde hata veriyor — Düzeltildi
(`crates/qala-tenant/src/provision.rs`, `docs/design.md` Provisioning SQL'i)

- **Bu ne:** RLS politikalarının "isteği yapan kullanıcı kim?" diye sorduğu SQL fonksiyonu.
- **Sorun:** Anonim ve servis isteklerinde claim değeri boş metin (`''`) yazılıyor. Fonksiyon önce
  `''::jsonb` dönüşümü yapıyordu; PostgreSQL bunu hata (22P02) sayar. Anonim kullanıcıya uygulanan,
  `auth.uid()` içeren her politika (ör. `USING (is_public OR auth.uid() = owner)`) boş sonuç yerine
  400 "invalid value" döndürürdü. Koddaki yorum (`ctx.rs`) "NULL döner" diyordu, yani niyet buydu.
  Testler yalnızca oturumlu kullanıcıyı deniyordu.
- **Düzeltme:** `nullif` dönüşümden önceye alındı:
  `(nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid`.
  Aynı hata tasarım dokümanında ve test politikasında da düzeltildi. Yeni test: anon ve servis
  transaction'ında `auth.uid()` NULL döner (`tests/src/provision.rs`).
- **Atlansaydı:** Herkese açık veri okuyan her anonim istek hata alırdı.

### 2. Bağlantı bütçesi açık bağlantıları sınırlamıyordu — Düzeltildi
(`crates/qala-db/src/registry.rs`, `pool.rs`)

- **Bu ne:** Bütçe, tüm projelerin aynı anda kullanabileceği bağlantı sayısıdır (`max_connections`'tan türer).
- **Sorun:** Bütçe yalnızca o an çalışan transaction'ları sayıyordu. Her proje havuzu boştaki bağlantıyı
  60 sn açık tutar. 300 proje kısa sürede birer istek yaparsa ~300 boşta bağlantı oluşur; küme sınırı
  (ör. 100) aşılır ve yeni bağlantılar "too many connections" (53300) alır. Tasarımın kendi hedefi
  (birkaç yüz proje) bunu aşar. Kodda "bilinen açık" olarak not edilmişti.
- **Düzeltme:** Kayıttaki açık havuz sayısına tavan eklendi (`RegistryConfig::max_pools`). Toplam açık bağlantı
  en fazla `max_pools × max_connections_per_pool` olur. Tavan doluyken yeni proje en uzun süredir
  kullanılmayan, kimsenin tutmadığı havuzu kapatır; böyle havuz yoksa `Busy` (503 + Retry-After).
  Önerilen değer: `bütçe / max_connections_per_pool`. Yeni test: `pool_cap_evicts_oldest_idle_or_rejects`.
  Kararı `docs/design.md` "Rust'ta havuz ve bütçe" tablosuna yazıldı.
- **Sınır (bilinçli):** aynı anda gelen ilk istekler tavanı birkaç havuz aşabilir; kodda `shortcut:` notu var.
- **Atlansaydı:** Proje sayısı arttıkça rastgele projeler bağlantı alamazdı.

---

## Düzeltilmeli

### 3. Kurma/silme işlemleri son durum geçişinin sonucuna bakmıyordu — Düzeltildi
(`crates/qala-tenant/src/provision.rs`, `finish`)

- **Bu ne:** `provision` projeyi `provisioning → active`, `deprovision` ise `deleting → deleted` yapar.
- **Sorun:** Geçiş "değişmedi" dönse bile fonksiyon başarı bildirip "proje hazır" logluyordu. Kurulum sürerken
  proje silinmeye alınırsa, işlem roller ve veritabanını yaratıp "başarılı" der; yetim veritabanı kalabilir.
- **Düzeltme:** Geçiş olmazsa güncel durumla `WrongState` hatası döner.
- **Atlansaydı:** Outbox işçisi gelince yanlış "başarılı" kayıtlar ve yetim kaynaklar.

### 4. Durum makinesini atlayan, yalnızca testlerin kullandığı meta API'leri — Düzeltildi
(`crates/qala-db/src/meta.rs`)

- **Sorun:** `set_project_status` (her durumu her duruma yazabilir, ör. `deleted → active`) ve
  `put_login_secret` üretim kodunda hiç kullanılmıyordu; yalnızca testler çağırıyordu. Üretim API'sinde
  durum makinesini delen bir kapı bırakıyordu.
- **Düzeltme:** Silindi; testler aynı işi test desteğinde ham SQL ile yapıyor (`TestMeta::set_status`, `put_secret`).
  Üretimde yalnızca koşullu `transition_status` kaldı.

### 5. Boş iskelet crate'ler ve modüller — Düzeltildi

- **Sorun:** `qala-query`, `qala-settings`, `qala-jobs`, `qala-doctor` crate'leri ve `qala-db::schema_cache`,
  `qala-tenant::{user_migration, system_migration, lifecycle}` modülleri boştu. Bunlar için kullanılmayan
  bağımlılık uyarısı kapatılmıştı (`unused_dependencies = "allow"`); bu da gerçek gereksiz bağımlılıkları
  gizliyordu: `qala-db → qala-query` ve `qala-server → qala-db/tenant/types/...` hiç kullanılmıyordu.
- **Düzeltme:** Boş crate'ler ve modüller silindi, bağımlılık kenarları ve `Cargo.lock` temizlendi, uyarıyı
  kapatan ayar kaldırıldı. Crate'ler ilk kodlarıyla birlikte eklenecek (README ve plan-faz0'a yazıldı).
- **Atlansaydı:** Her derlemede boş crate'ler, yanıltıcı bağımlılık grafiği, gizlenen uyarılar.

### 6. Tasarım dokümanı iki kopyaydı — Düzeltildi

- **Sorun:** Ana klasördeki `Qala Rust Varyantı — Proje Tasarımı.md` (162 KB) ile `qala/docs/design.md` bayt
  bayt aynıydı; biri git'te, biri dışında. İlk düzeltmede ikisi ayrışacaktı.
- **Düzeltme:** Ana klasördeki kopya silindi; tek kaynak `qala/docs/design.md` (git'te).

### 7. Eşzamanlı kurulumda rol/veritabanı yarışı yakalanmıyordu — Düzeltildi
(`provision.rs`, `UNIQUE_VIOLATION`)

- **Sorun:** İki kurulum aynı anda `CREATE ROLE`/`CREATE DATABASE` yaparsa ikincisi katalog indeksinde 23505 alır;
  kod yalnızca 42710/42P04'ü "zaten var" sayıyordu. Yorum bu durumu kapsadığını söylüyordu.
- **Düzeltme:** 23505 de "zaten var" sayılıyor; işlem kaldığı yerden devam eder.

### 8. Docker geliştirme imajı sabit toolchain'i içermiyordu — Düzeltildi
(`deploy/dev.Dockerfile`)

- **Sorun:** İmaj `rust:1-bookworm` (o günün kararlı sürümü), proje ise `rust-toolchain.toml` ile 1.100.0'a sabit.
  Sürümler ayrışınca her `scripts/cargo.ps1` çalıştırması (`--rm` konteyner) toolchain'i baştan indirir ve
  musl hedefi/clippy yanlış toolchain'e kurulmuş olur.
- **Düzeltme:** `FROM rust:1.100.0-bookworm`. Toolchain yükseltilirken iki yer birlikte değişmeli.
- **Not:** Değişiklik için imaj yeniden oluşturulmalı: `docker build -t qala-dev -f deploy/dev.Dockerfile deploy`.

---

## İyi olur

### 9. Kullanılmayan küçük kod — Kısmen düzeltildi
- Silindi: `DEFAULT_IDLE_AFTER`, `PoolRegistry::meta()`, `TenantPool::connections()` (hiçbir yerde çağrılmıyordu).
- Bırakıldı: `Ctx::with_request_id` (sunucu `RequestId` üretmeye başlayınca kullanılacak; tek satır).

### 10. Doküman kayması — Düzeltildi
- README "gerçek kod henüz yazılmadı" diyordu → güncel durum ve klasör tablosu yazıldı.
- `plan-faz0.md` eski kök yolu (`C:\ismat\0Prog\…`) → `C:\0ismat\Project\Advanced_Db\qala`.
- `design.md` lisans listesi `deny.toml` ile uyuşmuyordu (MPL-2.0) → gerçek liste yazıldı; MPL-2.0 webauthn-rs ile gelecek.
- `tests/src/lib.rs` compose komutunda `--wait` eksikti.

Daha küçük 3 gözlem rapora alınmadı (ör. `AdminRoles` kurucusunun kısıtlı kurucu taramasında olmaması;
yalnızca ad ürettiği için risk yok).

---

## Sistem tasarımı: değerlendirme ve öneriler

Güçlü yanlar (korunmalı):
- Veritabanına tek kapı (`ScopedTx`), mühürlü rol durumları (`Anon/Authed/Service`), proje eşleşmesinin iki
  yerde denetlenmesi, transaction'a yerel `set_config`, havuza dönen bağlantının hijyen kontrolü.
- Zarf şifreleme: AAD proje kimliğine ve anahtar sürümüne bağlı; satır başka projeye kopyalanınca çözülmüyor.
- Provisioning yeniden çalıştırılabilir ve superuser olmayan yönetim rolüyle test ediliyor; şifre sunucuya yalnızca
  SCRAM doğrulayıcısı olarak gidiyor.
- Hata tipi iç ayrıntıyı istemciye sızdırmıyor; testler gerçek PostgreSQL 19 üzerinde.

Sıradaki tasarım işleri (Açık, öncelik sırasıyla):
1. **`evict_idle` görevi** sunucu başlarken (`qala-server`). Tavan artık güvenlik sağlıyor ama boştaki havuzlar
   kapanmazsa tavan gereksiz dolar.
2. **Ana anahtar yükleme ve rotasyon.** Şu an `open_login_password` yalnızca yüklü tek anahtar sürümünü kabul ediyor;
   rotasyonda eski satırlar `UnknownMasterKey` verir. Rotasyon için eski ve yeni anahtarı birlikte yükleyip DEK'i
   yeniden saran bir komut gerekir.
3. **Outbox işçisi (`qala-jobs`)** kurma/silmeyi tek yerden ve tek kopya çalıştırsın; bulgu 3'teki yarışı kökten kapatır.
4. **Bilinmeyen proje kimlikleri** her istekte meta'ya gidiyor (önbellek yok) — rate limit aşamasında.
5. **CI hiç çalışmadı** (uzak depo yok). İlk push'tan sonra `ci.yml`'in gerçekten geçtiği doğrulanmalı.

---

## Klasör yapısı (bu denetimden sonra)

```
Advanced_Db/
├── DENETIM-RAPORU.md          # bu rapor
└── qala/                      # git deposu
    ├── Cargo.toml  Cargo.lock  rust-toolchain.toml  rustfmt.toml  deny.toml
    ├── README.md  LICENSE  .gitignore  .gitattributes  .cargo/config.toml
    ├── .github/workflows/ci.yml
    ├── crates/
    │   ├── qala-types/        # newtype'lar, Ident, roller, claim'ler, ApiError; IO yok
    │   ├── qala-db/           # meta DB, zarf şifreleme, TenantPool, bütçe, ScopedTx, PoolRegistry
    │   ├── qala-tenant/       # provisioning / silme, SCRAM doğrulayıcısı
    │   ├── qala-server/       # axum router (/health, /ready)
    │   └── qala-cli/          # `qala` binary'si
    ├── migrations/{meta,tenant}/
    ├── tests/                 # qala-it: PG 19 entegrasyon testleri
    ├── deploy/                # dev.Dockerfile, compose.yaml
    ├── scripts/cargo.ps1
    └── docs/                  # design.md (tek kaynak), plan-faz0.md
```

Kural: crate yalnızca kodu yazılırken eklenir; tasarımdaki hedef yapı `docs/design.md` "Cargo workspace yapısı"nda durur.

---

**Verdict:** Temel sağlam ve iyi test edilmiş; düzeltmelerden sonra tüm testler yerel PG 19'da geçiyor. İki ciddi sorun (`auth.uid()` hatası, sınırsız açık bağlantı) düzeltildi;
sırada `evict_idle` görevi ve ana anahtar rotasyonu var.

**Lean:** −4 boş crate, −17 boş modül, −1 kopya doküman (162 KB), −7 kullanılmayan iç bağımlılık kenarı, ~−60 satır ölü kod; 0 yeni dış bağımlılık.

**Doğrulama (8 Aralık 2026, Docker'sız, yerel kurulum):**
- Rust 1.100.0 (`x86_64-pc-windows-msvc`, Visual Studio Build Tools 2026) + yerel PostgreSQL 19.0.
- `cargo fmt --all --check` temiz; `cargo clippy --workspace --all-targets --locked -- -D warnings` temiz
  (elle güncellenen `Cargo.lock` `--locked` ile kabul edildi).
- `cargo test --workspace --locked` → **46 test geçti, 0 başarısız**; yeni testler dahil
  (`auth.uid()` anon/servis NULL, `pool_cap_evicts_oldest_idle_or_rejects`).
- Eski `auth.uid()` ifadesi psql'de doğrudan denendi: boş claim'de `invalid input syntax for type json` veriyor;
  yeni ifade NULL döndürüyor.
- Testler sonrası yerel kümede proje veritabanı/rolü kalmadı; yalnızca test yönetim rolü `qala_mgmt_test` (bilinçli) duruyor.
- Yerel çalıştırma: `$env:DATABASE_URL = "postgres://postgres:<şifre>@localhost:5432/postgres"; cargo test --workspace`.

**Kontrol edilmeyenler:**
- Docker tabanlı akış (`deploy/dev.Dockerfile`, `scripts/cargo.ps1`, `compose.yaml`) bu makinede Docker olmadığı
  için çalıştırılmadı; `rust:1.100.0-bookworm` etiketinin çekilebildiği doğrulanmadı.
- `cargo deny check` çalıştırılmadı (cargo-deny kurulu değil).
- `docs/design.md`'nin Faz 1–7 modül ayrıntıları (auth, data API, realtime, storage, eklentiler) yalnızca
  başlık düzeyinde okundu; henüz kodu olmadığı için denetlenmedi.
- GitHub Actions hattı hiç çalışmadığı için doğrulanmadı.
