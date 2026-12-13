//! `qala` komut satırı.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use clap::{Parser, Subcommand};
use qala_auth::Auth;
use qala_db::envelope::KEY_LEN;
use qala_db::{
    Budget, MasterKey, MasterKeys, MetaDb, OpKind, PgSslMode, PoolRegistry, RegistryConfig,
};
use qala_jobs::{Outcome, Worker};
use qala_tenant::Provisioner;
use qala_types::secret::{ExposeSecret, SecretString};
use qala_types::{ApiKeyId, ProjectId};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "qala",
    version,
    about = "Qala: açık kaynak PostgreSQL backend platformu"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// HTTP sunucusunu başlatır.
    Serve {
        /// Dinlenecek adres.
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
    },
    /// Meta veritabanı migration'larını çalıştırır (`QALA_META_URL`).
    Migrate,
    /// API anahtarları: yayımlanabilir (`pk`, istemci) ve gizli (`sk`, sunucu, RLS atlar).
    #[command(subcommand)]
    Keys(KeysCommand),
    /// Gizli bilgi denetimi.
    #[command(subcommand)]
    Secrets(SecretsCommand),
    /// Projenin günlük kullanımı (UTC): Data API, auth ve hız sınırına takılan istekler.
    Usage {
        project: i64,
        #[arg(long, default_value_t = 30)]
        days: u16,
    },
    /// Storage bucket'ları.
    #[command(subcommand)]
    Storage(StorageCommand),
    /// WASM eklentileri: hook'lar ve `/v1/fn/{ad}` uç noktaları (`docs/plugins.md`).
    #[command(subcommand)]
    Plugin(PluginCommand),
    /// Çalışan sunucu düğümleri (son bir saatte kalp atışı yazanlar; `docs/cluster.md`).
    Nodes,
    /// Giden webhook'lar (Standard Webhooks imzası) ve teslim geçmişi.
    #[command(subcommand)]
    Webhooks(WebhooksCommand),
    /// Kullanıcı hesabı işlemleri.
    #[command(subcommand)]
    Auth(AuthCommand),
    /// Projenin veritabanına SQL uygular (tablo, RLS politikası, grant), `p_<id>_owner` olarak.
    #[command(subcommand)]
    Db(DbCommand),
    /// Proje işlemleri.
    #[command(subcommand)]
    Project(ProjectCommand),
    /// Mantıksal proje yedeği: oluşturma, yeni projeye geri yükleme, geri yükleme tatbikatı.
    /// Storage dosyaları `QALA_STORAGE_DIR` verilmişse dahil edilir.
    #[command(subcommand)]
    Backup(BackupCommand),
    /// Ana anahtar halkası: durum, yeni anahtar, rotasyon.
    #[command(subcommand)]
    MasterKey(MasterKeyCommand),
    /// Arka plan işleri (outbox): kurulum ve silme kuyruğu.
    #[command(subcommand)]
    Jobs(JobsCommand),
    /// Kurulum ve küme sağlığını denetler.
    Doctor,
}

#[derive(Debug, Subcommand)]
enum JobsCommand {
    /// Kuyruktaki işler (dead-letter dahil).
    List,
    /// Dead-letter'daki işi kuyruğa döndürür.
    Retry { id: i64 },
    /// Kuyruk boşalana kadar işleri bu süreçte çalıştırır (sunucu çalışmıyorken).
    Run,
}

#[derive(Debug, Subcommand)]
enum MasterKeyCommand {
    /// Hangi ana anahtar sürümünün kaç sırrı sardığını gösterir.
    Status,
    /// Yeni rastgele anahtar üretir; çıktı satırı anahtar dosyasına eklenir.
    Generate {
        /// Yeni sürüm; halkadaki en yüksek sürümden büyük olmalı.
        id: i16,
    },
    /// Eski sürümlerle sarılı proje veri anahtarlarını etkin anahtarla yeniden sarar
    /// (tekrar çalıştırılabilir). Önce tüm sunucular yeni halkayla yeniden başlatılmalı.
    Rotate {
        /// Transaction başına satır.
        #[arg(long, default_value_t = 500)]
        batch: i64,
    },
}

#[derive(Debug, Subcommand)]
enum DbCommand {
    /// SQL dosyasını tek transaction'da çalıştırır.
    Push {
        project: i64,
        file: std::path::PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum StorageCommand {
    /// Bucket açar. Nesne erişimi `storage.objects` üzerindeki RLS politikalarıyla verilir
    /// (`qala db push`); `--public` bucket'taki nesneleri herkes okuyabilir.
    Bucket {
        project: i64,
        /// Küçük harf, rakam, `.`, `_`, `-`; en çok 63 karakter.
        name: String,
        #[arg(long)]
        public: bool,
        /// Tek dosyanın üst sınırı (bayt); sunucu sınırı (`QALA_STORAGE_MAX_BYTES`) yine geçerli.
        #[arg(long)]
        max_bytes: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum WebhooksCommand {
    /// Uç nokta ekler; imza sırrı (`whsec_...`) yalnızca bir kez yazdırılır.
    Create {
        project: i64,
        /// `https://...`; yerel / özel ağ adresleri reddedilir.
        url: String,
        /// Virgülle: user.created, user.deleted, storage.object.created, storage.object.deleted,
        /// form.submitted, webhook.test, `app.<ad>` ya da `*`.
        #[arg(long, default_value = "*")]
        events: String,
    },
    /// Projenin uç noktaları.
    List { project: i64 },
    /// Uç noktayı ve teslim geçmişini siler.
    Delete { project: i64, id: uuid::Uuid },
    /// Art arda başarısızlıkla askıya alınmış uç noktayı yeniden açar.
    Enable { project: i64, id: uuid::Uuid },
    /// Son teslimler (14 gün saklanır).
    Deliveries {
        project: i64,
        #[arg(long)]
        webhook: Option<uuid::Uuid>,
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// Teslimi aynı kimlik ve gövdeyle yeniden gönderir.
    Replay { project: i64, delivery: String },
    /// Uç noktaya `webhook.test` olayı gönderir (çalışan sunucunun işçisi teslim eder).
    Test { project: i64, id: uuid::Uuid },
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Projeye yeni anahtar açar; anahtar yalnızca bir kez yazdırılır.
    Create {
        project: i64,
        /// Gizli (`sk`) anahtar: `service` rolü, RLS'yi atlar. Yalnızca sunucuda tutulmalı.
        #[arg(long)]
        secret: bool,
        /// Kaç gün sonra kendiliğinden geçersizleşir (verilmezse süresiz).
        #[arg(long)]
        expires_days: Option<u32>,
    },
    /// Projenin anahtarları (değerleri değil, yalnızca kayıtları).
    List { project: i64 },
    /// Aynı türde yeni anahtar üretir; eskisi `--overlap-hours` (en çok 24) daha geçerli kalır.
    Rotate {
        key: String,
        #[arg(long, default_value_t = 1)]
        overlap_hours: u32,
    },
    /// Anahtarı iptal eder; çalışan sunucular en geç 60 sn içinde reddetmeye başlar.
    Revoke {
        /// Anahtarın kendisi.
        #[arg(required_unless_present = "id", conflicts_with = "id")]
        key: Option<String>,
        /// Anahtar elde yoksa `keys list`'teki kimliği.
        #[arg(long)]
        id: Option<ApiKeyId>,
    },
}

#[derive(Debug, Subcommand)]
enum AuthCommand {
    /// Telefonunu ve kurtarma kodlarını kaybeden kullanıcının TOTP faktörünü siler; kullanıcı
    /// bir sonraki girişte yalnızca parolayla girer. Kimliği doğrulandıktan sonra çalıştırın.
    MfaReset { project: i64, user: uuid::Uuid },
    /// Dış kimlik sağlayıcıları (GitHub, Google, OIDC) ile giriş.
    #[command(subcommand)]
    Oauth(OauthCommand),
}

#[derive(Debug, Subcommand)]
enum OauthCommand {
    /// Sağlayıcıyı ekler ya da günceller (istemci sırrı zarf şifrelemesiyle saklanır). Dönüş adresi
    /// `{QALA_PUBLIC_URL}/p/{proje}/v1/auth/oauth/{ad}/callback`; sağlayıcı konsoluna bu yazılır.
    Set {
        project: i64,
        /// Uçtaki ad (`github`, `google`, `sirket-sso` …): küçük harfle başlar; harf, rakam, `-`, `_`.
        name: String,
        /// `github`, `google` ya da `oidc`.
        #[arg(long)]
        kind: String,
        #[arg(long)]
        client_id: String,
        /// İstemci sırrının bulunduğu dosya (komut satırında sır yazılmaz); `-` standart girdi.
        #[arg(long)]
        client_secret_file: PathBuf,
        /// `oidc` için zorunlu; `github` / `google` hazır değerlerini değiştirir.
        #[arg(long)]
        authorize_url: Option<String>,
        #[arg(long)]
        token_url: Option<String>,
        #[arg(long)]
        userinfo_url: Option<String>,
        /// Boşlukla ayrılmış kapsamlar; verilmezse türün varsayılanı.
        #[arg(long)]
        scopes: Option<String>,
    },
    /// Projenin sağlayıcıları.
    List { project: i64 },
    /// Sağlayıcıyı siler (bağlı kimlikler kalır; aynı adla yeniden eklenirse çalışır).
    Rm { project: i64, name: String },
    /// Sağlayıcıyı açar.
    Enable { project: i64, name: String },
    /// Sağlayıcıyı kapatır (silmeden).
    Disable { project: i64, name: String },
}

#[derive(Debug, Subcommand)]
enum SecretsCommand {
    /// Dizindeki dosyalarda Qala anahtarı arar (`.git`, `target`, `node_modules` atlanır).
    /// Gizli (`sk`) anahtar bulunursa çıkış kodu 1; `pk` yalnızca bildirilir.
    Scan {
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum PluginCommand {
    /// Modülü manifestiyle yükler (aynı adlı eklenti varsa değiştirir). Modül derlenir ve ABI ile
    /// izinler denetlenir; manifestte izin verilmeyen içe aktarım isteyen modül yüklenmez.
    Add {
        project: i64,
        /// `.wasm` dosyası (`wasm32-unknown-unknown`).
        wasm: PathBuf,
        /// Manifest; verilmezse modülün yanındaki `qala-plugin.toml`.
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
    /// Projenin eklentileri.
    List { project: i64 },
    /// Eklentiyi siler.
    Rm { project: i64, name: String },
    /// Eklentiyi açar.
    Enable { project: i64, name: String },
    /// Eklentiyi kapatır (silmeden).
    Disable { project: i64, name: String },
}

#[derive(Debug, Subcommand)]
enum BackupCommand {
    /// Projeyi tek anlık görüntüden boş bir dizine yedekler (şema, kullanıcılar, Storage,
    /// formlar, `public` tabloları).
    Create {
        id: i64,
        /// Hedef dizin (boş ya da olmayan).
        #[arg(long)]
        out: PathBuf,
        /// Tablo özetlerini de yazar; geri yükleme bunları doğrular (büyük tablolarda yavaş).
        #[arg(long)]
        verify: bool,
    },
    /// Yedeği yeni bir projeye yükler. Anahtarlar, imza anahtarları ve webhook'lar yeni
    /// projede yeniden kurulur; eski oturumlar geçersizdir.
    Restore {
        dir: PathBuf,
        /// Yeni projenin slug'ı.
        #[arg(long = "as-project")]
        as_project: String,
    },
    /// Geri yükleme tatbikatı: doğrulamalı yedek alır, geçici projeye yükler, tablo özetlerini
    /// karşılaştırır, süreleri raporlar ve geçici projeyi siler.
    Drill {
        id: i64,
        /// Geçici projeyi silmez (incelemek için).
        #[arg(long)]
        keep: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ProjectCommand {
    /// Proje kaydı açar ve veritabanını, rollerini kurar. Kurulum işi kuyruğa yazılır ve bu
    /// süreçte çalıştırılır; başarısız olursa sunucunun işçisi yeniden dener.
    Create {
        /// Küçük harf, rakam ve `-`; 3-40 karakter.
        slug: String,
    },
    /// Projeler (silinmişler hariç).
    List,
    /// Projeyi geri dönüşüm kutusuna taşır: API 410 döner, süre dolunca kalıcı silinir.
    Delete {
        id: i64,
        /// Geri dönüşüm kutusunda kalacağı gün (en az 1).
        #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u32).range(1..))]
        days: u32,
        /// Geri dönüşüm kutusunu atlar; veritabanı hemen silinir (geri alınamaz).
        #[arg(long)]
        now: bool,
    },
    /// Geri dönüşüm kutusundaki projeyi geri alır.
    Restore { id: i64 },
    /// Projenin kopyasını yeni bir projede açar: şema (`qala db push` geçmişi), kullanıcılar,
    /// bucket'lar ve `public` tabloları. Dosyalar ve oturumlar kopyalanmaz.
    Branch {
        /// Kaynak proje.
        from: i64,
        /// Yeni projenin slug'ı.
        slug: String,
        /// Kişisel veriyi maskeler (e-posta, ad, telefon, adres, IP...; kolon yorumu
        /// `qala:mask=email|name|phone|text|null|keep` ile ayarlanır). Parolalar geçersiz olur.
        #[arg(long)]
        anonymize: bool,
        /// Maskeleme tohumu: aynı tohum aynı sonucu verir. Verilmezse rastgele.
        #[arg(long, requires = "anonymize")]
        seed: Option<String>,
    },
    /// Yarım kalmış kurulumu tamamlar (tekrar çalıştırılabilir).
    Provision { id: i64 },
    /// Projeyi son tenant şema sürümüne getirir (tekrar çalıştırılabilir). Sunucunun işçisi bunu
    /// geride kalan projelere kendiliğinden yapar.
    Upgrade { id: i64 },
    /// Projenin tarayıcı (CORS) izin listesi; çalışan sunucu en geç 60 sn içinde uygular.
    Cors {
        id: i64,
        /// `https://a.com,https://b.com`
        #[arg(required_unless_present = "clear")]
        origins: Option<String>,
        /// Listeyi siler; `QALA_CORS_ORIGINS` geçerli olur.
        #[arg(long, conflicts_with = "origins")]
        clear: bool,
    },
    /// MCP yazma araçlarını (`insert_rows`, `update_rows`, `delete_rows`) açar ya da kapatır.
    /// Varsayılan kapalı. Açıkken bile her yazma önizleme + tek kullanımlık onay ister.
    McpWrites {
        id: i64,
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// pgvector'ü açar (`vector(n)` kolonları, `POST /rest/{tablo}/search`). Superuser ister;
    /// yönetim rolü superuser değilse çalıştırılacak SQL'i yazdırır.
    Vector { id: i64 },
    /// Passkey girişini ayarlar: RP kimliği (alan adı) ve izinli origin'ler. `--off` kapatır.
    /// Örnek: `qala project passkeys 3 --rp-id example.com --origin https://app.example.com`
    Passkeys {
        id: i64,
        #[arg(long, required_unless_present = "off")]
        rp_id: Option<String>,
        #[arg(long = "origin", required_unless_present = "off")]
        origins: Vec<String>,
        #[arg(long, conflicts_with_all = ["rp_id", "origins"])]
        off: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    match Cli::parse().command {
        Command::Serve { listen } => serve(listen).await,
        Command::Migrate => {
            let meta = meta()?;
            meta.migrate().await.context("meta migration başarısız")?;
            println!("meta migration'ları güncel");
            Ok(())
        }
        Command::Project(ProjectCommand::Cors { id, origins, .. }) => cors(id, origins).await,
        Command::Project(cmd) => project(cmd).await,
        Command::Backup(cmd) => backup(cmd).await,
        Command::Plugin(cmd) => plugin(cmd).await,
        Command::Nodes => {
            let nodes = meta()?.nodes().await?;
            if nodes.is_empty() {
                println!("kayıtlı düğüm yok");
            }
            for n in nodes {
                println!(
                    "{}  {:<24} {:<10} {} başladı: {}  son: {} sn önce",
                    n.id,
                    n.name,
                    n.version,
                    if n.alive { "canlı " } else { "sessiz" },
                    n.started_at,
                    n.last_seen_secs
                );
            }
            Ok(())
        }
        Command::Db(DbCommand::Push { project, file }) => {
            let id = ProjectId::new(project).context("proje kimliği pozitif olmalı")?;
            let sql = std::fs::read_to_string(&file)
                .with_context(|| format!("{} okunamadı", file.display()))?;
            let meta = meta()?;
            Provisioner::new(pg_env("QALA_ADMIN_URL")?, meta, master_key()?)
                .run_user_sql(id, &sql)
                .await
                .with_context(|| format!("{} uygulanamadı", file.display()))?;
            println!("{} proje {id} veritabanına uygulandı", file.display());
            Ok(())
        }
        Command::Storage(StorageCommand::Bucket {
            project,
            name,
            public,
            max_bytes,
        }) => {
            let id = ProjectId::new(project).context("proje kimliği pozitif olmalı")?;
            let sql = bucket_sql(&name, public, max_bytes)?;
            Provisioner::new(pg_env("QALA_ADMIN_URL")?, meta()?, master_key()?)
                .run_user_sql(id, &sql)
                .await
                .context("bucket açılamadı")?;
            println!("bucket {name} açıldı (proje {id})");
            Ok(())
        }
        Command::Keys(cmd) => keys(cmd).await,
        Command::Webhooks(cmd) => webhooks(cmd).await,
        Command::Auth(AuthCommand::MfaReset { project, user }) => {
            let id = ProjectId::new(project).context("proje kimliği pozitif olmalı")?;
            if meta()?.delete_totp(id, user).await? {
                println!("TOTP kaldırıldı (proje {id}, kullanıcı {user})");
            } else {
                println!("kullanıcının TOTP faktörü yok (proje {id}, kullanıcı {user})");
            }
            Ok(())
        }
        Command::Auth(AuthCommand::Oauth(cmd)) => oauth(cmd).await,
        Command::Secrets(SecretsCommand::Scan { dir }) => secrets_scan(&dir),
        Command::Usage { project, days } => usage(project, days).await,
        Command::MasterKey(cmd) => master_key_command(cmd).await,
        Command::Jobs(cmd) => jobs(cmd).await,
        Command::Doctor => doctor().await,
    }
}

/// Bucket ekleme SQL'i; ad yalnızca güvenli karakterlerden oluştuğu için metne gömülür.
fn bucket_sql(name: &str, public: bool, max_bytes: Option<u64>) -> anyhow::Result<String> {
    let ok = (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && name.as_bytes()[0].is_ascii_alphanumeric();
    if !ok {
        bail!("geçersiz bucket adı {name:?}: küçük harf, rakam, . _ -; harf/rakamla başlar");
    }
    let max = match max_bytes {
        Some(0) => bail!("--max-bytes sıfır olamaz"),
        Some(n) => i64::try_from(n)
            .context("--max-bytes çok büyük")?
            .to_string(),
        None => "NULL".into(),
    };
    Ok(format!(
        "INSERT INTO storage.buckets (id, public, max_bytes) VALUES ('{name}', {public}, {max})"
    ))
}

async fn master_key_command(cmd: MasterKeyCommand) -> anyhow::Result<()> {
    match cmd {
        MasterKeyCommand::Generate { id } => {
            if id <= 0 {
                bail!("sürüm pozitif olmalı");
            }
            // Halka yüklenebiliyorsa yeni sürüm ondan büyük olmalı: aksi halde etkin olmaz.
            if let Ok(keys) = master_key() {
                let active = keys.active().id();
                if id <= active {
                    bail!("sürüm {id}, etkin sürüm {active}'den büyük olmalı");
                }
            }
            let mut key = qala_db::envelope::generate_key()?;
            println!("{id} {}", STANDARD.encode(key));
            key.fill(0);
            Ok(())
        }
        MasterKeyCommand::Status => {
            let keys = master_key()?;
            let usage = meta()?.master_key_usage().await?;
            print_usage(&keys, &usage);
            let missing = unloaded_versions(&keys, &usage);
            if !missing.is_empty() {
                bail!(
                    "sürüm {} yüklü değil: bu sırlar çözülemez",
                    join_ids(&missing)
                );
            }
            Ok(())
        }
        MasterKeyCommand::Rotate { batch } => {
            let keys = master_key()?;
            let meta = meta()?;
            let active = keys.active().id();
            let rewrapped = meta.rewrap_master_keys(&keys, batch).await.context(
                "yeniden sarma durdu; anahtar dosyasındaki eski anahtar yanlış olabilir \
                 (tamamlanan partiler kaldı, komut tekrar çalıştırılabilir)",
            )?;
            println!("{rewrapped} sır sürüm {active} ile yeniden sarıldı");
            let usage = meta.master_key_usage().await?;
            print_usage(&keys, &usage);
            let missing = unloaded_versions(&keys, &usage);
            if !missing.is_empty() {
                bail!(
                    "halkada olmayan sürümlerle sarılı sırlar var (sürüm {}); \
                     bu sürümleri anahtar dosyasına ekleyip tekrar çalıştırın",
                    join_ids(&missing)
                );
            }
            let unused: Vec<i16> = keys
                .ids()
                .filter(|&id| id != active && !usage.iter().any(|&(v, _)| v == id))
                .collect();
            if !unused.is_empty() {
                println!(
                    "sürüm {} artık hiçbir sırda kullanılmıyor: tüm sunucular yeniden \
                     başladıktan sonra anahtar dosyasından çıkarılabilir (yedeğini saklayın)",
                    join_ids(&unused)
                );
            }
            Ok(())
        }
    }
}

fn print_usage(keys: &MasterKeys, usage: &[(i16, i64)]) {
    let active = keys.active().id();
    let mut ids: Vec<i16> = keys.ids().chain(usage.iter().map(|&(id, _)| id)).collect();
    ids.sort_unstable_by(|a, b| b.cmp(a));
    ids.dedup();
    for id in ids {
        let n = usage.iter().find(|&&(v, _)| v == id).map_or(0, |&(_, n)| n);
        let state = match (id == active, keys.get(id).is_some(), n) {
            (true, _, _) => "etkin",
            (false, true, 0) => "yüklü, kullanılmıyor",
            (false, true, _) => "yüklü, rotasyon bekliyor",
            (false, false, _) => "YÜKLÜ DEĞİL",
        };
        println!("sürüm {id}: {n} sır ({state})");
    }
}

fn join_ids(ids: &[i16]) -> String {
    ids.iter()
        .map(i16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Meta'da kullanılan ama halkada olmayan sürümler.
fn unloaded_versions(keys: &MasterKeys, usage: &[(i16, i64)]) -> Vec<i16> {
    usage
        .iter()
        .filter(|(id, _)| keys.get(*id).is_none())
        .map(|&(id, _)| id)
        .collect()
}

/// `qala doctor` çıktısı: her denetim bir satır, başarısızsa altında ne yapılacağı.
#[derive(Default)]
struct Report {
    failed: u32,
}

impl Report {
    fn check(&mut self, ok: bool, label: &str, hint: &str) {
        println!("[{}] {label}", if ok { "ok" } else { "HATA" });
        if !ok {
            println!("       -> {hint}");
            self.failed += 1;
        }
    }

    fn note(&self, label: &str) {
        println!("[!] {label}");
    }
}

/// Kurulumu denetler: ortam değişkenleri, bağlantılar, migration'lar, yönetim rolünün yetkileri.
/// Hata varsa sıfırdan farklı çıkış kodu verir.
async fn doctor() -> anyhow::Result<()> {
    let mut r = Report::default();
    let meta_opts = pg_env("QALA_META_URL").ok();
    let admin_opts = pg_env("QALA_ADMIN_URL").ok();
    r.check(
        meta_opts.is_some(),
        "QALA_META_URL",
        "ör. postgres://qala_mgmt:...@localhost:5432/qala_meta",
    );
    r.check(
        admin_opts.is_some(),
        "QALA_ADMIN_URL",
        "ör. postgres://qala_mgmt:...@localhost:5432/postgres",
    );
    let keys = master_key();
    r.check(
        keys.is_ok(),
        "ana anahtar (QALA_MASTER_KEY veya QALA_MASTER_KEY_FILE)",
        &keys
            .as_ref()
            .err()
            .map(|e| format!("{e:#}; anahtar üretmek için: qala master-key generate 1"))
            .unwrap_or_default(),
    );
    if let Some(path) = key_file_path()
        && key_file_too_open(&path)
    {
        r.note("anahtar dosyasını başka kullanıcılar okuyabiliyor: chmod 600 önerilir");
    }

    if let Some(opts) = meta_opts {
        match PgConnection::connect_with(&opts).await {
            Ok(mut c) => {
                r.check(true, "meta veritabanına bağlanıldı", "");
                let migrated = sqlx::query("SELECT cors_origins FROM projects LIMIT 1")
                    .execute(&mut c)
                    .await
                    .is_ok();
                r.check(migrated, "meta migration'ları uygulanmış", "qala migrate");
                if let (true, Ok(keys)) = (migrated, &keys) {
                    let usage = MetaDb::connect_lazy(opts.clone(), 1)
                        .master_key_usage()
                        .await?;
                    let missing = unloaded_versions(keys, &usage);
                    r.check(
                        missing.is_empty(),
                        "tüm sırların ana anahtarı yüklü",
                        &format!(
                            "eksik sürüm {}: anahtar dosyasına geri ekleyin",
                            join_ids(&missing)
                        ),
                    );
                    let active = keys.active().id();
                    let pending: i64 = usage
                        .iter()
                        .filter(|&&(id, _)| id != active && keys.get(id).is_some())
                        .map(|&(_, n)| n)
                        .sum();
                    if pending > 0 {
                        r.note(&format!(
                            "{pending} sır eski ana anahtar sürümünde: qala master-key rotate"
                        ));
                    }
                }
            }
            Err(e) => r.check(false, "meta veritabanına bağlanıldı", &e.to_string()),
        }
    }

    if let Some(opts) = admin_opts {
        match PgConnection::connect_with(&opts).await {
            Ok(mut c) => {
                r.check(true, "yönetim bağlantısı açıldı", "");
                // (superuser, createrole, createdb, bypassrls, pg_signal_backend üyesi, sürüm)
                let (sup, role, db, rls, signal, ver): (bool, bool, bool, bool, bool, i32) =
                    sqlx::query_as(
                        "SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls,
                                pg_has_role(current_user, 'pg_signal_backend', 'member'),
                                current_setting('server_version_num')::int
                         FROM pg_roles WHERE rolname = current_user",
                    )
                    .fetch_one(&mut c)
                    .await?;
                r.check(
                    ver >= 190_000,
                    "PostgreSQL 19 veya üstü",
                    "Qala yalnızca PostgreSQL 19'da test edilir",
                );
                r.check(role, "CREATEROLE", "ALTER ROLE <rol> CREATEROLE");
                r.check(db, "CREATEDB", "ALTER ROLE <rol> CREATEDB");
                r.check(rls || sup, "BYPASSRLS", "ALTER ROLE <rol> BYPASSRLS");
                r.check(
                    signal || sup,
                    "pg_signal_backend üyeliği",
                    "GRANT pg_signal_backend TO <rol>",
                );
                if sup {
                    r.note("yönetim rolü superuser: çalışır ama superuser olmayan rol önerilir (docs/deploy.md)");
                }
            }
            Err(e) => r.check(false, "yönetim bağlantısı açıldı", &e.to_string()),
        }
    }

    let production = is_production();
    for p in production_problems() {
        r.check(false, "QALA_ENV=production", &p);
    }
    for w in production_warnings() {
        r.note(w);
    }
    let origins = std::env::var("QALA_CORS_ORIGINS");
    match (&origins, production) {
        (Ok(csv), _) => r.check(qala_server::parse_origins(csv).is_ok(), "QALA_CORS_ORIGINS biçimi", "https://uygulama.com,... (yol, * ve sondaki / yok)"),
        (Err(_), true) => r.check(false, "QALA_CORS_ORIGINS", "QALA_ENV=production iken zorunlu"),
        (Err(_), false) => r.note("QALA_CORS_ORIGINS yok: her origin'den tarayıcı çağrısına açık (yalnızca geliştirme için)"),
    }

    if r.failed > 0 {
        bail!("{} denetim başarısız", r.failed);
    }
    println!("her şey yolunda");
    Ok(())
}

// shortcut: bütçe ve havuz sınırları sabit; ayar modülü (qala-settings) gelince yapılandırılır.
/// Tüm projelerin aynı anda kullanabileceği bağlantı (PG `max_connections` 100 varsayımıyla).
const BUDGET: usize = 40;
const CONNECTIONS_PER_POOL: u32 = 5;
/// API anahtarı `last_used_at` toplu yazım aralığı.
const KEY_USAGE_FLUSH: Duration = Duration::from_secs(5);
/// Düğüm kalp atışı aralığı (`qala_db::cluster::ALIVE_SECS` içinde birkaç kez).
const NODE_HEARTBEAT: Duration = Duration::from_secs(10);
/// Webhook'u olan projelerde bekleyen olayların taranma aralığı.
const EVENT_SWEEP: Duration = Duration::from_secs(5);

/// `QALA_PUBLIC_URL`: sunucunun dışarıdan görünen kökü; OAuth dönüş adresi bundan kurulur.
/// Verilmezse OAuth uçları 404 döner.
fn public_url() -> anyhow::Result<Option<String>> {
    let Ok(url) = std::env::var("QALA_PUBLIC_URL") else {
        return Ok(None);
    };
    let url = url.trim().trim_end_matches('/').to_owned();
    if url.is_empty() {
        return Ok(None);
    }
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://")
        && webhook_allow_private()
    {
        r
    } else {
        bail!("QALA_PUBLIC_URL https olmalı (yerel deneme için QALA_WEBHOOK_ALLOW_PRIVATE=1)");
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) || rest.contains(char::is_whitespace)
    {
        bail!("QALA_PUBLIC_URL yalnızca köktür (ör. https://api.ornek.com), yol içermez");
    }
    Ok(Some(url))
}

fn webhook_allow_private() -> bool {
    std::env::var("QALA_WEBHOOK_ALLOW_PRIVATE").is_ok_and(|v| v == "1" || v == "true")
}

fn parse_events(s: &str) -> anyhow::Result<Vec<String>> {
    let events: Vec<String> = s
        .split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(str::to_owned)
        .collect();
    if events.is_empty() || events.len() > 32 {
        bail!("en az bir, en çok 32 olay");
    }
    if let Some(bad) = events.iter().find(|e| !qala_webhooks::known_event(e)) {
        bail!(
            "bilinmeyen olay {bad:?}; geçerli: {}, app.<ad> ya da *",
            qala_webhooks::EVENTS.join(", ")
        );
    }
    Ok(events)
}

async fn webhooks(cmd: WebhooksCommand) -> anyhow::Result<()> {
    let pid = |p: i64| ProjectId::new(p).context("proje kimliği pozitif olmalı");
    let meta = meta()?;
    match cmd {
        WebhooksCommand::Create {
            project,
            url,
            events,
        } => {
            let project = pid(project)?;
            qala_webhooks::validate_url(&url, webhook_allow_private())
                .with_context(|| format!("{url} kabul edilmedi"))?;
            let events = parse_events(&events)?;
            let secret = qala_webhooks::WebhookSecret::generate()?;
            let sealed = qala_db::envelope::seal_project_secret(
                &*master_key()?,
                project,
                qala_db::SecretPurpose::WebhookSecret,
                secret.as_bytes(),
            )?;
            let id = meta.create_webhook(project, &url, &events, &sealed).await?;
            println!("webhook {id} eklendi ({})", events.join(","));
            println!(
                "imza sırrı (yalnızca şimdi gösterilir): {}",
                secret.reveal()
            );
        }
        WebhooksCommand::List { project } => {
            for w in meta.list_webhooks(pid(project)?).await? {
                let state = match w.disabled_at {
                    Some(_) => format!("askıda ({} ardışık hata)", w.failures),
                    None if w.failures > 0 => format!("etkin ({} ardışık hata)", w.failures),
                    None => "etkin".into(),
                };
                println!("{}  {}  [{}]  {state}", w.id, w.url, w.events.join(","));
            }
        }
        WebhooksCommand::Delete { project, id } => {
            if !meta.delete_webhook(pid(project)?, id).await? {
                bail!("webhook {id} bu projede yok");
            }
            println!("webhook {id} silindi");
        }
        WebhooksCommand::Enable { project, id } => {
            if !meta.enable_webhook(pid(project)?, id).await? {
                bail!("webhook {id} bu projede yok");
            }
            println!("webhook {id} etkin");
        }
        WebhooksCommand::Deliveries {
            project,
            webhook,
            limit,
        } => {
            for d in meta
                .list_webhook_deliveries(pid(project)?, webhook, limit.clamp(1, 1000))
                .await?
            {
                let last = match (d.last_status, &d.last_error) {
                    (Some(s), _) => format!("HTTP {s}"),
                    (None, Some(e)) => e.clone(),
                    (None, None) => "-".into(),
                };
                println!(
                    "{}  {}  {}  deneme {}  {last}",
                    d.id, d.event, d.status, d.attempts
                );
            }
        }
        WebhooksCommand::Replay { project, delivery } => {
            if !meta
                .replay_webhook_delivery(pid(project)?, &delivery)
                .await?
            {
                bail!("teslim {delivery} bu projede yok");
            }
            println!("teslim {delivery} yeniden kuyrukta");
        }
        WebhooksCommand::Test { project, id } => {
            let n = meta
                .enqueue_webhook_event(
                    pid(project)?,
                    "webhook.test",
                    &serde_json::json!({ "webhook_id": id }),
                    Some(id),
                )
                .await?;
            if n == 0 {
                bail!("webhook {id} bu projede yok ya da askıda");
            }
            println!("webhook.test kuyrukta; `qala webhooks deliveries {project}` ile izleyin");
        }
    }
    Ok(())
}

async fn keys(cmd: KeysCommand) -> anyhow::Result<()> {
    use qala_auth::apikey::{self, KeyKind};
    let meta = meta()?;
    match cmd {
        KeysCommand::Create {
            project,
            secret,
            expires_days,
        } => {
            let id = ProjectId::new(project).context("proje kimliği pozitif olmalı")?;
            let kind = if secret {
                KeyKind::Secret
            } else {
                KeyKind::Publishable
            };
            let ttl = expires_days.map(|d| Duration::from_secs(u64::from(d) * 86_400));
            let (key_id, key) = apikey::create(&meta, id, kind, ttl)
                .await
                .context("anahtar yazılamadı (proje var mı?)")?;
            eprintln!("kimlik: {key_id}");
            if secret {
                eprintln!("gizli anahtar: yalnızca sunucuda tutun, istemciye veya repoya koymayın");
            }
            println!("{}", key.expose_secret());
        }
        KeysCommand::List { project } => {
            let id = ProjectId::new(project).context("proje kimliği pozitif olmalı")?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            println!(
                "{:<36}  tür  durum      oluşturma         son kullanım      bitiş",
                "kimlik"
            );
            for k in apikey::list(&meta, id).await? {
                let state = match (k.revoked_at, k.expires_at) {
                    (Some(_), _) => "iptal",
                    (None, Some(e)) if e <= now => "süresi doldu",
                    _ => "geçerli",
                };
                println!(
                    "{:<36}  {:<3}  {:<9}  {:<16}  {:<16}  {}",
                    k.id,
                    k.kind,
                    state,
                    utc(Some(k.created_at)),
                    utc(k.last_used_at),
                    utc(k.expires_at),
                );
            }
        }
        KeysCommand::Rotate { key, overlap_hours } => {
            let overlap = Duration::from_secs(u64::from(overlap_hours) * 3600);
            let Some((key_id, new)) =
                apikey::rotate(&meta, &SecretString::from(key), overlap).await?
            else {
                bail!("anahtar bulunamadı, iptal edilmiş veya süresi dolmuş");
            };
            eprintln!(
                "yeni kimlik: {key_id}; eski anahtar {} saat daha geçerli",
                overlap.min(apikey::MAX_ROTATION_OVERLAP).as_secs() / 3600
            );
            println!("{}", new.expose_secret());
        }
        KeysCommand::Revoke { key, id } => {
            let done = match (key, id) {
                (Some(k), _) => apikey::revoke(&meta, &SecretString::from(k)).await?,
                (None, Some(id)) => meta.revoke_api_key_id(id).await?,
                (None, None) => unreachable!("clap en az birini ister"),
            };
            if !done {
                bail!("anahtar bulunamadı veya zaten iptal edilmiş");
            }
            println!("anahtar iptal edildi");
        }
    }
    Ok(())
}

async fn usage(project: i64, days: u16) -> anyhow::Result<()> {
    let id = ProjectId::new(project).context("proje kimliği pozitif olmalı")?;
    let rows = meta()?.usage(id, i32::from(days)).await?;
    if rows.is_empty() {
        println!("son {days} günde kayıt yok");
        return Ok(());
    }
    println!(
        "{:<10}  {:>12}  {:>12}  {:>12}",
        "gün", "rest", "auth", "429"
    );
    let mut i = 0;
    while i < rows.len() {
        let day = &rows[i].0;
        let (mut rest, mut auth, mut limited) = (0, 0, 0);
        while i < rows.len() && &rows[i].0 == day {
            match rows[i].1.as_str() {
                "rest" => rest = rows[i].2,
                "auth" => auth = rows[i].2,
                _ => limited = rows[i].2,
            }
            i += 1;
        }
        println!("{day:<10}  {rest:>12}  {auth:>12}  {limited:>12}");
    }
    Ok(())
}

/// Unix saniyesi → `YYYY-MM-DD HH:MM` (UTC).
fn utc(secs: Option<i64>) -> String {
    let Some(secs) = secs else {
        return "-".into();
    };
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Howard Hinnant, civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60
    )
}

/// `qala secrets scan`: anahtarlar maskelenerek yazılır, değerleri asla çıktıya düşmez.
fn secrets_scan(dir: &std::path::Path) -> anyhow::Result<()> {
    use qala_auth::apikey::{KeyKind, find_keys};
    const SKIP: &[&str] = &[".git", "target", "node_modules"];
    const MAX_FILE: u64 = 4 * 1024 * 1024;
    let (mut files, mut secret, mut public) = (0usize, 0usize, 0usize);
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries =
            std::fs::read_dir(&d).with_context(|| format!("{} okunamadı", d.display()))?;
        for e in entries {
            let e = e?;
            let path = e.path();
            let ty = e.file_type()?;
            if ty.is_dir() {
                if !SKIP.iter().any(|s| e.file_name() == *s) {
                    stack.push(path);
                }
                continue;
            }
            if !ty.is_file() || e.metadata()?.len() > MAX_FILE {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            files += 1;
            let text = String::from_utf8_lossy(&bytes);
            for (offset, found) in find_keys(&text) {
                let line = text[..offset].matches('\n').count() + 1;
                let label = match found.kind {
                    KeyKind::Secret => {
                        secret += 1;
                        "GİZLİ"
                    }
                    KeyKind::Publishable => {
                        public += 1;
                        "pk"
                    }
                };
                println!(
                    "{}:{line}: {label} anahtar, proje {} (qala_{}_…)",
                    path.display(),
                    found.project,
                    found.kind.as_str()
                );
            }
        }
    }
    eprintln!("{files} dosya tarandı: {secret} gizli, {public} yayımlanabilir anahtar");
    if secret > 0 {
        bail!("gizli anahtar bulundu: iptal edin (`qala keys revoke`) ve dosyadan çıkarın");
    }
    Ok(())
}

/// `QALA_STORAGE_DIR` verilmişse Storage uçları açılır; dosyalar bu dizinde (tek düğüm).
fn storage_config() -> anyhow::Result<Option<qala_server::Storage>> {
    let Ok(dir) = std::env::var("QALA_STORAGE_DIR") else {
        tracing::info!("QALA_STORAGE_DIR yok: Storage uçları kapalı");
        return Ok(None);
    };
    let max = match std::env::var("QALA_STORAGE_MAX_BYTES") {
        Ok(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .context("QALA_STORAGE_MAX_BYTES pozitif bir sayı olmalı")?,
        Err(_) => qala_server::DEFAULT_STORAGE_MAX_BYTES,
    };
    let storage = qala_server::Storage::new(dir, max);
    Ok(Some(match scanner()? {
        Some(s) => {
            tracing::info!(scanner = s.name(), "yüklemeler virüs taramasından geçer");
            storage.with_scanner(s)
        }
        None => storage,
    }))
}

/// `QALA_CLAMAV=host:port` → ClamAV (`clamd`); `QALA_SCAN=eicar` → yalnızca EICAR test dizesini
/// tanıyan yerel tarayıcı (geliştirme). İkisi yoksa tarama yok.
fn scanner() -> anyhow::Result<Option<Arc<dyn qala_server::scan::VirusScanner>>> {
    if let Ok(addr) = std::env::var("QALA_CLAMAV") {
        let secs = match std::env::var("QALA_CLAMAV_TIMEOUT_SECS") {
            Ok(v) => v
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .context("QALA_CLAMAV_TIMEOUT_SECS pozitif bir sayı olmalı")?,
            Err(_) => 30,
        };
        return Ok(Some(Arc::new(qala_server::scan::Clamd::new(
            addr,
            Duration::from_secs(secs),
        ))));
    }
    match std::env::var("QALA_SCAN").as_deref() {
        Ok("eicar") => Ok(Some(Arc::new(qala_server::scan::Eicar))),
        Ok(other) => bail!("QALA_SCAN: bilinmeyen tarayıcı {other:?} (yalnızca eicar)"),
        Err(_) => Ok(None),
    }
}

async fn serve(listen: SocketAddr) -> anyhow::Result<()> {
    let problems = production_problems();
    if !problems.is_empty() {
        bail!(
            "QALA_ENV=production denetimi:\n  - {}",
            problems.join("\n  - ")
        );
    }
    for w in production_warnings() {
        tracing::warn!("{w}");
    }
    let meta_opts = pg_env("QALA_META_URL")?;
    let meta = MetaDb::connect_lazy(meta_opts.clone(), 4);
    let master = master_key()?;
    let master_for_hooks = master.clone();
    let master_for_oauth = master.clone();
    // Proje veritabanları meta ile aynı kümede.
    // shortcut: yalnızca host / port / sslmode taşınır, sslrootcert gibi TLS ayarları proje
    // havuzlarına geçmez; özel CA ile verify-full gereken kurulumda meta seçeneklerinden türetilir.
    let registry = Arc::new(PoolRegistry::new(
        meta.clone(),
        master.clone(),
        Budget::new(BUDGET),
        RegistryConfig {
            host: meta_opts.get_host().to_owned(),
            port: meta_opts.get_port(),
            ssl_mode: meta_opts.get_ssl_mode(),
            max_connections_per_pool: CONNECTIONS_PER_POOL,
            max_pools: BUDGET / CONNECTIONS_PER_POOL as usize,
            idle_after: Duration::from_secs(5 * 60),
        },
    ));
    let hashes = std::thread::available_parallelism().map_or(2, |n| n.get());
    let rps = match std::env::var("QALA_PROJECT_RPS") {
        Ok(v) => v
            .parse::<u32>()
            .context("QALA_PROJECT_RPS bir sayı olmalı (0: sınır yok)")?,
        Err(_) => qala_auth::DEFAULT_PROJECT_RPS,
    };
    let auth = Arc::new(
        Auth::new(meta.clone(), master.clone(), registry.clone(), hashes)?
            .with_project_rate(rps, rps.saturating_mul(2))
            // Giriş / ikinci adım deneme sayaçları meta'da: birden çok düğüm aynı sınırı görür.
            .with_shared_limits(true),
    );

    // API anahtarı kullanım zamanları ve proje kullanım sayaçları bellekte toplanır,
    // birkaç saniyede bir topluca yazılır.
    {
        let auth = auth.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(KEY_USAGE_FLUSH);
            loop {
                tick.tick().await;
                if let Err(e) = auth.flush_key_usage().await {
                    tracing::warn!(error = %e, "anahtar kullanım zamanları yazılamadı");
                }
                if let Err(e) = auth.flush_usage().await {
                    tracing::warn!(error = %e, "kullanım sayaçları yazılamadı");
                }
            }
        });
    }

    // Çok düğüm: önbellek geçersizleştirme kanalı ve düğüm kalp atışı (docs/cluster.md).
    let (stop_cluster, cluster_stopped) = tokio::sync::watch::channel(false);
    let node = uuid::Uuid::now_v7();
    let node_name = std::env::var("HOSTNAME").unwrap_or_else(|_| "qala".into());
    let cluster = tokio::spawn(auth.clone().run_cluster(cluster_stopped.clone()));
    let heartbeat = tokio::spawn(auth.clone().run_heartbeat(
        node,
        node_name,
        env!("CARGO_PKG_VERSION").into(),
        NODE_HEARTBEAT,
        cluster_stopped,
    ));

    // Outbox işçisi: yönetim rolü (`QALA_ADMIN_URL`) verilmişse bu süreçte çalışır.
    let (stop_jobs, jobs_stopped) = tokio::sync::watch::channel(false);
    let jobs = match std::env::var("QALA_ADMIN_URL") {
        Ok(_) => {
            let prov = Provisioner::new(pg_env("QALA_ADMIN_URL")?, meta.clone(), master);
            let worker = Worker::new(meta.clone(), prov).with_registry(registry.clone());
            Some(tokio::spawn(worker.run(jobs_stopped)))
        }
        Err(_) => {
            tracing::warn!(
                "QALA_ADMIN_URL yok: bu süreç arka plan işlerini (kurulum, silme) çalıştırmaz"
            );
            None
        }
    };

    // Webhook teslim işçisi: her süreçte çalışır (teslimler `SKIP LOCKED` ile paylaşılır).
    let hooks = tokio::spawn(
        qala_webhooks::Dispatcher::new(
            meta.clone(),
            master_for_hooks,
            qala_webhooks::Client::new(webhook_allow_private()),
        )
        .run(stop_jobs.subscribe()),
    );

    // Olay taşıyıcı: webhook'u olan projelerde `qala.events`'te kalanları (yazmadan hemen sonraki
    // taşıma başarısızsa ya da olay sahibin kendi tetikleyicisinden geldiyse) kuyruğa alır.
    {
        let auth = auth.clone();
        let meta = meta.clone();
        let mut stop = stop_jobs.subscribe();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(EVENT_SWEEP);
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    _ = stop.changed() => break,
                }
                let projects = match meta.projects_with_webhooks().await {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!(error = %e, "webhook'lu projeler okunamadı");
                        continue;
                    }
                };
                for p in projects {
                    auth.relay_events_now(p).await;
                }
            }
        });
    }

    // Boştaki havuzlar kapanır; aksi halde tavan dolunca yeni projeler beklemeye girer.
    // Süresi dolan refresh token'lar da silinir (geri dönmeyen kullanıcılarınki dahil).
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let closed = registry.evict_idle().await;
            if closed > 0 {
                tracing::debug!(closed, "boştaki proje havuzları kapatıldı");
            }
            // Başka süreçte silinmiş / geri dönüşüm kutusuna alınmış projeler.
            match registry.evict_inactive().await {
                Ok(0) => {}
                Ok(n) => tracing::info!(closed = n, "etkin olmayan projelerin havuzları kapatıldı"),
                Err(e) => tracing::warn!(error = %e, "proje durumları okunamadı"),
            }
            if let Err(e) = meta.delete_expired_refresh_tokens(10_000).await {
                tracing::warn!(error = %e, "süresi dolan refresh token'lar silinemedi");
            }
            if let Err(e) = meta.delete_expired_idempotency(10_000).await {
                tracing::warn!(error = %e, "eski idempotency kayıtları silinemedi");
            }
            if let Err(e) = meta.delete_old_webhook_deliveries(10_000).await {
                tracing::warn!(error = %e, "eski webhook teslimleri silinemedi");
            }
            if let Err(e) = meta.delete_expired_rate_counters(10_000).await {
                tracing::warn!(error = %e, "süresi dolan deneme sayaçları silinemedi");
            }
            if let Err(e) = meta.delete_expired_mfa_challenges(10_000).await {
                tracing::warn!(error = %e, "süresi dolan ikinci adım girişleri silinemedi");
            }
            if let Err(e) = meta.delete_expired_oauth().await {
                tracing::warn!(error = %e, "süresi dolan OAuth durumları silinemedi");
            }
        }
    });

    let origins = cors_origins()?;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("{listen} dinlenemedi"))?;
    tracing::info!(%listen, "qala dinliyor");
    let mut router = qala_server::router_with(auth.clone(), origins, storage_config()?);
    if let Some(url) = public_url()? {
        tracing::info!(%url, "OAuth girişi açık");
        router = qala_server::with_oauth(
            router,
            qala_server::OAuthWeb::new(
                url,
                qala_webhooks::Client::new(webhook_allow_private()),
                master_for_oauth,
            ),
        );
    }
    qala_server::serve_router(listener, router, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    // Kapanırken bellekte kalan sayaçlar kaybolmasın.
    if let Err(e) = auth.flush_usage().await {
        tracing::warn!(error = %e, "kullanım sayaçları yazılamadı");
    }
    if let Err(e) = auth.flush_key_usage().await {
        tracing::warn!(error = %e, "anahtar kullanım zamanları yazılamadı");
    }
    let _ = stop_jobs.send(true);
    // Kalp atışı döngüsü düğüm kaydını siler.
    let _ = stop_cluster.send(true);
    let _ = cluster.await;
    let _ = heartbeat.await;
    if let Some(jobs) = jobs {
        let _ = jobs.await;
    }
    let _ = hooks.await;
    Ok(())
}

fn is_production() -> bool {
    std::env::var("QALA_ENV").is_ok_and(|e| e == "production")
}

/// `QALA_ENV=production` iken sunucunun başlamasını engelleyen eksikler (geliştirmede boş).
/// CORS listesi `cors_origins`'te denetlenir. HTTPS önündeki vekilde (Caddy) sonlanır, SMTP henüz yok.
fn production_problems() -> Vec<String> {
    if !is_production() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for name in ["QALA_META_URL", "QALA_ADMIN_URL"] {
        if let Ok(opts) = pg_env(name)
            && let Some(p) = tls_problem(&opts)
        {
            out.push(format!("{name}: {p}"));
        }
    }
    if std::env::var("QALA_SCAN").is_ok_and(|v| v == "eicar") {
        out.push(
            "QALA_SCAN=eicar: yalnızca test dizesini tanır, gerçek koruma sağlamaz; \
             QALA_CLAMAV=host:port kullanın"
                .into(),
        );
    }
    if webhook_allow_private() {
        out.push(
            "QALA_WEBHOOK_ALLOW_PRIVATE: webhook'lar yerel ağa gönderilebilir (SSRF); \
             yalnızca geliştirme içindir"
                .into(),
        );
    }
    out
}

/// Prodüksiyonda engellemeyen ama önerilmeyen ayarlar.
fn production_warnings() -> Vec<&'static str> {
    let mut out = Vec::new();
    if is_production() && std::env::var("QALA_MASTER_KEY").is_ok() {
        out.push(
            "ana anahtar ortam değişkeninde (QALA_MASTER_KEY): süreç ortamı döküm ve hata \
             raporlarına sızabilir; QALA_MASTER_KEY_FILE (izin 0600) önerilir",
        );
    }
    out
}

/// Ağ üzerinden bağlantı `sslmode=verify-full` olmalı; aynı makine (loopback, Unix soketi) muaf.
fn tls_problem(opts: &PgConnectOptions) -> Option<String> {
    let host = opts.get_host();
    let local = host.starts_with('/')
        || host == "localhost"
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    (!local && !matches!(opts.get_ssl_mode(), PgSslMode::VerifyFull)).then(|| {
        format!("{host} ağ üzerinde; sslmode=verify-full gerekli (sertifika ve ana makine adı doğrulanır)")
    })
}

/// `QALA_CORS_ORIGINS` yoksa her origin'e açık (geliştirme); `QALA_ENV=production` iken zorunlu.
fn cors_origins() -> anyhow::Result<Option<Vec<qala_server::HeaderValue>>> {
    match std::env::var("QALA_CORS_ORIGINS") {
        Ok(csv) => Ok(Some(
            qala_server::parse_origins(&csv).map_err(anyhow::Error::msg)?,
        )),
        Err(_) if is_production() => {
            anyhow::bail!("QALA_ENV=production iken QALA_CORS_ORIGINS zorunlu")
        }
        Err(_) => {
            tracing::warn!("QALA_CORS_ORIGINS yok: her origin'den tarayıcı çağrısına açık");
            Ok(None)
        }
    }
}

/// `origins` yoksa liste silinir.
async fn cors(id: i64, origins: Option<String>) -> anyhow::Result<()> {
    let id = ProjectId::new(id).context("proje kimliği pozitif olmalı")?;
    let list = origins
        .map(|csv| {
            let parsed = qala_server::parse_origins(&csv).map_err(anyhow::Error::msg)?;
            parsed
                .iter()
                .map(|h| Ok(h.to_str()?.to_owned()))
                .collect::<anyhow::Result<Vec<_>>>()
        })
        .transpose()?;
    if !meta()?
        .set_project_cors_origins(id, list.as_deref())
        .await?
    {
        bail!("proje {id} yok");
    }
    println!("proje {id} CORS listesi güncellendi");
    Ok(())
}

async fn project(cmd: ProjectCommand) -> anyhow::Result<()> {
    let meta = meta()?;
    let id = match cmd {
        ProjectCommand::Create { slug } => meta
            .create_project(&slug)
            .await
            .context("proje kaydı açılamadı (slug geçersiz veya kullanılıyor olabilir)")?,
        ProjectCommand::Provision { id } => {
            let id = ProjectId::new(id).context("proje kimliği pozitif olmalı")?;
            meta.enqueue_op(OpKind::Provision, id).await?;
            id
        }
        ProjectCommand::Cors { .. } => unreachable!("main ayrı işler"),
        ProjectCommand::Branch {
            from,
            slug,
            anonymize,
            seed,
        } => return branch(&meta, from, &slug, anonymize, seed).await,
        ProjectCommand::List => {
            for p in meta.list_projects().await? {
                let note = p
                    .deletes_in_secs
                    .map(|s| format!("  ({} sonra kalıcı silinir)", human_secs(s)))
                    .unwrap_or_default();
                println!("{:>6}  {:<40}  {}{note}", p.id, p.slug, p.status);
            }
            return Ok(());
        }
        ProjectCommand::Delete { id, days, now } => {
            let id = ProjectId::new(id).context("proje kimliği pozitif olmalı")?;
            if now {
                if !meta.delete_project_now(id).await? {
                    bail!("proje {id} yok veya zaten siliniyor");
                }
                id
            } else {
                let retention = Duration::from_secs(u64::from(days) * 24 * 3600);
                if !meta.soft_delete_project(id, retention).await? {
                    bail!("proje {id} yok veya etkin değil");
                }
                println!(
                    "proje {id} geri dönüşüm kutusunda; {days} gün sonra kalıcı silinir \
                     (`qala project restore {id}` ile geri alınır)"
                );
                return Ok(());
            }
        }
        ProjectCommand::Restore { id } => {
            let id = ProjectId::new(id).context("proje kimliği pozitif olmalı")?;
            if !meta.restore_project(id).await? {
                bail!("proje {id} geri dönüşüm kutusunda değil");
            }
            println!("proje {id} geri alındı");
            return Ok(());
        }
        ProjectCommand::McpWrites { id, state } => {
            let id = ProjectId::new(id).context("proje kimliği pozitif olmalı")?;
            let on = state == "on";
            if !meta.set_project_mcp_writes(id, on).await? {
                bail!("proje {id} yok");
            }
            println!(
                "proje {id}: MCP yazma araçları {}",
                if on { "açık" } else { "kapalı" }
            );
            return Ok(());
        }
        ProjectCommand::Vector { id } => {
            let id = ProjectId::new(id).context("proje kimliği pozitif olmalı")?;
            provisioner(&meta)?.enable_vector(id).await?;
            println!("proje {id}: vector eklentisi açık");
            return Ok(());
        }
        ProjectCommand::Passkeys {
            id,
            rp_id,
            origins,
            off,
        } => {
            let id = ProjectId::new(id).context("proje kimliği pozitif olmalı")?;
            let cfg = match (off, rp_id) {
                (false, Some(rp)) => {
                    let rp = qala_webauthn::RelyingParty::new(&rp, &rp, origins)
                        .map_err(|e| anyhow::anyhow!("geçersiz ayar: {e}"))?;
                    Some((rp.id, rp.origins))
                }
                _ => None,
            };
            let set = cfg.as_ref().map(|(r, o)| (r.as_str(), o.as_slice()));
            if !meta.set_project_webauthn(id, set).await? {
                bail!("proje {id} yok");
            }
            match cfg {
                Some((rp, o)) => println!("proje {id}: passkey açık (rp {rp}, {})", o.join(", ")),
                None => println!("proje {id}: passkey kapalı"),
            }
            return Ok(());
        }
        ProjectCommand::Upgrade { id } => {
            let id = ProjectId::new(id).context("proje kimliği pozitif olmalı")?;
            provisioner(&meta)?
                .upgrade(id)
                .await
                .with_context(|| format!("proje {id} güncellenemedi"))?;
            println!("proje {id} güncel");
            return Ok(());
        }
    };
    let worker = Worker::new(meta.clone(), provisioner(&meta)?);
    let outcomes = worker.drain_project(id).await?;
    for o in &outcomes {
        match o {
            Outcome::Done(op) | Outcome::Obsolete(op) => println!("proje {id}: {} tamam", op.kind),
            Outcome::Retry { op, error } | Outcome::Dead { op, error } => bail!(
                "proje {id}: {} başarısız: {error}\nİş kuyrukta; sunucunun işçisi yeniden dener \
                 (`qala jobs list`, `qala jobs run`)",
                op.kind
            ),
            Outcome::Lost(op) => println!("proje {id}: {} başka işçide sürüyor", op.kind),
        }
    }
    if outcomes.is_empty() {
        println!(
            "proje {id}: çalıştırılacak iş yok (kuyrukta bekliyor olabilir: `qala jobs list`)"
        );
    }
    Ok(())
}

async fn branch(
    meta: &MetaDb,
    from: i64,
    slug: &str,
    anonymize: bool,
    seed: Option<String>,
) -> anyhow::Result<()> {
    let src = ProjectId::new(from).context("proje kimliği pozitif olmalı")?;
    let prov = provisioner(meta)?;
    prov.user_sql_history(src)
        .await
        .with_context(|| format!("kaynak proje {src} okunamadı"))?;
    let seed = match seed {
        Some(s) => s,
        None => qala_tenant::BranchOptions::random_seed()?,
    };
    let opts = qala_tenant::BranchOptions { anonymize, seed };
    let dst = new_project(meta, slug).await?;
    let copied = prov.branch_into(src, dst, &opts).await.with_context(|| {
        format!(
            "kopya yarıda kaldı; proje {dst} eksik, `qala project delete {dst} --now` ile silip tekrar deneyin"
        )
    })?;
    for t in &copied {
        let masked = if t.masked.is_empty() {
            String::new()
        } else {
            format!("  maskeli: {}", t.masked.join(", "))
        };
        println!("{:<40} {:>10} satır{masked}", t.table, t.rows);
    }
    println!(
        "proje {src} → proje {dst} ({slug}){}",
        if anonymize { ", anonimleştirildi" } else { "" }
    );
    Ok(())
}

/// Proje kaydı açar ve kurulumunu bu süreçte tamamlar.
async fn new_project(meta: &MetaDb, slug: &str) -> anyhow::Result<ProjectId> {
    let id = meta
        .create_project(slug)
        .await
        .context("proje kaydı açılamadı (slug geçersiz veya kullanılıyor olabilir)")?;
    let worker = Worker::new(meta.clone(), provisioner(meta)?);
    for o in worker.drain_project(id).await? {
        if let Outcome::Retry { op, error } | Outcome::Dead { op, error } = o {
            bail!("proje {id}: {} başarısız: {error}", op.kind);
        }
    }
    Ok(id)
}

fn storage_dir() -> Option<PathBuf> {
    std::env::var_os("QALA_STORAGE_DIR").map(PathBuf::from)
}

fn print_tables(m: &qala_tenant::backup::Manifest) {
    for t in &m.tables {
        println!("{:<40} {:>10} satır", t.table, t.rows);
    }
}

async fn backup(cmd: BackupCommand) -> anyhow::Result<()> {
    let meta = meta()?;
    let prov = provisioner(&meta)?;
    let storage = storage_dir();
    match cmd {
        BackupCommand::Create { id, out, verify } => {
            let id = ProjectId::new(id).context("proje kimliği pozitif olmalı")?;
            let r = prov
                .backup(id, &out, storage.as_deref(), verify)
                .await
                .with_context(|| format!("proje {id} yedeklenemedi"))?;
            print_tables(&r.manifest);
            for m in &r.missing_files {
                eprintln!("uyarı: nesne {m} kayıtlı ama dosyası depoda yok");
            }
            println!(
                "proje {id} → {} ({} bayt, {} dosya, {:.1} sn; anlık görüntü {})",
                out.display(),
                r.bytes,
                r.manifest.files,
                r.elapsed.as_secs_f64(),
                r.manifest.snapshot_at
            );
        }
        BackupCommand::Restore { dir, as_project } => {
            qala_tenant::backup::read_manifest(&dir).await?;
            let dst = new_project(&meta, &as_project).await?;
            let r = prov
                .restore(&dir, dst, storage.as_deref())
                .await
                .with_context(|| {
                    format!(
                        "geri yükleme yarıda kaldı; proje {dst} eksik, \
                         `qala project delete {dst} --now` ile silip tekrar deneyin"
                    )
                })?;
            print_tables(&r.manifest);
            println!(
                "{} → proje {dst} ({as_project}): {} bayt, {} dosya, {:.1} sn. Yeni anahtar: \
                 `qala keys create {dst}`",
                dir.display(),
                r.bytes,
                r.files,
                r.elapsed.as_secs_f64()
            );
        }
        BackupCommand::Drill { id, keep } => {
            let src = ProjectId::new(id).context("proje kimliği pozitif olmalı")?;
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!("qala-drill-{src}-{stamp}"));
            let res = drill(&meta, &prov, src, &dir, stamp, keep, storage.as_deref()).await;
            let _ = std::fs::remove_dir_all(&dir);
            let report = res?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}

async fn drill(
    meta: &MetaDb,
    prov: &Provisioner,
    src: ProjectId,
    dir: &std::path::Path,
    stamp: u64,
    keep: bool,
    storage: Option<&std::path::Path>,
) -> anyhow::Result<serde_json::Value> {
    let b = prov
        .backup(src, dir, storage, true)
        .await
        .with_context(|| format!("proje {src} yedeklenemedi"))?;
    let slug = format!("drill-{}-{stamp}", src.get());
    let dst = new_project(meta, &slug).await?;
    let r = prov.restore(dir, dst, storage).await;
    if !keep {
        meta.delete_project_now(dst).await?;
        Worker::new(meta.clone(), provisioner(meta)?)
            .drain_project(dst)
            .await?;
    }
    let r = r.with_context(|| format!("tatbikat başarısız: yedek proje {dst}'e yüklenemedi"))?;
    let rows: u64 = r.manifest.tables.iter().map(|t| t.rows).sum();
    Ok(serde_json::json!({
        "project": src.get(),
        "ok": true,
        "snapshot_at": b.manifest.snapshot_at,
        "tables": r.manifest.tables.len(),
        "rows": rows,
        "verified_tables": r.manifest.tables.iter().filter(|t| t.md5.is_some()).count(),
        "backup_bytes": b.bytes,
        "files": b.manifest.files,
        "missing_files": b.missing_files.len(),
        // RPO: bu tatbikatta yedeğin yaşı; zamanlanmış yedekte aralık kadardır.
        "backup_secs": b.elapsed.as_secs_f64(),
        // RTO: boş projeye geri yükleme süresi (proje kurulumu hariç).
        "restore_secs": r.elapsed.as_secs_f64(),
        "kept_project": keep.then_some(dst.get()),
    }))
}

async fn jobs(cmd: JobsCommand) -> anyhow::Result<()> {
    let meta = meta()?;
    match cmd {
        JobsCommand::List => {
            for op in meta.list_ops().await? {
                let state = if op.dead {
                    "dead-letter".to_owned()
                } else if op.due_in_secs > 0 {
                    format!("{} sonra", human_secs(op.due_in_secs))
                } else {
                    "sırada".to_owned()
                };
                println!(
                    "{:>6}  {:<11}  proje {:<6}  deneme {}/{}  {state}",
                    op.id, op.kind, op.project, op.attempts, op.max_attempts
                );
                if let Some(e) = op.last_error {
                    println!("        son hata: {e}");
                }
            }
        }
        JobsCommand::Retry { id } => {
            if !meta.retry_op(id).await? {
                bail!("iş {id} dead-letter'da değil veya aynı türden canlı iş var");
            }
            println!("iş {id} kuyruğa döndü");
        }
        JobsCommand::Run => {
            let worker = Worker::new(meta.clone(), provisioner(&meta)?);
            worker.reconcile_once().await?;
            let mut n = 0;
            while let Some(o) = worker.run_one(None).await? {
                n += 1;
                let op = o.op();
                let state = match &o {
                    Outcome::Done(_) => "tamam".to_owned(),
                    Outcome::Obsolete(_) => "geçersiz, çıkarıldı".to_owned(),
                    Outcome::Retry { error, .. } => format!("yeniden denenecek: {error}"),
                    Outcome::Dead { error, .. } => format!("dead-letter: {error}"),
                    Outcome::Lost(_) => "başka işçiye geçti".to_owned(),
                };
                println!("iş {} ({} proje {}): {state}", op.id, op.kind, op.project);
            }
            println!("{n} iş çalıştı");
        }
    }
    Ok(())
}

fn human_secs(s: i64) -> String {
    match s {
        s if s >= 86_400 => format!("{} gün", s / 86_400),
        s if s >= 3_600 => format!("{} saat", s / 3_600),
        s if s >= 60 => format!("{} dk", s / 60),
        s => format!("{s} sn"),
    }
}

fn provisioner(meta: &MetaDb) -> anyhow::Result<Provisioner> {
    Ok(Provisioner::new(
        pg_env("QALA_ADMIN_URL")?,
        meta.clone(),
        master_key()?,
    ))
}

/// Meta veritabanı (`QALA_META_URL`); CLI tek iş yaptığı için iki bağlantı yeter.
async fn oauth(cmd: OauthCommand) -> anyhow::Result<()> {
    let meta = meta()?;
    let pid = |id: i64| ProjectId::new(id).context("proje kimliği pozitif olmalı");
    match cmd {
        OauthCommand::Set {
            project,
            name,
            kind,
            client_id,
            client_secret_file,
            authorize_url,
            token_url,
            userinfo_url,
            scopes,
        } => {
            let project = pid(project)?;
            anyhow::ensure!(
                name.len() <= 32
                    && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                    && name.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                    }),
                "sağlayıcı adı küçük harfle başlar; küçük harf, rakam, `-`, `_` (en çok 32)"
            );
            let kind = qala_oauth::Kind::parse(&kind)
                .with_context(|| format!("bilinmeyen tür: {kind} (github, google, oidc)"))?;
            let mut config = match kind {
                qala_oauth::Kind::Github => qala_oauth::Config::github(client_id),
                qala_oauth::Kind::Google => qala_oauth::Config::google(client_id),
                qala_oauth::Kind::Oidc => qala_oauth::Config::oidc(
                    client_id,
                    authorize_url
                        .clone()
                        .context("oidc için --authorize-url gerekli")?,
                    token_url.clone().context("oidc için --token-url gerekli")?,
                    userinfo_url
                        .clone()
                        .context("oidc için --userinfo-url gerekli")?,
                ),
            };
            if let Some(u) = authorize_url {
                config.authorize_url = u;
            }
            if let Some(u) = token_url {
                config.token_url = u;
            }
            if let Some(u) = userinfo_url {
                config.userinfo_url = u;
            }
            if let Some(sc) = scopes {
                config.scopes = sc.split_whitespace().map(str::to_owned).collect();
            }
            config
                .validate(webhook_allow_private())
                .context("sağlayıcı ayarı geçersiz")?;
            let secret = if client_secret_file.as_os_str() == "-" {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
                s
            } else {
                std::fs::read_to_string(&client_secret_file)
                    .with_context(|| format!("{} okunamadı", client_secret_file.display()))?
            };
            let secret = secret.trim();
            anyhow::ensure!(
                !secret.is_empty() && secret.len() <= 4096,
                "istemci sırrı boş ya da çok uzun"
            );
            let sealed = qala_db::envelope::seal_project_secret(
                &*master_key()?,
                project,
                qala_db::SecretPurpose::OAuthClientSecret,
                secret.as_bytes(),
            )?;
            meta.put_oauth_provider(project, &name, &serde_json::to_value(&config)?, &sealed)
                .await?;
            println!("sağlayıcı {name} kaydedildi ({:?})", config.kind);
            match public_url()? {
                Some(url) => println!(
                    "sağlayıcı konsoluna dönüş adresi: {url}/p/{project}/v1/auth/oauth/{name}/callback"
                ),
                None => println!(
                    "dönüş adresi: {{QALA_PUBLIC_URL}}/p/{project}/v1/auth/oauth/{name}/callback \
                     (QALA_PUBLIC_URL sunucuda da verilmeli)"
                ),
            }
            Ok(())
        }
        OauthCommand::List { project } => {
            for p in meta.oauth_providers(pid(project)?).await? {
                let kind = p.config.get("kind").and_then(|k| k.as_str()).unwrap_or("?");
                let client = p
                    .config
                    .get("client_id")
                    .and_then(|k| k.as_str())
                    .unwrap_or("?");
                println!(
                    "{}\t{kind}\t{client}\t{}",
                    p.name,
                    if p.enabled { "açık" } else { "kapalı" }
                );
            }
            Ok(())
        }
        OauthCommand::Rm { project, name } => {
            anyhow::ensure!(
                meta.delete_oauth_provider(pid(project)?, &name).await?,
                "sağlayıcı yok: {name}"
            );
            println!("sağlayıcı {name} silindi");
            Ok(())
        }
        OauthCommand::Enable { project, name } => {
            set_oauth(&meta, pid(project)?, &name, true).await
        }
        OauthCommand::Disable { project, name } => {
            set_oauth(&meta, pid(project)?, &name, false).await
        }
    }
}

async fn set_oauth(meta: &MetaDb, id: ProjectId, name: &str, on: bool) -> anyhow::Result<()> {
    anyhow::ensure!(
        meta.set_oauth_provider_enabled(id, name, on).await?,
        "sağlayıcı yok: {name}"
    );
    println!(
        "sağlayıcı {name} {}",
        if on { "açıldı" } else { "kapatıldı" }
    );
    Ok(())
}

async fn plugin(cmd: PluginCommand) -> anyhow::Result<()> {
    let meta = meta()?;
    let pid = |id: i64| ProjectId::new(id).context("proje kimliği pozitif olmalı");
    match cmd {
        PluginCommand::Add {
            project,
            wasm,
            manifest,
        } => {
            let id = pid(project)?;
            let mpath = manifest.unwrap_or_else(|| wasm.with_file_name("qala-plugin.toml"));
            let text = std::fs::read_to_string(&mpath)
                .with_context(|| format!("{} okunamadı", mpath.display()))?;
            let m = qala_plugins::Manifest::parse(&text)?;
            let bytes =
                std::fs::read(&wasm).with_context(|| format!("{} okunamadı", wasm.display()))?;
            qala_plugins::Runtime::new()?.validate(&bytes, &m.limits())?;
            let digest = qala_plugins::digest(&bytes);
            let mjson = serde_json::to_value(&m)?;
            meta.put_plugin(
                id,
                &qala_db::plugins::NewPlugin {
                    name: &m.name,
                    kind: m.kind.as_str(),
                    events: &m.events,
                    version: &m.version,
                    manifest: &mjson,
                    wasm: &bytes,
                    sha256: &digest,
                },
            )
            .await?;
            let l = m.limits();
            println!(
                "eklenti {} {} yüklendi (proje {id}, {}): bellek {} KB, yakıt {}, süre {} ms, log {}",
                m.name,
                m.version,
                m.kind.as_str(),
                l.memory >> 10,
                l.fuel,
                l.timeout_ms,
                if l.log { "açık" } else { "kapalı" }
            );
            Ok(())
        }
        PluginCommand::List { project } => {
            for p in meta.list_plugins(pid(project)?).await? {
                let hex: String = p
                    .sha256
                    .iter()
                    .take(6)
                    .map(|b| format!("{b:02x}"))
                    .collect();
                println!(
                    "{}\t{}\t{}\t{}\t{} B\t{hex}\t{}\t{}",
                    p.name,
                    p.kind,
                    p.version,
                    if p.enabled { "açık" } else { "kapalı" },
                    p.size,
                    p.updated_at,
                    p.events.join(",")
                );
            }
            Ok(())
        }
        PluginCommand::Rm { project, name } => {
            anyhow::ensure!(
                meta.delete_plugin(pid(project)?, &name).await?,
                "eklenti yok: {name}"
            );
            println!("eklenti {name} silindi");
            Ok(())
        }
        PluginCommand::Enable { project, name } => {
            set_plugin(&meta, pid(project)?, &name, true).await
        }
        PluginCommand::Disable { project, name } => {
            set_plugin(&meta, pid(project)?, &name, false).await
        }
    }
}

async fn set_plugin(meta: &MetaDb, id: ProjectId, name: &str, on: bool) -> anyhow::Result<()> {
    anyhow::ensure!(
        meta.set_plugin_enabled(id, name, on).await?,
        "eklenti yok: {name}"
    );
    println!("eklenti {name} {}", if on { "açıldı" } else { "kapatıldı" });
    Ok(())
}

fn meta() -> anyhow::Result<MetaDb> {
    Ok(MetaDb::connect_lazy(pg_env("QALA_META_URL")?, 2))
}

fn pg_env(name: &str) -> anyhow::Result<PgConnectOptions> {
    std::env::var(name)
        .with_context(|| format!("{name} ortam değişkeni yok"))?
        .parse()
        .with_context(|| format!("{name} geçerli bir PostgreSQL adresi değil"))
}

/// Ana anahtar halkası. İki kaynaktan biri (ikisi birden hata):
///
/// - `QALA_MASTER_KEY_FILE`: her satırı `<sürüm> <32 baytın base64'ü>` olan dosya; `#` ile başlayan
///   ve boş satırlar atlanır. En yüksek sürüm etkindir, diğerleri rotasyon için yüklü kalır.
/// - `QALA_MASTER_KEY` (32 baytın base64'ü) ve isteğe bağlı `QALA_MASTER_KEY_ID` (varsayılan 1):
///   tek anahtar. Rotasyon sırasında iki anahtar gerektiği için dosya kullanılır.
fn master_key() -> anyhow::Result<Arc<MasterKeys>> {
    let inline = std::env::var("QALA_MASTER_KEY").ok();
    let keys = match (key_file_path(), inline) {
        (Some(_), Some(_)) => {
            bail!("QALA_MASTER_KEY ve QALA_MASTER_KEY_FILE birlikte verilemez; birini seçin")
        }
        (Some(path), None) => {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("anahtar dosyası {} okunamadı", path.display()))?;
            parse_key_file(&text)
                .with_context(|| format!("anahtar dosyası {} geçersiz", path.display()))?
        }
        (None, Some(raw)) => {
            let id = match std::env::var("QALA_MASTER_KEY_ID") {
                Ok(v) => parse_key_id(&v).context("QALA_MASTER_KEY_ID")?,
                Err(_) => 1,
            };
            let mut bytes = decode_key(&raw).context("QALA_MASTER_KEY")?;
            let key = MasterKey::from_bytes(id, &bytes);
            bytes.fill(0);
            MasterKeys::single(key)
        }
        (None, None) => bail!("QALA_MASTER_KEY_FILE veya QALA_MASTER_KEY ortam değişkeni yok"),
    };
    Ok(Arc::new(keys))
}

fn key_file_path() -> Option<std::path::PathBuf> {
    std::env::var_os("QALA_MASTER_KEY_FILE").map(Into::into)
}

/// Dosyayı sahibinden başkası okuyabiliyor mu (yalnızca Unix; Windows'ta ACL denetlenmez).
fn key_file_too_open(path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// `<sürüm> <base64>` satırları. Hata mesajı satır numarasını verir, anahtarı asla.
fn parse_key_file(text: &str) -> anyhow::Result<MasterKeys> {
    let mut keys = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let n = n + 1;
        let mut parts = line.split_whitespace();
        let (Some(id), Some(raw), None) = (parts.next(), parts.next(), parts.next()) else {
            bail!("satır {n}: `<sürüm> <base64>` bekleniyor");
        };
        let id = parse_key_id(id).with_context(|| format!("satır {n}"))?;
        let mut bytes = decode_key(raw).with_context(|| format!("satır {n}"))?;
        keys.push(MasterKey::from_bytes(id, &bytes));
        bytes.fill(0);
    }
    Ok(MasterKeys::new(keys)?)
}

fn parse_key_id(raw: &str) -> anyhow::Result<i16> {
    let id: i16 = raw
        .trim()
        .parse()
        .ok()
        .with_context(|| "sürüm 1 ile 32767 arasında bir sayı olmalı".to_owned())?;
    if id <= 0 {
        bail!("sürüm 1 ile 32767 arasında bir sayı olmalı");
    }
    Ok(id)
}

fn decode_key(raw: &str) -> anyhow::Result<[u8; KEY_LEN]> {
    let bytes = STANDARD
        .decode(raw.trim())
        .ok()
        .context("anahtar base64 değil")?;
    bytes
        .try_into()
        .ok()
        .with_context(|| format!("anahtar {KEY_LEN} bayt olmalı"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_names_are_checked() {
        assert_eq!(
            bucket_sql("avatars", true, Some(10)).unwrap(),
            "INSERT INTO storage.buckets (id, public, max_bytes) VALUES ('avatars', true, 10)"
        );
        for bad in ["", "A", "a'b", "-a", "a b", &"a".repeat(64)] {
            assert!(bucket_sql(bad, false, None).is_err(), "{bad:?}");
        }
        assert!(bucket_sql("a", false, Some(0)).is_err());
    }

    #[test]
    fn production_needs_verified_tls_over_the_network() {
        let p = |url: &str| tls_problem(&url.parse().unwrap());
        assert!(p("postgres://u@db.example.com/x").is_some());
        assert!(p("postgres://u@10.0.0.5/x?sslmode=require").is_some());
        assert!(p("postgres://u@db.example.com/x?sslmode=verify-full").is_none());
        assert!(p("postgres://u@localhost/x").is_none());
        assert!(p("postgres://u@127.0.0.1/x").is_none());
        assert!(p("postgres://u@[::1]/x").is_none());
        assert!(p("postgres://u@%2Fvar%2Frun%2Fpostgresql/x").is_none());
    }

    fn line(id: i16, b: u8) -> String {
        format!("{id} {}", STANDARD.encode([b; 32]))
    }

    #[test]
    fn master_key_must_be_32_base64_bytes() {
        assert_eq!(decode_key(&STANDARD.encode([7u8; 32])).unwrap(), [7u8; 32]);
        assert!(decode_key(&STANDARD.encode([7u8; 31])).is_err());
        assert!(decode_key("not base64!").is_err());
    }

    #[test]
    fn key_file_highest_version_is_active() {
        let text = format!(
            "# eski anahtar, rotasyondan sonra silinecek\n{}\n\n  {}  \n",
            line(1, 1),
            line(2, 2)
        );
        let keys = parse_key_file(&text).unwrap();
        assert_eq!(keys.active().id(), 2);
        assert_eq!(keys.ids().collect::<Vec<_>>(), [2, 1]);
    }

    #[test]
    fn key_file_errors_name_the_line_not_the_key() {
        let secret = STANDARD.encode([9u8; 31]);
        let err = parse_key_file(&format!("{}\n3 {secret}", line(1, 1))).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("satır 2"), "{msg}");
        assert!(!msg.contains(&secret), "anahtar hata mesajına sızmamalı");

        assert!(parse_key_file("").is_err());
        assert!(parse_key_file("# yalnızca yorum").is_err());
        assert!(parse_key_file(&format!("0 {}", STANDARD.encode([1u8; 32]))).is_err());
        assert!(parse_key_file(&format!("{} fazla", line(1, 1))).is_err());
        assert!(parse_key_file(&format!("{}\n{}", line(1, 1), line(1, 2))).is_err());
        assert!(parse_key_file(&format!("{}\n{}", line(1, 1), line(2, 1))).is_err());
    }

    #[test]
    fn usage_report_finds_unloaded_versions() {
        let keys = parse_key_file(&format!("{}\n{}", line(1, 1), line(2, 2))).unwrap();
        assert!(unloaded_versions(&keys, &[(1, 3), (2, 5)]).is_empty());
        assert_eq!(unloaded_versions(&keys, &[(2, 5), (7, 1)]), [7]);
    }
}
