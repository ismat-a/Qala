//! `qala` command line.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use clap::{Parser, Subcommand};
use qala_auth::Auth;
use qala_db::envelope::KEY_LEN;
use qala_db::{Budget, MasterKey, MasterKeys, MetaDb, OpKind, PoolRegistry, RegistryConfig};
use qala_jobs::{Outcome, Worker};
use qala_tenant::{Provisioner, lint, user_migrations};
use qala_types::secret::{ExposeSecret, SecretString};
use qala_types::{ApiKeyId, ProjectId};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "qala",
    version,
    about = "Qala: open source PostgreSQL backend platform"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Starts the HTTP server.
    Serve {
        /// Address to listen on.
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
    },
    /// Runs the meta database migrations (`QALA_META_URL`).
    Migrate,
    /// API keys: publishable (`pk`, client) and secret (`sk`, server, bypasses RLS).
    #[command(subcommand)]
    Keys(KeysCommand),
    /// Secret scanning.
    #[command(subcommand)]
    Secrets(SecretsCommand),
    /// Daily project usage (UTC): Data API, auth and rate-limited requests.
    Usage {
        project: i64,
        #[arg(long, default_value_t = 30)]
        days: u16,
    },
    /// Storage buckets.
    #[command(subcommand)]
    Storage(StorageCommand),
    /// WASM plugins: hooks and `/v1/fn/{name}` endpoints (`docs/plugins.md`).
    #[command(subcommand)]
    Plugin(PluginCommand),
    /// Running server nodes (those that wrote a heartbeat in the last hour; `docs/cluster.md`).
    Nodes,
    /// Outgoing webhooks (Standard Webhooks signature) and delivery history.
    #[command(subcommand)]
    Webhooks(WebhooksCommand),
    /// User account operations.
    #[command(subcommand)]
    Auth(AuthCommand),
    /// Applies SQL to the project database (tables, RLS policies, grants) as `p_<id>_owner`.
    #[command(subcommand)]
    Db(DbCommand),
    /// Project operations.
    #[command(subcommand)]
    Project(ProjectCommand),
    /// Logical project backup: create, restore into a new project, restore drill.
    /// Storage files are included if storage is set (`QALA_STORAGE_DIR` or `QALA_S3_*`).
    #[command(subcommand)]
    Backup(BackupCommand),
    /// Master key ring: status, new key, rotation.
    #[command(subcommand)]
    MasterKey(MasterKeyCommand),
    /// Background jobs (outbox): provisioning and deletion queue.
    #[command(subcommand)]
    Jobs(JobsCommand),
    /// Checks the installation and cluster health.
    Doctor,
}

#[derive(Debug, Subcommand)]
enum JobsCommand {
    /// Queued jobs (including dead-letter).
    List,
    /// Returns a dead-letter job to the queue.
    Retry { id: i64 },
    /// Runs jobs in this process until the queue is empty (while the server is not running).
    Run,
}

#[derive(Debug, Subcommand)]
enum MasterKeyCommand {
    /// Shows how many secrets each master key version wraps.
    Status,
    /// Generates a new random key; append the output line to the key file.
    Generate {
        /// New version; must be greater than the highest version in the ring.
        id: i16,
    },
    /// Rewraps project data keys wrapped with older versions using the active key
    /// (can be re-run). Restart all servers with the new ring first.
    Rotate {
        /// Rows per transaction.
        #[arg(long, default_value_t = 500)]
        batch: i64,
    },
}

#[derive(Debug, Subcommand)]
enum DbCommand {
    /// Runs an SQL file in a single transaction (after the linter; see `qala db lint`).
    Push {
        project: i64,
        file: std::path::PathBuf,
        /// Lets a lint rule that is an error pass (repeatable), e.g. `--allow rls-weakened`.
        #[arg(long = "allow", value_name = "RULE")]
        allow: Vec<String>,
    },
    /// Checks SQL files (a file, or every `<version>_<name>.sql` in a directory) for statements
    /// that break the migration transaction, weaken security or lose data.
    Lint {
        path: std::path::PathBuf,
        #[arg(long = "allow", value_name = "RULE")]
        allow: Vec<String>,
    },
    /// Applies the versioned files in a directory (`0001_notes.sql`, ...) that are not applied
    /// yet, each in its own transaction, and records them in `qala.user_migrations`.
    Migrate {
        project: i64,
        dir: std::path::PathBuf,
        #[arg(long = "allow", value_name = "RULE")]
        allow: Vec<String>,
    },
    /// Applied versioned migrations; with a directory, also the files still to apply.
    Status {
        project: i64,
        dir: Option<std::path::PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum StorageCommand {
    /// Creates a bucket. Object access is granted with RLS policies on `storage.objects`
    /// (`qala db push`); anyone can read objects in a `--public` bucket.
    Bucket {
        project: i64,
        /// Lowercase letters, digits, `.`, `_`, `-`; at most 63 characters.
        name: String,
        #[arg(long)]
        public: bool,
        /// Maximum size of a single file (bytes); the server limit (`QALA_STORAGE_MAX_BYTES`)
        /// still applies.
        #[arg(long)]
        max_bytes: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum WebhooksCommand {
    /// Adds an endpoint; the signing secret (`whsec_...`) is printed only once.
    Create {
        project: i64,
        /// `https://...`; local / private network addresses are rejected.
        url: String,
        /// Comma-separated: user.created, user.deleted, storage.object.created,
        /// storage.object.deleted, form.submitted, webhook.test, `app.<name>` or `*`.
        #[arg(long, default_value = "*")]
        events: String,
    },
    /// The project's endpoints.
    List { project: i64 },
    /// Deletes the endpoint and its delivery history.
    Delete { project: i64, id: uuid::Uuid },
    /// Re-enables an endpoint suspended after consecutive failures.
    Enable { project: i64, id: uuid::Uuid },
    /// Recent deliveries (kept for 14 days).
    Deliveries {
        project: i64,
        #[arg(long)]
        webhook: Option<uuid::Uuid>,
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// Resends a delivery with the same ID and body.
    Replay { project: i64, delivery: String },
    /// Sends a `webhook.test` event to the endpoint (the running server's worker delivers it).
    Test { project: i64, id: uuid::Uuid },
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Creates a new key for the project; the key is printed only once.
    Create {
        project: i64,
        /// Secret (`sk`) key: `service` role, bypasses RLS. Keep it on the server only.
        #[arg(long)]
        secret: bool,
        /// Number of days after which it expires (no expiry if not given).
        #[arg(long)]
        expires_days: Option<u32>,
    },
    /// The project's keys (only the records, not the values).
    List { project: i64 },
    /// Generates a new key of the same type; the old one stays valid for `--overlap-hours`
    /// more (at most 24).
    Rotate {
        key: String,
        #[arg(long, default_value_t = 1)]
        overlap_hours: u32,
    },
    /// Revokes a key; running servers start rejecting it within 60 s.
    Revoke {
        /// The key itself.
        #[arg(required_unless_present = "id", conflicts_with = "id")]
        key: Option<String>,
        /// Its ID from `keys list`, if you do not have the key.
        #[arg(long)]
        id: Option<ApiKeyId>,
    },
}

#[derive(Debug, Subcommand)]
enum AuthCommand {
    /// Deletes the TOTP factor of a user who lost their phone and recovery codes; the user
    /// signs in with only the password next time. Run this after verifying their identity.
    MfaReset { project: i64, user: uuid::Uuid },
    /// Sign-in with external identity providers (GitHub, Google, OIDC).
    #[command(subcommand)]
    Oauth(OauthCommand),
}

#[derive(Debug, Subcommand)]
enum OauthCommand {
    /// Adds or updates a provider (the client secret is stored with envelope encryption). The
    /// callback URL is `{QALA_PUBLIC_URL}/p/{project}/v1/auth/oauth/{name}/callback`; enter
    /// this in the provider console.
    Set {
        project: i64,
        /// Name in the endpoint (`github`, `google`, `company-sso` …): starts with a lowercase
        /// letter; letters, digits, `-`, `_`.
        name: String,
        /// `github`, `google` or `oidc`.
        #[arg(long)]
        kind: String,
        #[arg(long)]
        client_id: String,
        /// File containing the client secret (secrets are not passed on the command line);
        /// `-` for standard input.
        #[arg(long)]
        client_secret_file: PathBuf,
        /// Required for `oidc`; overrides the `github` / `google` presets.
        #[arg(long)]
        authorize_url: Option<String>,
        #[arg(long)]
        token_url: Option<String>,
        #[arg(long)]
        userinfo_url: Option<String>,
        /// Space-separated scopes; defaults to the kind's default if not given.
        #[arg(long)]
        scopes: Option<String>,
    },
    /// The project's providers.
    List { project: i64 },
    /// Deletes a provider (linked identities stay; they work again if re-added with the same
    /// name).
    Rm { project: i64, name: String },
    /// Enables a provider.
    Enable { project: i64, name: String },
    /// Disables a provider (without deleting it).
    Disable { project: i64, name: String },
}

#[derive(Debug, Subcommand)]
enum SecretsCommand {
    /// Searches files in a directory for Qala keys (`.git`, `target`, `node_modules` are skipped).
    /// Exit code 1 if a secret (`sk`) key is found; `pk` keys are only reported.
    Scan {
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum PluginCommand {
    /// Uploads a module with its manifest (replaces a plugin with the same name). The module is
    /// compiled and its ABI and permissions are checked; a module that needs an import not
    /// allowed in the manifest is not loaded.
    Add {
        project: i64,
        /// `.wasm` file (`wasm32-unknown-unknown`).
        wasm: PathBuf,
        /// Manifest; defaults to the `qala-plugin.toml` next to the module.
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
    /// The project's plugins.
    List { project: i64 },
    /// Deletes a plugin.
    Rm { project: i64, name: String },
    /// Enables a plugin.
    Enable { project: i64, name: String },
    /// Disables a plugin (without deleting it).
    Disable { project: i64, name: String },
}

#[derive(Debug, Subcommand)]
enum BackupCommand {
    /// Backs up the project from a single snapshot into an empty directory (schema, users,
    /// Storage, forms, `public` tables).
    Create {
        id: i64,
        /// Target directory (empty or missing).
        #[arg(long)]
        out: PathBuf,
        /// Also writes table digests; restore verifies them (slow on large tables).
        #[arg(long)]
        verify: bool,
    },
    /// Loads a backup into a new project. Keys, signing keys and webhooks are set up again in
    /// the new project; old sessions are invalid.
    Restore {
        /// A backup directory, an archive file, or an archive key in the backup target
        /// (`backups/<id>/...`, see `qala backup list`).
        source: String,
        /// Slug of the new project.
        #[arg(long = "as-project")]
        as_project: String,
        /// age identity file for an encrypted archive (default `QALA_BACKUP_IDENTITY_FILE`).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Writes a new age identity (secret key) to a file and prints its recipient (public key).
    /// Set the recipient as `QALA_BACKUP_RECIPIENTS` on the server that takes backups; keep the
    /// identity elsewhere, it is needed only to restore.
    Keygen {
        /// Identity file to create (mode 0600; an existing file is not overwritten).
        #[arg(long)]
        out: PathBuf,
    },
    /// Takes archived backups into the backup target (`QALA_BACKUP_DIR` or
    /// `QALA_BACKUP_S3_*`): compressed, encrypted to `QALA_BACKUP_RECIPIENTS`, then keeps the
    /// newest `--keep` archives per project. With `--every` it keeps running as a scheduler.
    Run {
        /// Project ids (or `--all` for every active project).
        ids: Vec<i64>,
        #[arg(long)]
        all: bool,
        /// Archives to keep per project.
        #[arg(long, default_value_t = 7)]
        keep: usize,
        /// Repeat at this interval (`30m`, `6h`, `1d`); without it, one round.
        #[arg(long)]
        every: Option<String>,
        /// Also writes table digests (slow on large tables).
        #[arg(long)]
        verify: bool,
        /// age recipients (`age1…`), in addition to `QALA_BACKUP_RECIPIENTS`.
        #[arg(long = "recipient")]
        recipients: Vec<String>,
        /// Stores archives without encryption (only compressed).
        #[arg(long)]
        unencrypted: bool,
    },
    /// Archives in the backup target, oldest first.
    List {
        /// Only this project.
        id: Option<i64>,
    },
    /// Restore drill: takes a verified backup, loads it into a temporary project, compares the
    /// table digests, reports timings and deletes the temporary project.
    Drill {
        id: i64,
        /// Keeps the temporary project (for inspection).
        #[arg(long)]
        keep: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ProjectCommand {
    /// Inspect or update password policy. Writes require the version printed by the last read.
    PasswordPolicy {
        id: i64,
        #[arg(long,value_parser=clap::value_parser!(i64).range(0..))]
        version: Option<i64>,
        #[arg(long,requires="version",value_parser=["on","off"])]
        signup: Option<String>,
        #[arg(long,requires="version",value_parser=clap::value_parser!(i32).range(15..=128))]
        min_chars: Option<i32>,
        /// Allow service keys to edit this policy through the admin API.
        #[arg(long,requires="version",value_parser=["on","off"])]
        panel: Option<String>,
    },
    /// Creates a project record and sets up its database and roles. The provisioning job is
    /// queued and run in this process; if it fails, the server's worker retries it.
    Create {
        /// Lowercase letters, digits and `-`; 3-40 characters.
        slug: String,
    },
    /// Projects (excluding deleted ones).
    List,
    /// Moves a project to the recycle bin: the API returns 410, and it is deleted permanently
    /// when the period ends.
    Delete {
        id: i64,
        /// Days to keep it in the recycle bin (at least 1).
        #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u32).range(1..))]
        days: u32,
        /// Skips the recycle bin; the database is deleted right away (cannot be undone).
        #[arg(long)]
        now: bool,
    },
    /// Restores a project from the recycle bin.
    Restore { id: i64 },
    /// Copies a project into a new project: schema (`qala db push` history), users, buckets
    /// and `public` tables. Files and sessions are not copied.
    Branch {
        /// Source project.
        from: i64,
        /// Slug of the new project.
        slug: String,
        /// Masks personal data (email, name, phone, address, IP...; set per column with the
        /// comment `qala:mask=email|name|phone|text|null|keep`). Passwords become invalid.
        #[arg(long)]
        anonymize: bool,
        /// Masking seed: the same seed gives the same result. Random if not given.
        #[arg(long, requires = "anonymize")]
        seed: Option<String>,
    },
    /// Finishes an incomplete provisioning (can be re-run).
    Provision { id: i64 },
    /// Brings the project to the latest tenant schema version (can be re-run). The server's
    /// worker does this automatically for projects that fall behind.
    Upgrade { id: i64 },
    /// The project's browser (CORS) allowlist; running servers apply it within 60 s.
    Cors {
        id: i64,
        /// `https://a.com,https://b.com`
        #[arg(required_unless_present = "clear")]
        origins: Option<String>,
        /// Clears the list; `QALA_CORS_ORIGINS` applies.
        #[arg(long, conflicts_with = "origins")]
        clear: bool,
    },
    /// Turns the MCP write tools (`insert_rows`, `update_rows`, `delete_rows`) on or off.
    /// Off by default. Even when on, every write needs a preview + single-use confirmation.
    McpWrites {
        id: i64,
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// Enables pgvector (`vector(n)` columns, `POST /rest/{table}/search`). Needs a superuser;
    /// if the admin role is not a superuser, prints the SQL to run.
    Vector { id: i64 },
    /// Configures passkey sign-in: RP ID (domain name) and allowed origins. `--off` disables it.
    /// Example: `qala project passkeys 3 --rp-id example.com --origin https://app.example.com`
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
            meta.migrate().await.context("meta migration failed")?;
            println!("meta migrations are up to date");
            Ok(())
        }
        Command::Project(ProjectCommand::Cors { id, origins, .. }) => cors(id, origins).await,
        Command::Project(cmd) => project(cmd).await,
        Command::Backup(cmd) => backup(cmd).await,
        Command::Plugin(cmd) => plugin(cmd).await,
        Command::Nodes => {
            let nodes = meta()?.nodes().await?;
            if nodes.is_empty() {
                println!("no registered nodes");
            }
            for n in nodes {
                println!(
                    "{}  {:<24} {:<10} {} started: {}  last seen: {} s ago",
                    n.id,
                    n.name,
                    n.version,
                    if n.alive { "alive " } else { "silent" },
                    n.started_at,
                    n.last_seen_secs
                );
            }
            Ok(())
        }
        Command::Db(DbCommand::Push {
            project,
            file,
            allow,
        }) => {
            let id = ProjectId::new(project).context("project id must be positive")?;
            let sql = std::fs::read_to_string(&file)
                .with_context(|| format!("could not read {}", file.display()))?;
            check_lint(&[(file.display().to_string(), sql.as_str())], &allow)?;
            let meta = meta()?;
            Provisioner::new(pg_env("QALA_ADMIN_URL")?, meta, master_key()?)
                .run_user_sql(id, &sql)
                .await
                .with_context(|| format!("could not apply {}", file.display()))?;
            println!("{} applied to the project {id} database", file.display());
            Ok(())
        }
        Command::Db(DbCommand::Lint { path, allow }) => {
            let files: Vec<(String, String)> = if path.is_dir() {
                user_migrations::load_dir(&path)?
                    .into_iter()
                    .map(|f| (format!("{}_{}.sql", f.version, f.name), f.sql))
                    .collect()
            } else {
                let sql = std::fs::read_to_string(&path)
                    .with_context(|| format!("could not read {}", path.display()))?;
                vec![(path.display().to_string(), sql)]
            };
            let refs: Vec<(String, &str)> =
                files.iter().map(|(n, s)| (n.clone(), s.as_str())).collect();
            check_lint(&refs, &allow)?;
            println!("{} file(s) checked", files.len());
            Ok(())
        }
        Command::Db(DbCommand::Migrate {
            project,
            dir,
            allow,
        }) => {
            let id = ProjectId::new(project).context("project id must be positive")?;
            let files = user_migrations::load_dir(&dir)?;
            let prov = Provisioner::new(pg_env("QALA_ADMIN_URL")?, meta()?, master_key()?);
            // Files applied unchanged were checked when they were applied.
            let applied = prov.applied_migrations(id).await?;
            let pending: Vec<(String, &str)> = files
                .iter()
                .filter(|f| {
                    !applied
                        .iter()
                        .any(|a| a.version == f.version && a.checksum == f.checksum())
                })
                .map(|f| (format!("{}_{}.sql", f.version, f.name), f.sql.as_str()))
                .collect();
            check_lint(&pending, &allow)?;
            let report = prov
                .migrate_user(id, &files)
                .await
                .context("migration stopped; the files before the failing one stay applied")?;
            for v in &report.applied {
                println!("applied {v}");
            }
            println!(
                "{} applied, {} already up to date (project {id})",
                report.applied.len(),
                report.unchanged
            );
            Ok(())
        }
        Command::Db(DbCommand::Status { project, dir }) => {
            let id = ProjectId::new(project).context("project id must be positive")?;
            let prov = Provisioner::new(pg_env("QALA_ADMIN_URL")?, meta()?, master_key()?);
            let applied = prov.applied_migrations(id).await?;
            let files = match dir {
                Some(d) => Some(user_migrations::load_dir(&d)?),
                None => None,
            };
            for a in &applied {
                let state = match &files {
                    Some(fs) => match fs.iter().find(|f| f.version == a.version) {
                        Some(f) if f.checksum() != a.checksum => "CHANGED",
                        Some(_) => "applied",
                        None => "applied (no file)",
                    },
                    None => "applied",
                };
                println!("{}\t{}\t{}\t{}", a.version, a.name, a.applied_at, state);
            }
            for f in files.iter().flatten() {
                if !applied.iter().any(|a| a.version == f.version) {
                    println!("{}\t{}\t-\tpending", f.version, f.name);
                }
            }
            Ok(())
        }
        Command::Storage(StorageCommand::Bucket {
            project,
            name,
            public,
            max_bytes,
        }) => {
            let id = ProjectId::new(project).context("project id must be positive")?;
            let sql = bucket_sql(&name, public, max_bytes)?;
            Provisioner::new(pg_env("QALA_ADMIN_URL")?, meta()?, master_key()?)
                .run_user_sql(id, &sql)
                .await
                .context("could not create bucket")?;
            println!("bucket {name} created (project {id})");
            Ok(())
        }
        Command::Keys(cmd) => keys(cmd).await,
        Command::Webhooks(cmd) => webhooks(cmd).await,
        Command::Auth(AuthCommand::MfaReset { project, user }) => {
            let id = ProjectId::new(project).context("project id must be positive")?;
            if meta()?.delete_totp(id, user).await? {
                println!("TOTP removed (project {id}, user {user})");
            } else {
                println!("user has no TOTP factor (project {id}, user {user})");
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

/// SQL that adds a bucket; the name is embedded in the text because it contains only safe
/// characters.
fn bucket_sql(name: &str, public: bool, max_bytes: Option<u64>) -> anyhow::Result<String> {
    let ok = (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && name.as_bytes()[0].is_ascii_alphanumeric();
    if !ok {
        bail!(
            "invalid bucket name {name:?}: lowercase letters, digits, . _ -; \
             starts with a letter/digit"
        );
    }
    let max = match max_bytes {
        Some(0) => bail!("--max-bytes cannot be zero"),
        Some(n) => i64::try_from(n)
            .context("--max-bytes is too large")?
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
                bail!("version must be positive");
            }
            // If the ring can be loaded, the new version must be greater: otherwise it would not
            // become active.
            if let Ok(keys) = master_key() {
                let active = keys.active().id();
                if id <= active {
                    bail!("version {id} must be greater than the active version {active}");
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
                    "version {} is not loaded: these secrets cannot be decrypted",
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
                "rewrapping stopped; an old key in the key file may be wrong \
                 (completed batches were kept, the command can be re-run)",
            )?;
            println!("{rewrapped} secrets rewrapped with version {active}");
            let usage = meta.master_key_usage().await?;
            print_usage(&keys, &usage);
            let missing = unloaded_versions(&keys, &usage);
            if !missing.is_empty() {
                bail!(
                    "some secrets are wrapped with versions not in the ring (version {}); \
                     add these versions to the key file and run again",
                    join_ids(&missing)
                );
            }
            let unused: Vec<i16> = keys
                .ids()
                .filter(|&id| id != active && !usage.iter().any(|&(v, _)| v == id))
                .collect();
            if !unused.is_empty() {
                println!(
                    "version {} is no longer used by any secret: it can be removed from the \
                     key file after all servers restart (keep a backup of it)",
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
            (true, _, _) => "active",
            (false, true, 0) => "loaded, unused",
            (false, true, _) => "loaded, awaiting rotation",
            (false, false, _) => "NOT LOADED",
        };
        println!("version {id}: {n} secrets ({state})");
    }
}

fn join_ids(ids: &[i16]) -> String {
    ids.iter()
        .map(i16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Versions used in meta but missing from the ring.
fn unloaded_versions(keys: &MasterKeys, usage: &[(i16, i64)]) -> Vec<i16> {
    usage
        .iter()
        .filter(|(id, _)| keys.get(*id).is_none())
        .map(|&(id, _)| id)
        .collect()
}

/// Checks the installation: environment variables, connections, migrations, the admin role's
/// privileges. Exits with a non-zero code on failure.
async fn doctor() -> anyhow::Result<()> {
    let mut r = qala_doctor::Report::default();
    let meta_opts = pg_env("QALA_META_URL").ok();
    let admin_opts = pg_env("QALA_ADMIN_URL").ok();
    r.check(
        meta_opts.is_some(),
        "QALA_META_URL",
        "e.g. postgres://qala_mgmt:...@localhost:5432/qala_meta",
    );
    r.check(
        admin_opts.is_some(),
        "QALA_ADMIN_URL",
        "e.g. postgres://qala_mgmt:...@localhost:5432/postgres",
    );
    let keys = master_key();
    r.check(
        keys.is_ok(),
        "master key (QALA_MASTER_KEY or QALA_MASTER_KEY_FILE)",
        keys.as_ref()
            .err()
            .map(|e| format!("{e:#}; to generate a key: qala master-key generate 1"))
            .unwrap_or_default(),
    );
    if let Some(path) = key_file_path()
        && key_file_too_open(&path)
    {
        r.note("other users can read the key file: chmod 600 is recommended");
    }

    if let Some(opts) = meta_opts {
        match PgConnection::connect_with(&opts).await {
            Ok(mut c) => {
                r.check(true, "connected to the meta database", "");
                let migrated = sqlx::query("SELECT cors_origins FROM projects LIMIT 1")
                    .execute(&mut c)
                    .await
                    .is_ok();
                r.check(migrated, "meta migrations applied", "qala migrate");
                if let (true, Ok(keys)) = (migrated, &keys) {
                    let usage = MetaDb::connect_lazy(opts.clone(), 1)
                        .master_key_usage()
                        .await?;
                    let missing = unloaded_versions(keys, &usage);
                    r.check(
                        missing.is_empty(),
                        "master keys for all secrets are loaded",
                        format!(
                            "missing version {}: add it back to the key file",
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
                        r.note(format!(
                            "{pending} secrets on an old master key version: qala master-key rotate"
                        ));
                    }
                }
            }
            Err(e) => r.check(false, "connected to the meta database", e.to_string()),
        }
    }

    if let Some(opts) = admin_opts {
        qala_doctor::admin_connection(&opts, &mut r).await;
    }
    qala_doctor::settings(|name| std::env::var(name).ok(), &mut r);

    let production = is_production();
    for p in production_problems() {
        r.check(false, "QALA_ENV=production", &p);
    }
    for w in production_warnings() {
        r.note(w);
    }
    let origins = std::env::var("QALA_CORS_ORIGINS");
    match (&origins, production) {
        (Ok(csv), _) => r.check(
            qala_server::parse_origins(csv).is_ok(),
            "QALA_CORS_ORIGINS format",
            "https://app.example.com,... (no path, no *, no trailing /)",
        ),
        (Err(_), true) => r.check(
            false,
            "QALA_CORS_ORIGINS",
            "required when QALA_ENV=production",
        ),
        (Err(_), false) => r.note(
            "QALA_CORS_ORIGINS not set: open to browser calls from any origin (development only)",
        ),
    }

    print!("{}", r.render());
    if r.failed() > 0 {
        bail!("{} checks failed", r.failed());
    }
    println!("all good");
    Ok(())
}

/// Gauges for `/metrics` beyond the HTTP counters. The job queue is counted every 15 s by a
/// background task, so a scrape never touches the database.
fn add_runtime_gauges(meta: &MetaDb, registry: &Arc<PoolRegistry>, budget: &Budget, total: u32) {
    use qala_server::metrics::add_gauge;
    use std::sync::atomic::{AtomicI64, Ordering};

    let pools = registry.clone();
    add_gauge(
        "qala_tenant_pools",
        "Project pools open on this node.",
        move || i64::try_from(pools.len()).unwrap_or(i64::MAX),
    );
    let free = budget.clone();
    add_gauge(
        "qala_db_budget_available",
        "Free permits in the global connection budget.",
        move || i64::try_from(free.available()).unwrap_or(i64::MAX),
    );
    add_gauge(
        "qala_db_budget_total",
        "Size of the global connection budget.",
        move || i64::from(total),
    );
    let waiting = Arc::new(AtomicI64::new(0));
    let dead = Arc::new(AtomicI64::new(0));
    let (w, d) = (waiting.clone(), dead.clone());
    add_gauge(
        "qala_jobs_pending",
        "Jobs waiting or running (counted every 15 s).",
        move || w.load(Ordering::Relaxed),
    );
    add_gauge(
        "qala_jobs_dead",
        "Jobs in the dead-letter queue (counted every 15 s).",
        move || d.load(Ordering::Relaxed),
    );
    let meta = meta.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tick.tick().await;
            match meta.op_counts().await {
                Ok((w, d)) => {
                    waiting.store(w, Ordering::Relaxed);
                    dead.store(d, Ordering::Relaxed);
                }
                Err(e) => tracing::debug!(error = %e, "could not count jobs for metrics"),
            }
        }
    });
}
/// Batch write interval for API key `last_used_at`.
const KEY_USAGE_FLUSH: Duration = Duration::from_secs(5);
/// Node heartbeat interval (several times within `qala_db::cluster::ALIVE_SECS`).
const NODE_HEARTBEAT: Duration = Duration::from_secs(10);
/// Interval for sweeping pending events in projects that have webhooks.
const EVENT_SWEEP: Duration = Duration::from_secs(5);

/// `QALA_PUBLIC_URL`: the server's externally visible root; the OAuth callback URL is built
/// from it. If not set, the OAuth endpoints return 404.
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
        bail!("QALA_PUBLIC_URL must be https (QALA_WEBHOOK_ALLOW_PRIVATE=1 for local testing)");
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) || rest.contains(char::is_whitespace)
    {
        bail!("QALA_PUBLIC_URL is only the root (e.g. https://api.example.com), without a path");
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
        bail!("at least one and at most 32 events");
    }
    if let Some(bad) = events.iter().find(|e| !qala_webhooks::known_event(e)) {
        bail!(
            "unknown event {bad:?}; valid: {}, app.<name> or *",
            qala_webhooks::EVENTS.join(", ")
        );
    }
    Ok(events)
}

async fn webhooks(cmd: WebhooksCommand) -> anyhow::Result<()> {
    let pid = |p: i64| ProjectId::new(p).context("project id must be positive");
    let meta = meta()?;
    match cmd {
        WebhooksCommand::Create {
            project,
            url,
            events,
        } => {
            let project = pid(project)?;
            qala_webhooks::validate_url(&url, webhook_allow_private())
                .with_context(|| format!("{url} was not accepted"))?;
            let events = parse_events(&events)?;
            let secret = qala_webhooks::WebhookSecret::generate()?;
            let sealed = qala_db::envelope::seal_project_secret(
                &*master_key()?,
                project,
                qala_db::SecretPurpose::WebhookSecret,
                secret.as_bytes(),
            )?;
            let id = meta.create_webhook(project, &url, &events, &sealed).await?;
            println!("webhook {id} added ({})", events.join(","));
            println!("signing secret (shown only now): {}", secret.reveal());
        }
        WebhooksCommand::List { project } => {
            for w in meta.list_webhooks(pid(project)?).await? {
                let state = match w.disabled_at {
                    Some(_) => format!("suspended ({} consecutive failures)", w.failures),
                    None if w.failures > 0 => {
                        format!("enabled ({} consecutive failures)", w.failures)
                    }
                    None => "enabled".into(),
                };
                println!("{}  {}  [{}]  {state}", w.id, w.url, w.events.join(","));
            }
        }
        WebhooksCommand::Delete { project, id } => {
            if !meta.delete_webhook(pid(project)?, id).await? {
                bail!("webhook {id} not found in this project");
            }
            println!("webhook {id} deleted");
        }
        WebhooksCommand::Enable { project, id } => {
            if !meta.enable_webhook(pid(project)?, id).await? {
                bail!("webhook {id} not found in this project");
            }
            println!("webhook {id} enabled");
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
                    "{}  {}  {}  attempts {}  {last}",
                    d.id, d.event, d.status, d.attempts
                );
            }
        }
        WebhooksCommand::Replay { project, delivery } => {
            if !meta
                .replay_webhook_delivery(pid(project)?, &delivery)
                .await?
            {
                bail!("delivery {delivery} not found in this project");
            }
            println!("delivery {delivery} queued again");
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
                bail!("webhook {id} not found in this project or suspended");
            }
            println!("webhook.test queued; follow it with `qala webhooks deliveries {project}`");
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
            let id = ProjectId::new(project).context("project id must be positive")?;
            let kind = if secret {
                KeyKind::Secret
            } else {
                KeyKind::Publishable
            };
            let ttl = expires_days.map(|d| Duration::from_secs(u64::from(d) * 86_400));
            let (key_id, key) = apikey::create(&meta, id, kind, ttl)
                .await
                .context("could not write the key (does the project exist?)")?;
            eprintln!("id: {key_id}");
            if secret {
                eprintln!("secret key: keep it on the server only, never in a client or a repo");
            }
            println!("{}", key.expose_secret());
        }
        KeysCommand::List { project } => {
            let id = ProjectId::new(project).context("project id must be positive")?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            println!(
                "{:<36}  kind  status     created           last used         expires",
                "id"
            );
            for k in apikey::list(&meta, id).await? {
                let state = match (k.revoked_at, k.expires_at) {
                    (Some(_), _) => "revoked",
                    (None, Some(e)) if e <= now => "expired",
                    _ => "valid",
                };
                println!(
                    "{:<36}  {:<4}  {:<9}  {:<16}  {:<16}  {}",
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
                bail!("key not found, revoked or expired");
            };
            eprintln!(
                "new id: {key_id}; the old key stays valid for {} more hours",
                overlap.min(apikey::MAX_ROTATION_OVERLAP).as_secs() / 3600
            );
            println!("{}", new.expose_secret());
        }
        KeysCommand::Revoke { key, id } => {
            let done = match (key, id) {
                (Some(k), _) => apikey::revoke(&meta, &SecretString::from(k)).await?,
                (None, Some(id)) => meta.revoke_api_key_id(id).await?,
                (None, None) => unreachable!("clap requires at least one"),
            };
            if !done {
                bail!("key not found or already revoked");
            }
            println!("key revoked");
        }
    }
    Ok(())
}

async fn usage(project: i64, days: u16) -> anyhow::Result<()> {
    let id = ProjectId::new(project).context("project id must be positive")?;
    let rows = meta()?.usage(id, i32::from(days)).await?;
    if rows.is_empty() {
        println!("no records in the last {days} days");
        return Ok(());
    }
    println!(
        "{:<10}  {:>12}  {:>12}  {:>12}",
        "day", "rest", "auth", "429"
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

/// Unix seconds → `YYYY-MM-DD HH:MM` (UTC).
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

/// `qala secrets scan`: keys are printed masked; their values never reach the output.
fn secrets_scan(dir: &std::path::Path) -> anyhow::Result<()> {
    use qala_auth::apikey::{KeyKind, find_keys};
    const SKIP: &[&str] = &[".git", "target", "node_modules"];
    const MAX_FILE: u64 = 4 * 1024 * 1024;
    let (mut files, mut secret, mut public) = (0usize, 0usize, 0usize);
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries =
            std::fs::read_dir(&d).with_context(|| format!("could not read {}", d.display()))?;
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
                        "SECRET"
                    }
                    KeyKind::Publishable => {
                        public += 1;
                        "pk"
                    }
                };
                println!(
                    "{}:{line}: {label} key, project {} (qala_{}_…)",
                    path.display(),
                    found.project,
                    found.kind.as_str()
                );
            }
        }
    }
    eprintln!("{files} files scanned: {secret} secret, {public} publishable keys");
    if secret > 0 {
        bail!("secret key found: revoke it (`qala keys revoke`) and remove it from the file");
    }
    Ok(())
}

/// Where Storage files are kept: `QALA_STORAGE_DIR` (local disk, single node) or an
/// S3-compatible bucket (`QALA_S3_*`, any number of nodes). Neither: `None`.
fn blobs_config() -> anyhow::Result<Option<qala_storage::Blobs>> {
    blobs_from_env(
        "QALA_STORAGE_DIR",
        "QALA_S3_",
        "QALA_STORAGE_TMP",
        "qala-storage",
    )
}

/// Backup target: `QALA_BACKUP_DIR` or `QALA_BACKUP_S3_*` (same keys as Storage's `QALA_S3_*`).
fn backup_target() -> anyhow::Result<qala_storage::Blobs> {
    blobs_from_env("QALA_BACKUP_DIR", "QALA_BACKUP_S3_", "QALA_BACKUP_TMP", "qala-backup")?
        .context("set QALA_BACKUP_DIR or QALA_BACKUP_S3_ENDPOINT (+ BUCKET, ACCESS_KEY_ID, SECRET_ACCESS_KEY) for archives")
}

/// A disk directory (`dir_var`) or an S3 bucket (`{s3}ENDPOINT`, `{s3}BUCKET`...).
fn blobs_from_env(
    dir_var: &str,
    s3: &str,
    tmp_var: &str,
    tmp_name: &str,
) -> anyhow::Result<Option<qala_storage::Blobs>> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let dir = env(dir_var);
    let endpoint_var = format!("{s3}ENDPOINT");
    let Some(endpoint) = env(&endpoint_var) else {
        return Ok(dir.map(|d| qala_storage::Blobs::Disk(d.into())));
    };
    if dir.is_some() {
        bail!("{dir_var} and {endpoint_var} cannot both be set; pick one");
    }
    let need = |k: &str| {
        let k = format!("{s3}{k}");
        env(&k).with_context(|| format!("{k} must be set with {endpoint_var}"))
    };
    let path_style = match env(&format!("{s3}PATH_STYLE")).as_deref() {
        None | Some("true" | "1") => true,
        Some("false" | "0") => false,
        Some(_) => bail!("{s3}PATH_STYLE must be true or false"),
    };
    let cfg = qala_storage::S3Config {
        endpoint,
        region: env(&format!("{s3}REGION")).unwrap_or_else(|| "us-east-1".into()),
        bucket: need("BUCKET")?,
        prefix: env(&format!("{s3}PREFIX")).unwrap_or_default(),
        credentials: qala_storage::Credentials {
            access_key_id: need("ACCESS_KEY_ID")?,
            secret_access_key: need("SECRET_ACCESS_KEY")?,
        },
        path_style,
    };
    let spool = env(tmp_var).map_or_else(|| std::env::temp_dir().join(tmp_name), PathBuf::from);
    Ok(Some(
        qala_storage::Blobs::s3(cfg, spool).context("invalid S3 settings")?,
    ))
}

/// If storage is configured (`blobs_config`), the Storage endpoints are enabled.
fn storage_config() -> anyhow::Result<Option<qala_server::Storage>> {
    let Some(blobs) = blobs_config()? else {
        tracing::info!(
            "neither QALA_STORAGE_DIR nor QALA_S3_ENDPOINT set: Storage endpoints disabled"
        );
        return Ok(None);
    };
    tracing::info!(storage = %blobs.describe(), "Storage enabled");
    let max = match std::env::var("QALA_STORAGE_MAX_BYTES") {
        Ok(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .context("QALA_STORAGE_MAX_BYTES must be a positive number")?,
        Err(_) => qala_server::DEFAULT_STORAGE_MAX_BYTES,
    };
    let storage = qala_server::Storage::with_blobs(blobs, max);
    Ok(Some(match scanner()? {
        Some(s) => {
            tracing::info!(scanner = s.name(), "uploads are virus scanned");
            storage.with_scanner(s)
        }
        None => storage,
    }))
}

/// `QALA_CLAMAV=host:port` → ClamAV (`clamd`); `QALA_SCAN=eicar` → a local scanner that only
/// recognizes the EICAR test string (development). Without either, no scanning.
fn scanner() -> anyhow::Result<Option<Arc<dyn qala_server::scan::VirusScanner>>> {
    if let Ok(addr) = std::env::var("QALA_CLAMAV") {
        let secs = match std::env::var("QALA_CLAMAV_TIMEOUT_SECS") {
            Ok(v) => v
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .context("QALA_CLAMAV_TIMEOUT_SECS must be a positive number")?,
            Err(_) => 30,
        };
        return Ok(Some(Arc::new(qala_server::scan::Clamd::new(
            addr,
            Duration::from_secs(secs),
        ))));
    }
    match std::env::var("QALA_SCAN").as_deref() {
        Ok("eicar") => Ok(Some(Arc::new(qala_server::scan::Eicar))),
        Ok(other) => bail!("QALA_SCAN: unknown scanner {other:?} (only eicar)"),
        Err(_) => Ok(None),
    }
}

async fn serve(listen: SocketAddr) -> anyhow::Result<()> {
    let problems = production_problems();
    if !problems.is_empty() {
        bail!(
            "QALA_ENV=production check:\n  - {}",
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
    // Project databases are on the same cluster as meta.
    // shortcut: only host / port / sslmode carry over; TLS settings such as sslrootcert do not
    // reach the project pools; derive them from the meta options for setups that need
    // verify-full with a custom CA.
    let limits = qala_settings::PoolSettings::from_env()?;
    let budget = Budget::new(limits.budget as usize);
    let registry = Arc::new(PoolRegistry::new(
        meta.clone(),
        master.clone(),
        budget.clone(),
        RegistryConfig {
            host: meta_opts.get_host().to_owned(),
            port: meta_opts.get_port(),
            ssl_mode: meta_opts.get_ssl_mode(),
            max_connections_per_pool: limits.connections_per_pool,
            max_pools: limits.max_pools(),
            idle_after: Duration::from_secs(5 * 60),
        },
    ));
    let hashes = std::thread::available_parallelism().map_or(2, |n| n.get());
    let rps = match std::env::var("QALA_PROJECT_RPS") {
        Ok(v) => v
            .parse::<u32>()
            .context("QALA_PROJECT_RPS must be a number (0: no limit)")?,
        Err(_) => qala_auth::DEFAULT_PROJECT_RPS,
    };
    let auth = Arc::new(
        Auth::new(meta.clone(), master.clone(), registry.clone(), hashes)?
            .with_project_rate(rps, rps.saturating_mul(2))
            // Sign-in / second-factor attempt counters live in meta: all nodes see the same
            // limit.
            .with_shared_limits(true),
    );

    // API key usage times and project usage counters are collected in memory and written in
    // batches every few seconds.
    {
        let auth = auth.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(KEY_USAGE_FLUSH);
            loop {
                tick.tick().await;
                if let Err(e) = auth.flush_key_usage().await {
                    tracing::warn!(error = %e, "could not write key usage times");
                }
                if let Err(e) = auth.flush_usage().await {
                    tracing::warn!(error = %e, "could not write usage counters");
                }
            }
        });
    }

    // Multi-node: cache invalidation channel and node heartbeat (docs/cluster.md).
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

    // Outbox worker: runs in this process if the admin role (`QALA_ADMIN_URL`) is set.
    let (stop_jobs, jobs_stopped) = tokio::sync::watch::channel(false);
    let jobs = match std::env::var("QALA_ADMIN_URL") {
        Ok(_) => {
            let prov = Provisioner::new(pg_env("QALA_ADMIN_URL")?, meta.clone(), master);
            let worker = Worker::new(meta.clone(), prov).with_registry(registry.clone());
            Some(tokio::spawn(worker.run(jobs_stopped)))
        }
        Err(_) => {
            tracing::warn!(
                "QALA_ADMIN_URL not set: this process does not run background jobs \
                 (provisioning, deletion)"
            );
            None
        }
    };

    // Webhook delivery worker: runs in every process (deliveries are shared with `SKIP LOCKED`).
    let hooks = tokio::spawn(
        qala_webhooks::Dispatcher::new(
            meta.clone(),
            master_for_hooks,
            qala_webhooks::Client::new(webhook_allow_private()),
        )
        .run(stop_jobs.subscribe()),
    );

    // Event relay: in projects with webhooks, queues what is left in `qala.events` (if the relay
    // right after the write failed, or the event came from the owner's own trigger).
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
                        tracing::warn!(error = %e, "could not read projects with webhooks");
                        continue;
                    }
                };
                for p in projects {
                    auth.relay_events_now(p).await;
                }
            }
        });
    }

    // Kept for the /metrics gauges; the cleanup task below takes the originals.
    let (gauge_meta, gauge_registry) = (meta.clone(), registry.clone());
    // Idle pools are closed; otherwise new projects would wait once the ceiling is reached.
    // Expired refresh tokens are also deleted (including those of users who never come back).
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let closed = registry.evict_idle().await;
            if closed > 0 {
                tracing::debug!(closed, "closed idle project pools");
            }
            // Projects deleted / moved to the recycle bin by another process.
            match registry.evict_inactive().await {
                Ok(0) => {}
                Ok(n) => tracing::info!(closed = n, "closed pools of inactive projects"),
                Err(e) => tracing::warn!(error = %e, "could not read project statuses"),
            }
            if let Err(e) = meta.delete_expired_refresh_tokens(10_000).await {
                tracing::warn!(error = %e, "could not delete expired refresh tokens");
            }
            if let Err(e) = meta.delete_expired_idempotency(10_000).await {
                tracing::warn!(error = %e, "could not delete old idempotency records");
            }
            if let Err(e) = meta.delete_old_webhook_deliveries(10_000).await {
                tracing::warn!(error = %e, "could not delete old webhook deliveries");
            }
            if let Err(e) = meta.delete_expired_rate_counters(10_000).await {
                tracing::warn!(error = %e, "could not delete expired attempt counters");
            }
            if let Err(e) = meta.delete_expired_mfa_challenges(10_000).await {
                tracing::warn!(error = %e, "could not delete expired second-factor challenges");
            }
            if let Err(e) = meta.delete_expired_oauth().await {
                tracing::warn!(error = %e, "could not delete expired OAuth states");
            }
        }
    });

    let origins = cors_origins()?;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("could not listen on {listen}"))?;
    tracing::info!(%listen, "qala listening");
    let mut router = qala_server::router_with(auth.clone(), origins, storage_config()?);
    if let Ok(addr) = std::env::var("QALA_SMTP_RELAY") {
        let sender =
            std::env::var("QALA_SMTP_FROM").context("set QALA_SMTP_FROM with QALA_SMTP_RELAY")?;
        let relay =
            qala_server::EmailRelay::new(addr.parse().context("invalid QALA_SMTP_RELAY")?, sender)
                .map_err(anyhow::Error::msg)?;
        router = qala_server::with_email(router, relay);
    }
    if let Some(url) = public_url()? {
        tracing::info!(%url, "OAuth sign-in enabled");
        router = qala_server::with_oauth(
            router,
            qala_server::OAuthWeb::new(
                url,
                qala_webhooks::Client::new(webhook_allow_private()),
                master_for_oauth,
            ),
        );
    }
    if let Ok(list) = std::env::var("QALA_TRUSTED_PROXIES") {
        qala_server::proxy::set_trusted_proxies(&list)
            .map_err(|e| anyhow::anyhow!("QALA_TRUSTED_PROXIES: {e}"))?;
    }
    match std::env::var("QALA_METRICS_TOKEN") {
        Ok(token) if token.len() >= 16 => {
            tracing::info!("GET /metrics enabled");
            add_runtime_gauges(&gauge_meta, &gauge_registry, &budget, limits.budget);
            router = qala_server::metrics::with_metrics(router, token);
        }
        Ok(_) => bail!("QALA_METRICS_TOKEN must be at least 16 characters"),
        Err(_) => {}
    }
    qala_server::serve_router(listener, router, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    // Do not lose the counters still in memory on shutdown.
    if let Err(e) = auth.flush_usage().await {
        tracing::warn!(error = %e, "could not write usage counters");
    }
    if let Err(e) = auth.flush_key_usage().await {
        tracing::warn!(error = %e, "could not write key usage times");
    }
    let _ = stop_jobs.send(true);
    // The heartbeat loop deletes the node record.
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

/// Problems that keep the server from starting when `QALA_ENV=production` (empty in
/// development). The CORS list is checked in `cors_origins`. HTTPS terminates at the proxy in
/// front (Caddy); there is no SMTP yet.
fn production_problems() -> Vec<String> {
    if !is_production() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for name in ["QALA_META_URL", "QALA_ADMIN_URL"] {
        if let Ok(opts) = pg_env(name)
            && let Some(p) = qala_doctor::tls_problem(&opts)
        {
            out.push(format!("{name}: {p}"));
        }
    }
    if std::env::var("QALA_SCAN").is_ok_and(|v| v == "eicar") {
        out.push(
            "QALA_SCAN=eicar: only recognizes the test string and gives no real protection; \
             use QALA_CLAMAV=host:port"
                .into(),
        );
    }
    if webhook_allow_private() {
        out.push(
            "QALA_WEBHOOK_ALLOW_PRIVATE: webhooks can be sent to the local network (SSRF); \
             for development only"
                .into(),
        );
    }
    out
}

/// Settings that do not block production but are not recommended.
fn production_warnings() -> Vec<&'static str> {
    let mut out = Vec::new();
    if is_production() && std::env::var("QALA_MASTER_KEY").is_ok() {
        out.push(
            "master key in an environment variable (QALA_MASTER_KEY): the process environment \
             can leak into dumps and error reports; QALA_MASTER_KEY_FILE (mode 0600) is \
             recommended",
        );
    }
    out
}

/// Without `QALA_CORS_ORIGINS`, open to every origin (development); required when
/// `QALA_ENV=production`.
fn cors_origins() -> anyhow::Result<Option<Vec<qala_server::HeaderValue>>> {
    match std::env::var("QALA_CORS_ORIGINS") {
        Ok(csv) => Ok(Some(
            qala_server::parse_origins(&csv).map_err(anyhow::Error::msg)?,
        )),
        Err(_) if is_production() => {
            anyhow::bail!("QALA_CORS_ORIGINS is required when QALA_ENV=production")
        }
        Err(_) => {
            tracing::warn!("QALA_CORS_ORIGINS not set: open to browser calls from any origin");
            Ok(None)
        }
    }
}

/// Without `origins`, the list is cleared.
async fn cors(id: i64, origins: Option<String>) -> anyhow::Result<()> {
    let id = ProjectId::new(id).context("project id must be positive")?;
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
        bail!("project {id} not found");
    }
    println!("project {id} CORS list updated");
    Ok(())
}

async fn project(cmd: ProjectCommand) -> anyhow::Result<()> {
    let meta = meta()?;
    let id = match cmd {
        ProjectCommand::Create { slug } => meta
            .create_project(&slug)
            .await
            .context("could not create the project record (the slug may be invalid or taken)")?,
        ProjectCommand::Provision { id } => {
            let id = ProjectId::new(id).context("project id must be positive")?;
            meta.enqueue_op(OpKind::Provision, id).await?;
            id
        }
        ProjectCommand::Cors { .. } => unreachable!("handled separately in main"),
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
                    .map(|s| format!("  (deleted permanently in {})", human_secs(s)))
                    .unwrap_or_default();
                println!("{:>6}  {:<40}  {}{note}", p.id, p.slug, p.status);
            }
            return Ok(());
        }
        ProjectCommand::Delete { id, days, now } => {
            let id = ProjectId::new(id).context("project id must be positive")?;
            if now {
                if !meta.delete_project_now(id).await? {
                    bail!("project {id} not found or already being deleted");
                }
                if let Some(blobs) = blobs_config()? {
                    remove_project_files(&blobs, id).await;
                }
                id
            } else {
                let retention = Duration::from_secs(u64::from(days) * 24 * 3600);
                if !meta.soft_delete_project(id, retention).await? {
                    bail!("project {id} not found or not active");
                }
                println!(
                    "project {id} is in the recycle bin; deleted permanently in {days} days \
                     (restore it with `qala project restore {id}`)"
                );
                return Ok(());
            }
        }
        ProjectCommand::Restore { id } => {
            let id = ProjectId::new(id).context("project id must be positive")?;
            if !meta.restore_project(id).await? {
                bail!("project {id} is not in the recycle bin");
            }
            println!("project {id} restored");
            return Ok(());
        }
        ProjectCommand::PasswordPolicy {
            id,
            version,
            signup,
            min_chars,
            panel,
        } => {
            let id = ProjectId::new(id).context("project id must be positive")?;
            let mut policy = meta.password_policy(id).await?;
            if signup.is_some() || min_chars.is_some() || panel.is_some() {
                policy.version = version.context("provide --version")?;
                if let Some(v) = signup {
                    policy.signup = v == "on";
                }
                if let Some(v) = min_chars {
                    policy.min_chars = v;
                }
                if let Some(v) = panel {
                    policy.editable = v == "on";
                }
                if !meta.set_password_policy(id, policy).await? {
                    bail!("project is inactive or policy has changed, read the current version");
                }
                policy = meta.password_policy(id).await?;
            }
            println!(
                "version={} signup={} min_chars={} panel={}",
                policy.version, policy.signup, policy.min_chars, policy.editable
            );
            return Ok(());
        }
        ProjectCommand::McpWrites { id, state } => {
            let id = ProjectId::new(id).context("project id must be positive")?;
            let on = state == "on";
            if !meta.set_project_mcp_writes(id, on).await? {
                bail!("project {id} not found");
            }
            println!(
                "project {id}: MCP write tools {}",
                if on { "on" } else { "off" }
            );
            return Ok(());
        }
        ProjectCommand::Vector { id } => {
            let id = ProjectId::new(id).context("project id must be positive")?;
            provisioner(&meta)?.enable_vector(id).await?;
            println!("project {id}: vector extension enabled");
            return Ok(());
        }
        ProjectCommand::Passkeys {
            id,
            rp_id,
            origins,
            off,
        } => {
            let id = ProjectId::new(id).context("project id must be positive")?;
            let cfg = match (off, rp_id) {
                (false, Some(rp)) => {
                    let rp = qala_webauthn::RelyingParty::new(&rp, &rp, origins)
                        .map_err(|e| anyhow::anyhow!("invalid settings: {e}"))?;
                    Some((rp.id, rp.origins))
                }
                _ => None,
            };
            let set = cfg.as_ref().map(|(r, o)| (r.as_str(), o.as_slice()));
            if !meta.set_project_webauthn(id, set).await? {
                bail!("project {id} not found");
            }
            match cfg {
                Some((rp, o)) => {
                    println!("project {id}: passkey enabled (rp {rp}, {})", o.join(", "))
                }
                None => println!("project {id}: passkey disabled"),
            }
            return Ok(());
        }
        ProjectCommand::Upgrade { id } => {
            let id = ProjectId::new(id).context("project id must be positive")?;
            provisioner(&meta)?
                .upgrade(id)
                .await
                .with_context(|| format!("could not upgrade project {id}"))?;
            println!("project {id} is up to date");
            return Ok(());
        }
    };
    let worker = Worker::new(meta.clone(), provisioner(&meta)?);
    let outcomes = worker.drain_project(id).await?;
    for o in &outcomes {
        match o {
            Outcome::Done(op) | Outcome::Obsolete(op) => println!("project {id}: {} done", op.kind),
            Outcome::Retry { op, error } | Outcome::Dead { op, error } => bail!(
                "project {id}: {} failed: {error}\nThe job is queued; the server's worker will \
                 retry it (`qala jobs list`, `qala jobs run`)",
                op.kind
            ),
            Outcome::Lost(op) => {
                println!("project {id}: {} is running in another worker", op.kind)
            }
        }
    }
    if outcomes.is_empty() {
        println!(
            "project {id}: no jobs to run (one may be waiting in the queue: `qala jobs list`)"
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
    let src = ProjectId::new(from).context("project id must be positive")?;
    let prov = provisioner(meta)?;
    prov.user_sql_history(src)
        .await
        .with_context(|| format!("could not read source project {src}"))?;
    let seed = match seed {
        Some(s) => s,
        None => qala_tenant::BranchOptions::random_seed()?,
    };
    let opts = qala_tenant::BranchOptions { anonymize, seed };
    let dst = new_project(meta, slug).await?;
    let copied = prov.branch_into(src, dst, &opts).await.with_context(|| {
        format!(
            "copy stopped halfway; project {dst} is incomplete, delete it with \
             `qala project delete {dst} --now` and try again"
        )
    })?;
    let mut copied = copied;
    match blobs_config()? {
        Some(blobs) if !anonymize => {
            let o = prov
                .branch_objects(src, dst, &blobs)
                .await
                .with_context(|| {
                    format!(
                        "Storage files could not be copied; project {dst} has the data but no \
                         files, delete it with `qala project delete {dst} --now` and try again"
                    )
                })?;
            for m in &o.missing {
                eprintln!("warning: object {m} has no file in storage; its record was not copied");
            }
            copied.push(qala_tenant::CopiedTable {
                table: "storage.objects (+ files)".into(),
                rows: o.rows,
                masked: vec![],
            });
        }
        Some(_) => eprintln!("note: Storage files are not copied into an anonymized copy"),
        None => {}
    }
    for t in &copied {
        let masked = if t.masked.is_empty() {
            String::new()
        } else {
            format!("  masked: {}", t.masked.join(", "))
        };
        println!("{:<40} {:>10} rows{masked}", t.table, t.rows);
    }
    println!(
        "project {src} → project {dst} ({slug}){}",
        if anonymize { ", anonymized" } else { "" }
    );
    Ok(())
}

/// Deletes every stored file of a project (after the project is deleted or abandoned).
async fn remove_project_files(blobs: &qala_storage::Blobs, project: ProjectId) {
    match blobs.list(&project.get().to_string()).await {
        Ok(files) => {
            for f in files {
                if let Err(e) = blobs.delete(&f.key).await {
                    tracing::warn!(key = %f.key, error = %e, "could not delete a file");
                }
            }
        }
        Err(e) => tracing::warn!(%project, error = %e, "could not list the project's files"),
    }
}

/// Creates a project record and finishes its provisioning in this process.
async fn new_project(meta: &MetaDb, slug: &str) -> anyhow::Result<ProjectId> {
    let id = meta
        .create_project(slug)
        .await
        .context("could not create the project record (the slug may be invalid or taken)")?;
    let worker = Worker::new(meta.clone(), provisioner(meta)?);
    for o in worker.drain_project(id).await? {
        if let Outcome::Retry { op, error } | Outcome::Dead { op, error } = o {
            bail!("project {id}: {} failed: {error}", op.kind);
        }
    }
    Ok(id)
}

fn print_tables(m: &qala_tenant::backup::Manifest) {
    for t in &m.tables {
        println!("{:<40} {:>10} rows", t.table, t.rows);
    }
}

/// `qala backup keygen`: needs no database.
fn backup_keygen(out: &std::path::Path) -> anyhow::Result<()> {
    let id = qala_archive::Identity::generate();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts
        .open(out)
        .with_context(|| format!("could not create {}", out.display()))?;
    std::io::Write::write_all(
        &mut f,
        format!(
            "# qala backup identity; restores archives made for this public key\n\
                 # public key: {}\n{}\n",
            id.recipient(),
            *id.secret()
        )
        .as_bytes(),
    )?;
    println!("{}", id.recipient());
    eprintln!(
        "identity written to {}; set QALA_BACKUP_RECIPIENTS={} where backups run and \
             keep the identity file somewhere else",
        out.display(),
        id.recipient()
    );
    Ok(())
}

async fn backup(cmd: BackupCommand) -> anyhow::Result<()> {
    if let BackupCommand::Keygen { out } = &cmd {
        return backup_keygen(out);
    }
    let meta = meta()?;
    let prov = provisioner(&meta)?;
    let storage = blobs_config()?;
    match cmd {
        BackupCommand::Create { id, out, verify } => {
            let id = ProjectId::new(id).context("project id must be positive")?;
            let r = prov
                .backup(id, &out, storage.as_ref(), verify)
                .await
                .with_context(|| format!("could not back up project {id}"))?;
            print_tables(&r.manifest);
            for m in &r.missing_files {
                eprintln!("warning: object {m} is recorded but its file is missing from storage");
            }
            println!(
                "project {id} → {} ({} bytes, {} files, {:.1} s; snapshot {})",
                out.display(),
                r.bytes,
                r.manifest.files,
                r.elapsed.as_secs_f64(),
                r.manifest.snapshot_at
            );
        }
        BackupCommand::Restore {
            source,
            as_project,
            identity,
        } => {
            let (dir, scratch) = backup_source(&source, identity).await?;
            let res = restore_into(&meta, &prov, &dir, &as_project, storage.as_ref()).await;
            if scratch {
                let _ = std::fs::remove_dir_all(&dir);
            }
            res?;
        }
        BackupCommand::Run {
            ids,
            all,
            keep,
            every,
            verify,
            recipients,
            unencrypted,
        } => {
            let target = backup_target()?;
            let mut list = std::env::var("QALA_BACKUP_RECIPIENTS").unwrap_or_default();
            for r in recipients {
                list.push(',');
                list.push_str(&r);
            }
            let recipients =
                qala_archive::age::parse_recipients(&list).context("invalid backup recipient")?;
            if recipients.is_empty() && !unencrypted {
                bail!(
                    "no backup recipients: set QALA_BACKUP_RECIPIENTS (see `qala backup keygen`) \
                     or pass --unencrypted"
                );
            }
            if all == !ids.is_empty() {
                bail!("give project ids or --all");
            }
            let round = Round {
                meta: &meta,
                prov: &prov,
                storage: storage.as_ref(),
                target: &target,
                recipients: &recipients,
                ids: &ids,
                keep,
                verify,
            };
            match every {
                None => {
                    let failed = round.run().await?;
                    if failed > 0 {
                        bail!("{failed} project backup(s) failed");
                    }
                }
                Some(every) => {
                    let every = parse_interval(&every)?;
                    tracing::info!(every_secs = every.as_secs(), target = %target.describe(),
                        "backup scheduler started");
                    let mut tick = tokio::time::interval(every);
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tokio::select! {
                            _ = tick.tick() => {}
                            _ = tokio::signal::ctrl_c() => break,
                        }
                        match round.run().await {
                            Ok(0) => {}
                            Ok(n) => tracing::warn!(failed = n, "backup round had failures"),
                            Err(e) => {
                                tracing::error!(error = %format!("{e:#}"), "backup round failed")
                            }
                        }
                    }
                }
            }
        }
        BackupCommand::Keygen { .. } => unreachable!("handled above"),
        BackupCommand::List { id } => {
            let target = backup_target()?;
            let prefix = match id {
                Some(id) => qala_tenant::archive::prefix(
                    ProjectId::new(id).context("project id must be positive")?,
                ),
                None => "backups".to_owned(),
            };
            let mut all = target.list(&prefix).await?;
            all.sort_by(|a, b| a.key.cmp(&b.key));
            for l in all {
                println!("{:>14}  {}", l.size, l.key);
            }
        }
        BackupCommand::Drill { id, keep } => {
            let src = ProjectId::new(id).context("project id must be positive")?;
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!("qala-drill-{src}-{stamp}"));
            let res = drill(&meta, &prov, src, &dir, stamp, keep, storage.as_ref()).await;
            let _ = std::fs::remove_dir_all(&dir);
            let report = res?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}

async fn restore_into(
    meta: &MetaDb,
    prov: &Provisioner,
    dir: &std::path::Path,
    as_project: &str,
    storage: Option<&qala_storage::Blobs>,
) -> anyhow::Result<()> {
    qala_tenant::backup::read_manifest(dir).await?;
    let dst = new_project(meta, as_project).await?;
    let r = prov.restore(dir, dst, storage).await.with_context(|| {
        format!(
            "restore stopped halfway; project {dst} is incomplete, delete it with \
             `qala project delete {dst} --now` and try again"
        )
    })?;
    print_tables(&r.manifest);
    println!(
        "{} → project {dst} ({as_project}): {} bytes, {} files, {:.1} s. New key: \
         `qala keys create {dst}`",
        dir.display(),
        r.bytes,
        r.files,
        r.elapsed.as_secs_f64()
    );
    Ok(())
}

/// A restore source as a directory: a backup directory is used as it is; an archive file or a
/// key in the backup target is unpacked into a temporary directory (`true`: delete it after).
async fn backup_source(source: &str, identity: Option<PathBuf>) -> anyhow::Result<(PathBuf, bool)> {
    let path = PathBuf::from(source);
    let meta = tokio::fs::metadata(&path).await.ok();
    if meta.as_ref().is_some_and(|m| m.is_dir()) {
        return Ok((path, false));
    }
    let identities = match identity
        .or_else(|| std::env::var_os("QALA_BACKUP_IDENTITY_FILE").map(PathBuf::from))
    {
        Some(f) => {
            let text = tokio::fs::read_to_string(&f)
                .await
                .with_context(|| format!("could not read identity file {}", f.display()))?;
            qala_archive::age::parse_identities(&text)?
        }
        None => Vec::new(),
    };
    let dir = std::env::temp_dir().join(format!("qala-restore-{}", uuid::Uuid::now_v7().simple()));
    let res = if meta.is_some() {
        qala_tenant::archive::unpack_file(&path, &identities, &dir).await
    } else if source.starts_with("backups/") {
        qala_tenant::archive::fetch(&backup_target()?, source, &identities, &dir).await
    } else {
        bail!("{source}: no such directory, file or archive key (backups/<id>/...)");
    };
    match res {
        Ok(_) => Ok((dir, true)),
        Err(qala_tenant::TenantError::Archive(qala_archive::Error::NoIdentity))
            if identities.is_empty() =>
        {
            let _ = std::fs::remove_dir_all(&dir);
            bail!("the archive is encrypted: pass --identity or set QALA_BACKUP_IDENTITY_FILE")
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            Err(e.into())
        }
    }
}

/// `30s`, `15m`, `6h`, `1d` (at least one minute).
/// Prints lint findings to stderr; fails when an error-level rule that was not `--allow`ed
/// fired.
fn check_lint(files: &[(String, &str)], allow: &[String]) -> anyhow::Result<()> {
    for rule in allow {
        if !lint::RULES.contains(&rule.as_str()) {
            anyhow::bail!(
                "unknown lint rule {rule}; rules: {}",
                lint::RULES.join(", ")
            );
        }
    }
    let mut blocking = 0usize;
    for (name, sql) in files {
        for f in lint::lint(sql) {
            let allowed = allow.iter().any(|a| a == f.rule);
            if f.level == lint::Level::Error && !allowed {
                blocking += 1;
            }
            eprintln!("{name}: {f}{}", if allowed { " (allowed)" } else { "" });
        }
    }
    if blocking > 0 {
        anyhow::bail!(
            "{blocking} lint error(s); fix the SQL, or pass --allow <rule> if it is intended"
        );
    }
    Ok(())
}

fn parse_interval(s: &str) -> anyhow::Result<Duration> {
    let (n, unit) = s.split_at(s.len().saturating_sub(1));
    let n: u64 = n
        .parse()
        .with_context(|| format!("invalid interval {s:?} (e.g. 6h)"))?;
    let secs = match unit {
        "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86_400,
        _ => bail!("invalid interval {s:?}: use s, m, h or d"),
    };
    if secs < 60 {
        bail!("the backup interval must be at least one minute");
    }
    Ok(Duration::from_secs(secs))
}

/// One backup round: each project is backed up, archived and pruned; a failure does not stop
/// the others. Returns the number of failed projects.
struct Round<'a> {
    meta: &'a MetaDb,
    prov: &'a Provisioner,
    storage: Option<&'a qala_storage::Blobs>,
    target: &'a qala_storage::Blobs,
    recipients: &'a [qala_archive::Recipient],
    ids: &'a [i64],
    keep: usize,
    verify: bool,
}

impl Round<'_> {
    async fn run(&self) -> anyhow::Result<usize> {
        let ids: Vec<ProjectId> = if self.ids.is_empty() {
            self.meta
                .list_projects()
                .await?
                .into_iter()
                .filter(|p| p.status == qala_db::ProjectStatus::Active)
                .map(|p| p.id)
                .collect()
        } else {
            self.ids
                .iter()
                .map(|&i| ProjectId::new(i).context("project id must be positive"))
                .collect::<anyhow::Result<_>>()?
        };
        let mut failed = 0;
        for id in ids {
            let res = async {
                let a = self
                    .prov
                    .backup_archive(id, self.storage, self.target, self.recipients, self.verify)
                    .await?;
                let pruned = qala_tenant::archive::prune(self.target, id, self.keep).await?;
                Ok::<_, qala_tenant::TenantError>((a, pruned))
            }
            .await;
            match res {
                Ok((a, pruned)) => {
                    for m in &a.report.missing_files {
                        eprintln!("warning: project {id}: object {m} has no file in storage");
                    }
                    println!(
                        "project {id} → {} ({} bytes{}, {} files, {:.1} s; {} old archive(s) removed)",
                        a.key,
                        a.size,
                        if a.encrypted {
                            ", encrypted"
                        } else {
                            ", NOT encrypted"
                        },
                        a.report.manifest.files,
                        a.report.elapsed.as_secs_f64(),
                        pruned.len()
                    );
                }
                Err(e) => {
                    failed += 1;
                    eprintln!("project {id}: backup failed: {e}");
                    tracing::error!(project = %id, error = %e, "backup failed");
                }
            }
        }
        Ok(failed)
    }
}

async fn drill(
    meta: &MetaDb,
    prov: &Provisioner,
    src: ProjectId,
    dir: &std::path::Path,
    stamp: u64,
    keep: bool,
    storage: Option<&qala_storage::Blobs>,
) -> anyhow::Result<serde_json::Value> {
    let b = prov
        .backup(src, dir, storage, true)
        .await
        .with_context(|| format!("could not back up project {src}"))?;
    let slug = format!("drill-{}-{stamp}", src.get());
    let dst = new_project(meta, &slug).await?;
    let r = prov.restore(dir, dst, storage).await;
    if !keep {
        if let Some(blobs) = storage {
            remove_project_files(blobs, dst).await;
        }
        meta.delete_project_now(dst).await?;
        Worker::new(meta.clone(), provisioner(meta)?)
            .drain_project(dst)
            .await?;
    }
    let r =
        r.with_context(|| format!("drill failed: could not load the backup into project {dst}"))?;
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
        // RPO: the age of the backup in this drill; with scheduled backups, up to the interval.
        "backup_secs": b.elapsed.as_secs_f64(),
        // RTO: time to restore into an empty project (excluding project provisioning).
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
                    format!("in {}", human_secs(op.due_in_secs))
                } else {
                    "queued".to_owned()
                };
                println!(
                    "{:>6}  {:<11}  project {:<6}  attempt {}/{}  {state}",
                    op.id, op.kind, op.project, op.attempts, op.max_attempts
                );
                if let Some(e) = op.last_error {
                    println!("        last error: {e}");
                }
            }
        }
        JobsCommand::Retry { id } => {
            if !meta.retry_op(id).await? {
                bail!("job {id} is not in dead-letter, or a live job of the same kind exists");
            }
            println!("job {id} returned to the queue");
        }
        JobsCommand::Run => {
            let worker = Worker::new(meta.clone(), provisioner(&meta)?);
            worker.reconcile_once().await?;
            let mut n = 0;
            while let Some(o) = worker.run_one(None).await? {
                n += 1;
                let op = o.op();
                let state = match &o {
                    Outcome::Done(_) => "done".to_owned(),
                    Outcome::Obsolete(_) => "obsolete, removed".to_owned(),
                    Outcome::Retry { error, .. } => format!("will retry: {error}"),
                    Outcome::Dead { error, .. } => format!("dead-letter: {error}"),
                    Outcome::Lost(_) => "taken over by another worker".to_owned(),
                };
                println!(
                    "job {} ({} project {}): {state}",
                    op.id, op.kind, op.project
                );
            }
            println!("{n} jobs ran");
        }
    }
    Ok(())
}

fn human_secs(s: i64) -> String {
    match s {
        s if s >= 86_400 => format!("{} days", s / 86_400),
        s if s >= 3_600 => format!("{} hours", s / 3_600),
        s if s >= 60 => format!("{} min", s / 60),
        s => format!("{s} s"),
    }
}

fn provisioner(meta: &MetaDb) -> anyhow::Result<Provisioner> {
    Ok(Provisioner::new(
        pg_env("QALA_ADMIN_URL")?,
        meta.clone(),
        master_key()?,
    ))
}

/// Meta database (`QALA_META_URL`); two connections are enough because the CLI does one job.
async fn oauth(cmd: OauthCommand) -> anyhow::Result<()> {
    let meta = meta()?;
    let pid = |id: i64| ProjectId::new(id).context("project id must be positive");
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
                "provider name starts with a lowercase letter; lowercase letters, digits, `-`, \
                 `_` (at most 32)"
            );
            let kind = qala_oauth::Kind::parse(&kind)
                .with_context(|| format!("unknown kind: {kind} (github, google, oidc)"))?;
            let mut config = match kind {
                qala_oauth::Kind::Github => qala_oauth::Config::github(client_id),
                qala_oauth::Kind::Google => qala_oauth::Config::google(client_id),
                qala_oauth::Kind::Oidc => qala_oauth::Config::oidc(
                    client_id,
                    authorize_url
                        .clone()
                        .context("--authorize-url is required for oidc")?,
                    token_url
                        .clone()
                        .context("--token-url is required for oidc")?,
                    userinfo_url
                        .clone()
                        .context("--userinfo-url is required for oidc")?,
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
                .context("invalid provider settings")?;
            let secret = if client_secret_file.as_os_str() == "-" {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
                s
            } else {
                std::fs::read_to_string(&client_secret_file)
                    .with_context(|| format!("could not read {}", client_secret_file.display()))?
            };
            let secret = secret.trim();
            anyhow::ensure!(
                !secret.is_empty() && secret.len() <= 4096,
                "client secret is empty or too long"
            );
            let sealed = qala_db::envelope::seal_project_secret(
                &*master_key()?,
                project,
                qala_db::SecretPurpose::OAuthClientSecret,
                secret.as_bytes(),
            )?;
            meta.put_oauth_provider(project, &name, &serde_json::to_value(&config)?, &sealed)
                .await?;
            println!("provider {name} saved ({:?})", config.kind);
            match public_url()? {
                Some(url) => println!(
                    "callback URL for the provider console: \
                     {url}/p/{project}/v1/auth/oauth/{name}/callback"
                ),
                None => println!(
                    "callback URL: {{QALA_PUBLIC_URL}}/p/{project}/v1/auth/oauth/{name}/callback \
                     (QALA_PUBLIC_URL must also be set on the server)"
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
                    if p.enabled { "enabled" } else { "disabled" }
                );
            }
            Ok(())
        }
        OauthCommand::Rm { project, name } => {
            anyhow::ensure!(
                meta.delete_oauth_provider(pid(project)?, &name).await?,
                "provider not found: {name}"
            );
            println!("provider {name} deleted");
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
        "provider not found: {name}"
    );
    println!(
        "provider {name} {}",
        if on { "enabled" } else { "disabled" }
    );
    Ok(())
}

async fn plugin(cmd: PluginCommand) -> anyhow::Result<()> {
    let meta = meta()?;
    let pid = |id: i64| ProjectId::new(id).context("project id must be positive");
    match cmd {
        PluginCommand::Add {
            project,
            wasm,
            manifest,
        } => {
            let id = pid(project)?;
            let mpath = manifest.unwrap_or_else(|| wasm.with_file_name("qala-plugin.toml"));
            let text = std::fs::read_to_string(&mpath)
                .with_context(|| format!("could not read {}", mpath.display()))?;
            let m = qala_plugins::Manifest::parse(&text)?;
            let bytes = std::fs::read(&wasm)
                .with_context(|| format!("could not read {}", wasm.display()))?;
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
                "plugin {} {} uploaded (project {id}, {}): memory {} KB, fuel {}, time {} ms, \
                 log {}",
                m.name,
                m.version,
                m.kind.as_str(),
                l.memory >> 10,
                l.fuel,
                l.timeout_ms,
                if l.log { "on" } else { "off" }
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
                    if p.enabled { "enabled" } else { "disabled" },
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
                "plugin not found: {name}"
            );
            println!("plugin {name} deleted");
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
        "plugin not found: {name}"
    );
    println!("plugin {name} {}", if on { "enabled" } else { "disabled" });
    Ok(())
}

fn meta() -> anyhow::Result<MetaDb> {
    Ok(MetaDb::connect_lazy(pg_env("QALA_META_URL")?, 2))
}

fn pg_env(name: &str) -> anyhow::Result<PgConnectOptions> {
    std::env::var(name)
        .with_context(|| format!("{name} environment variable is not set"))?
        .parse()
        .with_context(|| format!("{name} is not a valid PostgreSQL URL"))
}

/// Master key ring. One of two sources (both at once is an error):
///
/// - `QALA_MASTER_KEY_FILE`: a file where each line is `<version> <base64 of 32 bytes>`; lines
///   starting with `#` and empty lines are skipped. The highest version is active, the others
///   stay loaded for rotation.
/// - `QALA_MASTER_KEY` (base64 of 32 bytes) and the optional `QALA_MASTER_KEY_ID` (default 1):
///   a single key. Rotation needs two keys, so it uses the file.
fn master_key() -> anyhow::Result<Arc<MasterKeys>> {
    let inline = std::env::var("QALA_MASTER_KEY").ok();
    let keys = match (key_file_path(), inline) {
        (Some(_), Some(_)) => {
            bail!("QALA_MASTER_KEY and QALA_MASTER_KEY_FILE cannot both be set; pick one")
        }
        (Some(path), None) => {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("could not read key file {}", path.display()))?;
            parse_key_file(&text).with_context(|| format!("invalid key file {}", path.display()))?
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
        (None, None) => bail!("neither QALA_MASTER_KEY_FILE nor QALA_MASTER_KEY is set"),
    };
    Ok(Arc::new(keys))
}

fn key_file_path() -> Option<std::path::PathBuf> {
    std::env::var_os("QALA_MASTER_KEY_FILE").map(Into::into)
}

/// Whether anyone other than the owner can read the file (Unix only; ACLs are not checked on
/// Windows).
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

/// `<version> <base64>` lines. Error messages give the line number, never the key.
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
            bail!("line {n}: expected `<version> <base64>`");
        };
        let id = parse_key_id(id).with_context(|| format!("line {n}"))?;
        let mut bytes = decode_key(raw).with_context(|| format!("line {n}"))?;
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
        .with_context(|| "version must be a number between 1 and 32767".to_owned())?;
    if id <= 0 {
        bail!("version must be a number between 1 and 32767");
    }
    Ok(id)
}

fn decode_key(raw: &str) -> anyhow::Result<[u8; KEY_LEN]> {
    let bytes = STANDARD
        .decode(raw.trim())
        .ok()
        .context("key is not base64")?;
    bytes
        .try_into()
        .ok()
        .with_context(|| format!("key must be {KEY_LEN} bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_intervals() {
        assert_eq!(parse_interval("6h").unwrap(), Duration::from_secs(6 * 3600));
        assert_eq!(parse_interval("1d").unwrap(), Duration::from_secs(86_400));
        assert_eq!(parse_interval("90s").unwrap(), Duration::from_secs(90));
        for bad in ["", "h", "5", "30s", "1w", "-1h", "1.5h"] {
            assert!(parse_interval(bad).is_err(), "{bad}");
        }
    }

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
            "# old key, to be removed after rotation\n{}\n\n  {}  \n",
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
        assert!(msg.contains("line 2"), "{msg}");
        assert!(
            !msg.contains(&secret),
            "the key must not leak into the error message"
        );

        assert!(parse_key_file("").is_err());
        assert!(parse_key_file("# comment only").is_err());
        assert!(parse_key_file(&format!("0 {}", STANDARD.encode([1u8; 32]))).is_err());
        assert!(parse_key_file(&format!("{} extra", line(1, 1))).is_err());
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
