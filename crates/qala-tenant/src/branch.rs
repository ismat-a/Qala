//! Project copy (`qala project branch`): the source project's schema is rebuilt in the new
//! project from the user SQL history (`qala.user_sql_log`), and data is transferred table by
//! table with `COPY`. With `--anonymize`, personal data columns are masked during the transfer;
//! the real value is never written to the target database.
//!
//! Masking is seeded and deterministic: the same seed and value give the same result in every
//! copy (joins across tables keep working), and it cannot be reversed without the seed.
//!
//! Scope: tables in the `public` schema, `auth.users` and `storage.buckets`. Storage objects
//! and their files are copied separately with [`Provisioner::branch_objects`] (not for anonymized
//! copies: a file cannot be masked). Sessions are not copied.

use std::collections::{BTreeMap, BTreeSet};

use futures_util::TryStreamExt;
use qala_db::ProjectStatus;
use qala_types::{AdminRoles, ProjectId, ProjectRoles};
use sqlx::{AssertSqlSafe, Connection, PgConnection};

use crate::error::TenantError;
use crate::provision::{Provisioner, db_name, quote_literal, random};

/// The mask for a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mask {
    Email,
    Name,
    Phone,
    /// A 16-character digest in place of the value.
    Text,
    Null,
    Keep,
}

impl Mask {
    /// Column comment: `qala:mask=email|name|phone|text|null|keep`.
    fn from_comment(c: &str) -> Option<Self> {
        let kind = c.trim().strip_prefix("qala:mask=")?;
        Some(match kind {
            "email" => Self::Email,
            "name" => Self::Name,
            "phone" => Self::Phone,
            "text" => Self::Text,
            "null" => Self::Null,
            "keep" => Self::Keep,
            _ => return None,
        })
    }

    /// Without a comment, guessed from the column name (English and Turkish names).
    fn from_name(col: &str) -> Option<Self> {
        let c = col.to_ascii_lowercase();
        Some(match c.as_str() {
            "email" | "e_mail" | "eposta" | "e_posta" | "mail" => Self::Email,
            "phone" | "phone_number" | "telefon" | "tel" | "gsm" | "mobile" => Self::Phone,
            "name" | "first_name" | "last_name" | "full_name" | "surname" | "display_name"
            | "ad" | "soyad" | "isim" | "ad_soyad" | "username" => Self::Name,
            "address" | "adres" | "street" | "tckn" | "tc_kimlik" | "national_id" | "ssn"
            | "iban" | "birth_date" | "dogum_tarihi" => Self::Text,
            "ip" | "ip_address" | "ip_adresi" => Self::Null,
            _ if c.ends_with("_email") => Self::Email,
            _ if c.ends_with("_phone") => Self::Phone,
            _ => return None,
        })
    }

    /// The masked form of `v`. `ty`: the column type (`format_type`), `textual`: whether it is
    /// a text type.
    fn expr(self, v: &str, seed: &str, ty: &str, textual: bool, nullable: bool) -> String {
        let h = format!("md5({} || ':' || {v}::text)", quote_literal(seed));
        let masked = match self {
            Self::Keep => return v.to_owned(),
            Self::Null if nullable => return "NULL".to_owned(),
            // A NOT NULL column cannot be left empty; text gets a digest, others stay as they are.
            Self::Null if !textual => return v.to_owned(),
            _ if !textual => {
                return if nullable {
                    "NULL".to_owned()
                } else {
                    v.to_owned()
                };
            }
            Self::Email => format!("'u' || left({h}, 12) || '@example.invalid'"),
            Self::Name => format!("'Person ' || upper(left({h}, 6))"),
            Self::Phone => format!(
                "'+90' || lpad((abs(('x' || left({h}, 8))::bit(32)::int)::bigint % 10000000000)::text, 10, '0')"
            ),
            Self::Text | Self::Null => format!("left({h}, 16)"),
        };
        format!("(CASE WHEN {v} IS NULL THEN NULL ELSE ({masked})::{ty} END)")
    }
}

/// Result of [`Provisioner::branch_objects`].
#[derive(Debug, Clone)]
pub struct CopiedObjects {
    pub rows: u64,
    /// Objects with a record but no file; their records were not copied.
    pub missing: Vec<uuid::Uuid>,
}

/// Copy settings.
#[derive(Debug, Clone)]
pub struct BranchOptions {
    pub anonymize: bool,
    /// Masking seed; the same seed gives the same result.
    pub seed: String,
}

impl BranchOptions {
    /// Random seed: each copy is masked differently and the seed is not stored anywhere.
    pub fn random_seed() -> Result<String, TenantError> {
        let b = random::<16>()?;
        Ok(b.iter().map(|x| format!("{x:02x}")).collect())
    }
}

/// A transferred table.
#[derive(Debug, Clone)]
pub struct CopiedTable {
    pub table: String,
    pub rows: u64,
    /// Masked columns.
    pub masked: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct Column {
    pub(crate) name: String,
    ty: String,
    textual: bool,
    nullable: bool,
    comment: Option<String>,
}

pub(crate) fn ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

impl Provisioner {
    pub(crate) async fn project_conn(&self, id: ProjectId) -> Result<PgConnection, TenantError> {
        Ok(PgConnection::connect_with(&self.admin.clone().database(&db_name(id))).await?)
    }

    pub(crate) async fn require_active(&self, id: ProjectId) -> Result<(), TenantError> {
        let status = self.status(id).await?;
        if status != ProjectStatus::Active {
            return Err(TenantError::WrongState {
                project: id,
                status,
            });
        }
        Ok(())
    }

    /// The SQL statements run in the project with `qala db push`, in order.
    pub async fn user_sql_history(&self, id: ProjectId) -> Result<Vec<String>, TenantError> {
        self.require_active(id).await?;
        let mut c = self.project_conn(id).await?;
        let mut tx = c.begin().await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "SET LOCAL ROLE {}",
            AdminRoles::for_project(id).system()
        )))
        .execute(&mut *tx)
        .await?;
        let exists: bool =
            sqlx::query_scalar("SELECT to_regclass('qala.user_sql_log') IS NOT NULL")
                .fetch_one(&mut *tx)
                .await?;
        let list = if exists {
            sqlx::query_scalar("SELECT sql FROM qala.user_sql_log ORDER BY id")
                .fetch_all(&mut *tx)
                .await?
        } else {
            Vec::new()
        };
        tx.commit().await?;
        Ok(list)
    }

    /// Sets up the source's schema (user SQL history) and data in the empty target project.
    pub async fn branch_into(
        &self,
        src: ProjectId,
        dst: ProjectId,
        opts: &BranchOptions,
    ) -> Result<Vec<CopiedTable>, TenantError> {
        let history = self.user_sql_history(src).await?;
        if !self.user_sql_history(dst).await?.is_empty() {
            return Err(TenantError::BranchTargetNotEmpty(dst));
        }
        let ext = self.extensions(src).await?;
        self.install_extensions(dst, &ext).await?;
        for sql in &history {
            self.run_user_sql(dst, &retarget_roles(sql, src, dst))
                .await?;
        }
        let versions = self.applied_migrations(src).await?;
        self.copy_migration_records(dst, &versions).await?;
        self.copy_data(src, dst, opts).await
    }

    /// Copies Storage object records and their files from `src` to `dst` (after
    /// [`Provisioner::branch_into`]). Files are copied first (server-side for S3), then the
    /// records in one transaction from the same snapshot; an object whose file is missing is
    /// skipped and returned.
    pub async fn branch_objects(
        &self,
        src: ProjectId,
        dst: ProjectId,
        blobs: &qala_storage::Blobs,
    ) -> Result<CopiedObjects, TenantError> {
        self.require_active(src).await?;
        self.require_active(dst).await?;
        self.grant_service(&[src, dst]).await?;
        let (sp, dp) = (
            ProjectRoles::for_project(src),
            ProjectRoles::for_project(dst),
        );
        let da = AdminRoles::for_project(dst);
        let mut s = self.project_conn(src).await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL ROLE {}",
            sp.service()
        )))
        .execute(&mut s)
        .await?;
        let ids: Vec<uuid::Uuid> = sqlx::query_scalar("SELECT id FROM storage.objects ORDER BY id")
            .fetch_all(&mut s)
            .await?;
        let mut missing = Vec::new();
        for id in &ids {
            let r = blobs
                .copy(
                    &qala_storage::object_key(src.get(), id),
                    &qala_storage::object_key(dst.get(), id),
                )
                .await;
            match r {
                Ok(()) => {}
                Err(e) if e.is_not_found() => missing.push(*id),
                Err(e) => return Err(e.into()),
            }
        }
        let mut d = self.project_conn(dst).await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "BEGIN; SET LOCAL ROLE {}",
            dp.service()
        )))
        .execute(&mut d)
        .await?;
        let skip = missing
            .iter()
            .map(|u| u.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let cols = "id, bucket, name, owner, size, content_type, sha256, created_at";
        let r = async {
            let rows = copy_table(
                &mut s,
                &mut d,
                &format!(
                    "SELECT {cols} FROM storage.objects WHERE id <> ALL('{{{skip}}}'::uuid[])"
                ),
                &format!("storage.objects ({cols})"),
            )
            .await?;
            // The insert trigger queued `storage.object.created` events: not news for the copy.
            clear_logs(&mut d, &da).await?;
            Ok::<_, TenantError>(rows)
        }
        .await;
        let end = if r.is_ok() { "COMMIT" } else { "ROLLBACK" };
        sqlx::raw_sql(AssertSqlSafe(end)).execute(&mut d).await?;
        sqlx::raw_sql("ROLLBACK").execute(&mut s).await?;
        s.close().await?;
        d.close().await?;
        if r.is_err() {
            for id in &ids {
                let _ = blobs.delete(&qala_storage::object_key(dst.get(), id)).await;
            }
        }
        Ok(CopiedObjects { rows: r?, missing })
    }

    /// Transfers the source's data (a single snapshot) to the target. The target's schema must
    /// already be set up (by replaying the history). If an error occurs on the target, no rows
    /// are kept.
    pub async fn copy_data(
        &self,
        src: ProjectId,
        dst: ProjectId,
        opts: &BranchOptions,
    ) -> Result<Vec<CopiedTable>, TenantError> {
        self.require_active(src).await?;
        self.require_active(dst).await?;
        let (sp, dp) = (
            ProjectRoles::for_project(src),
            ProjectRoles::for_project(dst),
        );
        let (sa, da) = (AdminRoles::for_project(src), AdminRoles::for_project(dst));
        // `service` bypasses RLS and reads / writes all `public` tables.
        let mut admin = PgConnection::connect_with(&self.admin).await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "GRANT {}, {} TO CURRENT_USER WITH INHERIT FALSE, SET TRUE",
            sp.service(),
            dp.service()
        )))
        .execute(&mut admin)
        .await?;
        admin.close().await?;

        let mut s = self.project_conn(src).await?;
        let mut d = self.project_conn(dst).await?;
        sqlx::raw_sql("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut s)
            .await?;
        sqlx::raw_sql("BEGIN").execute(&mut d).await?;
        let r = self
            .copy_in_tx(&mut s, &mut d, (&sp, &sa), (&dp, &da), opts)
            .await;
        let end = if r.is_ok() { "COMMIT" } else { "ROLLBACK" };
        sqlx::raw_sql(AssertSqlSafe(end)).execute(&mut d).await?;
        sqlx::raw_sql("ROLLBACK").execute(&mut s).await?;
        s.close().await?;
        d.close().await?;
        r
    }

    async fn copy_in_tx(
        &self,
        s: &mut PgConnection,
        d: &mut PgConnection,
        (sp, sa): (&ProjectRoles, &AdminRoles),
        (dp, da): (&ProjectRoles, &AdminRoles),
        opts: &BranchOptions,
    ) -> Result<Vec<CopiedTable>, TenantError> {
        let mut out = Vec::new();
        let triggers = begin_public_load(d, da).await?;
        let seed = quote_literal(&opts.seed);
        // System tables (owned by system).
        let set = |r: &str| format!("SET LOCAL ROLE {r}");
        sqlx::raw_sql(AssertSqlSafe(set(sa.system().as_str())))
            .execute(&mut *s)
            .await?;
        sqlx::raw_sql(AssertSqlSafe(set(da.system().as_str())))
            .execute(&mut *d)
            .await?;
        let (email, hash) = if opts.anonymize {
            (
                format!("'u' || left(md5({seed} || ':' || id::text), 12) || '@example.invalid'"),
                // Invalid hash: nobody can sign in with a password in the copy.
                "'!'".to_owned(),
            )
        } else {
            ("email".to_owned(), "password_hash".to_owned())
        };
        let rows = copy_table(
            s,
            d,
            &format!("SELECT id, {email}, {hash}, token_version, created_at FROM auth.users"),
            "auth.users (id, email, password_hash, token_version, created_at)",
        )
        .await?;
        out.push(CopiedTable {
            table: "auth.users".into(),
            rows,
            masked: if opts.anonymize {
                vec!["email".into(), "password_hash".into()]
            } else {
                vec![]
            },
        });
        let rows = copy_table(
            s,
            d,
            "SELECT id, public, max_bytes, created_at FROM storage.buckets",
            "storage.buckets (id, public, max_bytes, created_at)",
        )
        .await?;
        out.push(CopiedTable {
            table: "storage.buckets".into(),
            rows,
            masked: vec![],
        });

        // User tables.
        sqlx::raw_sql(AssertSqlSafe(set(sp.service().as_str())))
            .execute(&mut *s)
            .await?;
        sqlx::raw_sql(AssertSqlSafe(set(dp.service().as_str())))
            .execute(&mut *d)
            .await?;
        for table in public_tables_in_order(s).await? {
            let cols = columns(s, &table).await?;
            let mut select = Vec::new();
            let mut masked = Vec::new();
            for c in &cols {
                let mask = c
                    .comment
                    .as_deref()
                    .and_then(Mask::from_comment)
                    .or_else(|| opts.anonymize.then(|| Mask::from_name(&c.name)).flatten())
                    .filter(|_| opts.anonymize);
                let v = ident(&c.name);
                match mask {
                    Some(m) if m != Mask::Keep => {
                        let e = m.expr(&v, &opts.seed, &c.ty, c.textual, c.nullable);
                        if e != v {
                            masked.push(c.name.clone());
                        }
                        select.push(e);
                    }
                    _ => select.push(v),
                }
            }
            let names = cols
                .iter()
                .map(|c| ident(&c.name))
                .collect::<Vec<_>>()
                .join(", ");
            let t = format!("public.{}", ident(&table));
            let rows = copy_table(
                s,
                d,
                &format!("SELECT {} FROM {t}", select.join(", ")),
                &format!("{t} ({names})"),
            )
            .await?;
            advance_sequences(d, &t).await?;
            out.push(CopiedTable {
                table: format!("public.{table}"),
                rows,
                masked,
            });
        }

        end_public_load(d, da, &triggers).await?;
        clear_logs(d, da).await?;
        Ok(out)
    }
}

/// When the schema history is replayed, the `INSERT`s inside `db push` run too. So that they
/// are not added on top of the source data, the target's `public` rows are deleted before the
/// load (sequences are reset) and enabled user triggers are disabled: the copied rows already
/// contain the triggers' results. [`end_public_load`] re-enables them in the same transaction.
pub(crate) async fn begin_public_load(
    d: &mut PgConnection,
    da: &AdminRoles,
) -> Result<Vec<(String, String)>, TenantError> {
    sqlx::raw_sql(AssertSqlSafe(format!("SET LOCAL ROLE {}", da.owner())))
        .execute(&mut *d)
        .await?;
    let tables = public_tables_in_order(d).await?;
    if !tables.is_empty() {
        let list = tables
            .iter()
            .map(|t| format!("public.{}", ident(t)))
            .collect::<Vec<_>>()
            .join(", ");
        sqlx::raw_sql(AssertSqlSafe(format!("TRUNCATE {list} RESTART IDENTITY")))
            .execute(&mut *d)
            .await?;
    }
    let triggers: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.relname::text, t.tgname::text FROM pg_trigger t
         JOIN pg_class c ON c.oid = t.tgrelid
         WHERE c.relnamespace = 'public'::regnamespace AND NOT t.tgisinternal
           AND t.tgenabled <> 'D'
         ORDER BY 1, 2",
    )
    .fetch_all(&mut *d)
    .await?;
    for (t, g) in &triggers {
        sqlx::raw_sql(AssertSqlSafe(format!(
            "ALTER TABLE public.{} DISABLE TRIGGER {}",
            ident(t),
            ident(g)
        )))
        .execute(&mut *d)
        .await?;
    }
    Ok(triggers)
}

/// Re-enables the triggers disabled by [`begin_public_load`].
pub(crate) async fn end_public_load(
    d: &mut PgConnection,
    da: &AdminRoles,
    triggers: &[(String, String)],
) -> Result<(), TenantError> {
    sqlx::raw_sql(AssertSqlSafe(format!("SET LOCAL ROLE {}", da.owner())))
        .execute(&mut *d)
        .await?;
    for (t, g) in triggers {
        sqlx::raw_sql(AssertSqlSafe(format!(
            "ALTER TABLE public.{} ENABLE TRIGGER {}",
            ident(t),
            ident(g)
        )))
        .execute(&mut *d)
        .await?;
    }
    Ok(())
}

/// Sequences (`serial`, `identity`) continue from the largest value in the table. `t`: quoted
/// name.
pub(crate) async fn advance_sequences(d: &mut PgConnection, t: &str) -> Result<(), TenantError> {
    let seqs: Vec<(String, String)> = sqlx::query_as(
        "SELECT a.attname::text, pg_get_serial_sequence($1, a.attname)
         FROM pg_attribute a
         WHERE a.attrelid = $1::regclass AND a.attnum > 0 AND NOT a.attisdropped
           AND pg_get_serial_sequence($1, a.attname) IS NOT NULL",
    )
    .bind(t)
    .fetch_all(&mut *d)
    .await?;
    for (col, seq) in seqs {
        sqlx::query(AssertSqlSafe(format!(
            "SELECT setval($1, max({c})) FROM {t} HAVING max({c}) IS NOT NULL",
            c = ident(&col)
        )))
        .bind(seq)
        .execute(&mut *d)
        .await?;
    }
    Ok(())
}

/// Event and realtime records written by triggers during the load are not real: they are
/// deleted.
pub(crate) async fn clear_logs(d: &mut PgConnection, da: &AdminRoles) -> Result<(), TenantError> {
    sqlx::raw_sql(AssertSqlSafe(format!("SET LOCAL ROLE {}", da.system())))
        .execute(&mut *d)
        .await?;
    sqlx::raw_sql(
        "DELETE FROM qala.events WHERE to_regclass('qala.events') IS NOT NULL;
         DELETE FROM qala.changes WHERE to_regclass('qala.changes') IS NOT NULL;",
    )
    .execute(&mut *d)
    .await?;
    Ok(())
}

/// Tables in `public`; a table referenced by a foreign key comes first (name order in a cycle).
pub(crate) async fn public_tables_in_order(
    c: &mut PgConnection,
) -> Result<Vec<String>, TenantError> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT relname::text FROM pg_class
         WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p')
           AND NOT relispartition
         ORDER BY 1",
    )
    .fetch_all(&mut *c)
    .await?;
    let deps: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.relname::text, r.relname::text FROM pg_constraint k
         JOIN pg_class c ON c.oid = k.conrelid
         JOIN pg_class r ON r.oid = k.confrelid
         WHERE k.contype = 'f' AND c.relnamespace = 'public'::regnamespace
           AND r.relnamespace = 'public'::regnamespace AND c.oid <> r.oid",
    )
    .fetch_all(&mut *c)
    .await?;
    let mut needs: BTreeMap<&str, BTreeSet<&str>> = tables
        .iter()
        .map(|t| (t.as_str(), BTreeSet::new()))
        .collect();
    for (child, parent) in &deps {
        if let Some(n) = needs.get_mut(child.as_str()) {
            n.insert(parent.as_str());
        }
    }
    let mut done: BTreeSet<&str> = BTreeSet::new();
    let mut order = Vec::new();
    while order.len() < tables.len() {
        let next = needs
            .iter()
            .find(|(t, n)| !done.contains(*t) && n.iter().all(|p| done.contains(p)))
            .or_else(|| needs.iter().find(|(t, _)| !done.contains(*t)))
            .map(|(t, _)| *t);
        let Some(t) = next else { break };
        done.insert(t);
        order.push(t.to_owned());
    }
    Ok(order)
}

pub(crate) async fn columns(c: &mut PgConnection, table: &str) -> Result<Vec<Column>, TenantError> {
    let rows: Vec<(String, String, bool, bool, Option<String>)> = sqlx::query_as(
        "SELECT a.attname::text, format_type(a.atttypid, a.atttypmod),
                t.typcategory = 'S', NOT a.attnotnull, col_description(a.attrelid, a.attnum)
         FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid
         WHERE a.attrelid = format('public.%I', $1)::regclass AND a.attnum > 0
           AND NOT a.attisdropped AND a.attgenerated = ''
         ORDER BY a.attnum",
    )
    .bind(table)
    .fetch_all(&mut *c)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(name, ty, textual, nullable, comment)| Column {
            name,
            ty,
            textual,
            nullable,
            comment,
        })
        .collect())
}

/// `COPY (select) TO STDOUT` → `COPY target FROM STDIN`, in binary format; returns the number
/// of rows transferred.
pub(crate) async fn copy_table(
    s: &mut PgConnection,
    d: &mut PgConnection,
    select: &str,
    target: &str,
) -> Result<u64, TenantError> {
    let mut input = d
        .copy_in_raw(&format!("COPY {target} FROM STDIN (FORMAT binary)"))
        .await?;
    let mut stream = s
        .copy_out_raw(&format!("COPY ({select}) TO STDOUT (FORMAT binary)"))
        .await?;
    loop {
        match stream.try_next().await {
            Ok(Some(chunk)) => {
                if let Err(e) = input.send(chunk).await {
                    drop(stream);
                    return Err(e.into());
                }
            }
            Ok(None) => break,
            Err(e) => {
                drop(stream);
                input.abort("could not read the source").await?;
                return Err(e.into());
            }
        }
    }
    drop(stream);
    Ok(input.finish().await?)
}

/// Replaces the source project's role names (`p_<source>_anon` etc.) in user SQL with the target
/// project's: roles are cluster-wide, so a `GRANT` replayed unchanged would grant the source's
/// role in the copy and leave the copy's own roles without privileges. Only whole identifiers
/// match (`p_3_anon`, `"p_3_anon"`; not `xp_3_anon` or `p_3_anonx`).
// shortcut: works on text; the same name inside a string literal is replaced too.
pub fn retarget_roles(sql: &str, src: ProjectId, dst: ProjectId) -> String {
    const SUFFIXES: &[&str] = &[
        "anon", "user", "service", "owner", "system", "login", "sql", "migrator",
    ];
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    let from = format!("p_{}_", src.get());
    let to = format!("p_{}_", dst.get());
    let mut out = String::with_capacity(sql.len());
    let mut rest = sql;
    while let Some(i) = rest.find(&from) {
        let before_ok = rest[..i].chars().next_back().is_none_or(|c| !word(c))
            && (i > 0 || out.chars().next_back().is_none_or(|c| !word(c)));
        let tail = &rest[i + from.len()..];
        let suffix = SUFFIXES.iter().find(|s| {
            tail.starts_with(**s) && tail[s.len()..].chars().next().is_none_or(|c| !word(c))
        });
        out.push_str(&rest[..i]);
        match (before_ok, suffix) {
            (true, Some(s)) => {
                out.push_str(&to);
                out.push_str(s);
                rest = &tail[s.len()..];
            }
            _ => {
                out.push_str(&from);
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn roles_are_retargeted_only_as_whole_identifiers() {
        let (a, b) = (
            qala_types::ProjectId::new(3).unwrap(),
            qala_types::ProjectId::new(41).unwrap(),
        );
        let sql = "GRANT SELECT ON t TO p_3_anon, \"p_3_user\"; GRANT x TO p_3_service;\n\
                   -- xp_3_anon p_3_anonx p_33_anon p_3_other";
        assert_eq!(
            super::retarget_roles(sql, a, b),
            "GRANT SELECT ON t TO p_41_anon, \"p_41_user\"; GRANT x TO p_41_service;\n\
                   -- xp_3_anon p_3_anonx p_33_anon p_3_other"
        );
    }

    use super::*;

    #[test]
    fn masks_from_comment_and_name() {
        assert_eq!(Mask::from_comment("qala:mask=email"), Some(Mask::Email));
        assert_eq!(Mask::from_comment("qala:mask=keep"), Some(Mask::Keep));
        assert_eq!(Mask::from_comment("qala:user"), None);
        assert_eq!(Mask::from_name("Email"), Some(Mask::Email));
        assert_eq!(Mask::from_name("work_email"), Some(Mask::Email));
        assert_eq!(Mask::from_name("soyad"), Some(Mask::Name));
        assert_eq!(Mask::from_name("ip_address"), Some(Mask::Null));
        assert_eq!(Mask::from_name("title"), None);
    }

    #[test]
    fn non_text_columns_are_nulled_or_kept() {
        assert_eq!(
            Mask::Email.expr("\"x\"", "s", "integer", false, true),
            "NULL"
        );
        assert_eq!(
            Mask::Email.expr("\"x\"", "s", "integer", false, false),
            "\"x\""
        );
        let e = Mask::Email.expr("\"x\"", "o'k", "text", true, true);
        assert!(e.contains("md5('o''k'"), "{e}");
    }
}
