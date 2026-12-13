//! Backup archives in a target store (a directory or an S3 bucket, see [`Blobs`]): a backup is
//! taken into a temporary directory, packed (tar + gzip), encrypted to age recipients and stored
//! as `backups/<project>/<UTC time>-<id>.tar.gz.age`. Retention keeps the newest archives of a
//! project; restore fetches, decrypts and unpacks one back into a directory for
//! [`Provisioner::restore`].

use std::path::{Path, PathBuf};

use qala_archive::{Identity, Recipient};
use qala_storage::{Blobs, Listed};
use qala_types::ProjectId;

use crate::backup::Report;
use crate::error::TenantError;
use crate::provision::Provisioner;

/// Key prefix of a project's archives in the target.
pub fn prefix(project: ProjectId) -> String {
    format!("backups/{project}")
}

/// A stored archive and the backup inside it.
#[derive(Debug)]
pub struct Archived {
    pub key: String,
    /// Archive size (compressed, encrypted).
    pub size: u64,
    pub encrypted: bool,
    pub report: Report,
}

/// Removes a directory or file when dropped (temporary work space).
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = std::fs::remove_file(&self.0);
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> qala_archive::Result<T> + Send + 'static,
) -> Result<T, TenantError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| TenantError::Backup(format!("archive task failed: {e}")))?
        .map_err(Into::into)
}

impl Provisioner {
    /// Backs up `project` and stores the archive in `target`. Without recipients the archive is
    /// only compressed (the caller decides whether that is allowed).
    pub async fn backup_archive(
        &self,
        project: ProjectId,
        storage: Option<&Blobs>,
        target: &Blobs,
        recipients: &[Recipient],
        verify: bool,
    ) -> Result<Archived, TenantError> {
        let spool = target.spool_dir().await?;
        let id = uuid::Uuid::now_v7().simple().to_string();
        let work = Scratch(spool.join(format!("backup-{project}-{id}")));
        let report = self.backup(project, &work.0, storage, verify).await?;
        let encrypted = !recipients.is_empty();
        let file = Scratch(spool.join(format!(
            "backup-{project}-{id}{}",
            qala_archive::extension(encrypted)
        )));
        let (dir, path, recipients) = (work.0.clone(), file.0.clone(), recipients.to_vec());
        blocking(move || {
            let mut out = std::io::BufWriter::new(std::fs::File::create(&path)?);
            qala_archive::pack(&dir, &mut out, &recipients)?;
            std::io::Write::flush(&mut out)?;
            out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            Ok(())
        })
        .await?;
        drop(work);
        let size = tokio::fs::metadata(&file.0)
            .await
            .map_err(qala_archive::Error::Io)?
            .len();
        let stamp = qala_storage::sigv4::amz_date(now_secs());
        let key = format!(
            "{}/{stamp}-{}{}",
            prefix(project),
            &id[id.len() - 8..],
            qala_archive::extension(encrypted)
        );
        target.put_file(&key, &file.0).await?;
        Ok(Archived {
            key,
            size,
            encrypted,
            report,
        })
    }
}

/// A project's archives in the target, oldest first.
pub async fn list(target: &Blobs, project: ProjectId) -> Result<Vec<Listed>, TenantError> {
    let mut all = target.list(&prefix(project)).await?;
    all.retain(|l| l.key.ends_with(".tar.gz") || l.key.ends_with(".tar.gz.age"));
    all.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(all)
}

/// Keeps the newest `keep` archives of `project` (at least one) and deletes the rest; returns
/// the deleted keys.
pub async fn prune(
    target: &Blobs,
    project: ProjectId,
    keep: usize,
) -> Result<Vec<String>, TenantError> {
    let all = list(target, project).await?;
    let extra = all.len().saturating_sub(keep.max(1));
    let mut deleted = Vec::new();
    for l in all.into_iter().take(extra) {
        target.delete(&l.key).await?;
        deleted.push(l.key);
    }
    Ok(deleted)
}

/// Unpacks a local archive file into the new directory `dir`.
pub async fn unpack_file(
    file: &Path,
    identities: &[Identity],
    dir: &Path,
) -> Result<u64, TenantError> {
    let (file, dir, ids) = (file.to_path_buf(), dir.to_path_buf(), identities.to_vec());
    blocking(move || {
        let f = std::fs::File::open(&file)?;
        qala_archive::unpack(f, &ids, &dir)
    })
    .await
}

/// Downloads the archive `key` from the target and unpacks it into the new directory `dir`.
pub async fn fetch(
    target: &Blobs,
    key: &str,
    identities: &[Identity],
    dir: &Path,
) -> Result<u64, TenantError> {
    let spool = target.spool_dir().await?;
    let file = Scratch(spool.join(format!("fetch-{}", uuid::Uuid::now_v7().simple())));
    target
        .download_to(key, &file.0)
        .await?
        .ok_or_else(|| TenantError::Backup(format!("no archive {key} in the backup target")))?;
    unpack_file(&file.0, identities, dir).await
}
