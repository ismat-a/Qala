//! Where Storage files and backups are kept: a local directory or an S3-compatible bucket.
//!
//! Keys are `/`-separated paths that Qala builds itself (`<project>/<object id>`,
//! `backups/<project>/<file>`); user-supplied object names never become keys.

pub mod s3;
pub mod sigv4;

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::{Stream, StreamExt, TryStreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub use s3::{Listed, S3, S3Config};
pub use sigv4::Credentials;

/// A downloaded object's contents.
pub type ByteStream = Pin<Box<dyn Stream<Item = std::io::Result<Bytes>> + Send>>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Http(String),
    #[error("S3 answered {status} {code}")]
    Status { status: u16, code: String },
    #[error("storage configuration: {0}")]
    Config(String),
    #[error("invalid storage key")]
    InvalidKey,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    /// The key does not exist (a copy or upload source).
    pub fn is_not_found(&self) -> bool {
        match self {
            Self::Io(e) => e.kind() == std::io::ErrorKind::NotFound,
            Self::Status { status, .. } => *status == 404,
            _ => false,
        }
    }
}

/// Key of a Storage object's file: `<project>/<object id>`.
pub fn object_key(project: impl std::fmt::Display, object: impl std::fmt::Display) -> String {
    format!("{project}/{object}")
}

const READ_CHUNK: usize = 64 * 1024;

/// Storage backend.
#[derive(Debug, Clone)]
pub enum Blobs {
    /// Files under a directory (single node).
    Disk(PathBuf),
    /// Objects in an S3 bucket; uploads are spooled to `spool` first (size limit, hash, scan).
    S3 { s3: Arc<S3>, spool: PathBuf },
}

/// `/`-separated with no empty, `.` or `..` segment and no backslash or control characters.
fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && !key.chars().any(|c| c.is_control() || c == '\\')
        && key
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
}

fn checked(key: &str) -> Result<&str> {
    if valid_key(key) {
        Ok(key)
    } else {
        Err(Error::InvalidKey)
    }
}

async fn file_stream(path: &Path) -> Result<Option<ByteStream>> {
    let file = match tokio::fs::File::open(path).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let stream = futures_util::stream::try_unfold(file, |mut f| async move {
        let mut buf = vec![0; READ_CHUNK];
        let n = f.read(&mut buf).await?;
        if n == 0 {
            return Ok::<_, std::io::Error>(None);
        }
        buf.truncate(n);
        Ok(Some((Bytes::from(buf), f)))
    });
    Ok(Some(stream.boxed()))
}

impl Blobs {
    /// S3 backend; uploads are spooled to `spool` first.
    pub fn s3(cfg: S3Config, spool: impl Into<PathBuf>) -> Result<Self> {
        Ok(Self::S3 {
            s3: S3::new(cfg)?,
            spool: spool.into(),
        })
    }

    /// Short description for logs (no credentials).
    pub fn describe(&self) -> String {
        match self {
            Self::Disk(dir) => format!("disk {}", dir.display()),
            Self::S3 { s3, .. } => {
                let c = s3.config();
                format!(
                    "s3 {} bucket {} prefix {:?}",
                    c.endpoint, c.bucket, c.prefix
                )
            }
        }
    }

    /// Directory for temporary files before [`Blobs::put_file`]; created if missing. On disk it
    /// is inside the storage directory, so the final move is a rename.
    pub async fn spool_dir(&self) -> Result<PathBuf> {
        let dir = match self {
            Self::Disk(dir) => dir.join(".tmp"),
            Self::S3 { spool, .. } => spool.clone(),
        };
        tokio::fs::create_dir_all(&dir).await?;
        Ok(dir)
    }

    fn disk_path(dir: &Path, key: &str) -> Result<PathBuf> {
        Ok(dir.join(checked(key)?))
    }

    /// Stores `file` as `key`, overwriting. On disk the file is moved; with S3 it is uploaded
    /// and left in place (the caller removes the temporary file).
    pub async fn put_file(&self, key: &str, file: &Path) -> Result<()> {
        match self {
            Self::Disk(dir) => {
                let dest = Self::disk_path(dir, key)?;
                if let Some(parent) = dest.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                if tokio::fs::rename(file, &dest).await.is_err() {
                    // Another filesystem (a backup written elsewhere): copy instead.
                    tokio::fs::copy(file, &dest).await?;
                }
                Ok(())
            }
            Self::S3 { s3, .. } => s3.put_file(checked(key)?, file).await,
        }
    }

    /// Stores a copy of `file` as `key`, overwriting; `file` stays where it is.
    pub async fn put_file_copy(&self, key: &str, file: &Path) -> Result<u64> {
        let len = tokio::fs::metadata(file).await?.len();
        match self {
            Self::Disk(dir) => {
                let dest = Self::disk_path(dir, key)?;
                if let Some(parent) = dest.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::copy(file, &dest).await?;
            }
            Self::S3 { s3, .. } => s3.put_file(checked(key)?, file).await?,
        }
        Ok(len)
    }

    /// Stores a small value as `key`, overwriting.
    pub async fn put_bytes(&self, key: &str, data: Bytes) -> Result<()> {
        match self {
            Self::Disk(dir) => {
                let dest = Self::disk_path(dir, key)?;
                if let Some(parent) = dest.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::write(dest, data).await?;
                Ok(())
            }
            Self::S3 { s3, .. } => s3.put_bytes(checked(key)?, data).await,
        }
    }

    /// The contents of `key`; `None` if it does not exist.
    pub async fn get(&self, key: &str) -> Result<Option<ByteStream>> {
        match self {
            Self::Disk(dir) => file_stream(&Self::disk_path(dir, key)?).await,
            Self::S3 { s3, .. } => s3.get(checked(key)?).await,
        }
    }

    /// Writes `key` to `dest`; the number of bytes, or `None` if it does not exist.
    pub async fn download_to(&self, key: &str, dest: &Path) -> Result<Option<u64>> {
        let Some(mut stream) = self.get(key).await? else {
            return Ok(None);
        };
        let mut file = tokio::fs::File::create(dest).await?;
        let mut n = 0u64;
        while let Some(chunk) = stream.try_next().await? {
            n += chunk.len() as u64;
            file.write_all(&chunk).await?;
        }
        file.sync_all().await?;
        Ok(Some(n))
    }

    /// Deletes `key`; a missing key is not an error.
    pub async fn delete(&self, key: &str) -> Result<()> {
        match self {
            Self::Disk(dir) => match tokio::fs::remove_file(Self::disk_path(dir, key)?).await {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            },
            Self::S3 { s3, .. } => s3.delete(checked(key)?).await,
        }
    }

    /// Copies `from` to `to` (server side for S3).
    pub async fn copy(&self, from: &str, to: &str) -> Result<()> {
        match self {
            Self::Disk(dir) => {
                let src = Self::disk_path(dir, from)?;
                let dest = Self::disk_path(dir, to)?;
                if let Some(parent) = dest.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::copy(src, dest).await?;
                Ok(())
            }
            Self::S3 { s3, .. } => s3.copy(checked(from)?, checked(to)?).await,
        }
    }

    /// Keys under the directory `prefix` (no trailing `/`), sorted.
    pub async fn list(&self, prefix: &str) -> Result<Vec<Listed>> {
        let prefix = checked(prefix)?;
        match self {
            Self::Disk(dir) => {
                let mut out = Vec::new();
                let mut todo = vec![prefix.to_owned()];
                while let Some(rel) = todo.pop() {
                    let mut rd = match tokio::fs::read_dir(dir.join(&rel)).await {
                        Ok(rd) => rd,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e.into()),
                    };
                    while let Some(entry) = rd.next_entry().await? {
                        let Ok(name) = entry.file_name().into_string() else {
                            continue;
                        };
                        let key = format!("{rel}/{name}");
                        let meta = entry.metadata().await?;
                        if meta.is_dir() {
                            todo.push(key);
                        } else {
                            out.push(Listed {
                                key,
                                size: meta.len(),
                            });
                        }
                    }
                }
                out.sort_by(|a, b| a.key.cmp(&b.key));
                Ok(out)
            }
            Self::S3 { s3, .. } => s3.list(&format!("{prefix}/")).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_checked() {
        for ok in ["1/abc", "backups/1/x.qbk"] {
            assert!(valid_key(ok), "{ok}");
        }
        for bad in ["", "/a", "a/", "a//b", "../x", "a/./b", "a\\b", "a\nb"] {
            assert!(!valid_key(bad), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn disk_round_trip() {
        let dir = std::env::temp_dir().join(format!("qala-blobs-{}", uuid::Uuid::now_v7()));
        let blobs = Blobs::Disk(dir.clone());
        let spool = blobs.spool_dir().await.unwrap();
        let tmp = spool.join("t");
        tokio::fs::write(&tmp, b"hello").await.unwrap();
        blobs.put_file("1/a", &tmp).await.unwrap();
        assert!(!tmp.exists(), "moved");
        blobs.copy("1/a", "2/b").await.unwrap();
        blobs
            .put_bytes("1/c/d", Bytes::from_static(b"x"))
            .await
            .unwrap();

        let mut got = Vec::new();
        let mut s = blobs.get("2/b").await.unwrap().unwrap();
        while let Some(c) = s.try_next().await.unwrap() {
            got.extend_from_slice(&c);
        }
        assert_eq!(got, b"hello");
        let keys: Vec<_> = blobs
            .list("1")
            .await
            .unwrap()
            .into_iter()
            .map(|l| l.key)
            .collect();
        assert_eq!(keys, ["1/a", "1/c/d"]);
        assert!(blobs.list("9").await.unwrap().is_empty());

        let out = dir.join("out");
        assert_eq!(blobs.download_to("1/a", &out).await.unwrap(), Some(5));
        assert_eq!(blobs.download_to("1/zz", &out).await.unwrap(), None);
        assert_eq!(blobs.put_file_copy("3/x", &out).await.unwrap(), 5);
        assert!(out.exists(), "copied, not moved");
        assert!(blobs.copy("1/zz", "1/yy").await.unwrap_err().is_not_found());
        blobs.delete("1/a").await.unwrap();
        blobs.delete("1/a").await.unwrap();
        assert!(blobs.get("1/a").await.unwrap().is_none());
        assert!(matches!(blobs.get("../etc").await, Err(Error::InvalidKey)));
        let _ = std::fs::remove_dir_all(dir);
    }
}
