//! Backup archives. A backup directory is packed into one file: a tar stream, gzip-compressed,
//! and (unless the operator explicitly opts out) encrypted to one or more
//! [age](https://age-encryption.org/v1) X25519 recipients. The output can be decrypted with the
//! `age` tool (`age -d -i key.txt backup.tar.gz.age | tar xz`), and archives made by `age` are
//! read back.
//!
//! Only the recipient's public key is needed to make a backup; the identity (secret key) is
//! needed only to restore, so it can stay off the server that takes the backups.

pub mod age;
mod bech32;

use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Component, Path};

pub use age::{Identity, Recipient};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    #[error("age: {0}")]
    Age(&'static str),
    #[error("no identity matches this archive")]
    NoIdentity,
    #[error("archive: {0}")]
    Archive(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// File name suffix for an archive.
pub fn extension(encrypted: bool) -> &'static str {
    if encrypted { ".tar.gz.age" } else { ".tar.gz" }
}

/// Packs the regular files under `dir` (recursively) into `out`. With recipients the gzip stream
/// is encrypted; returns the number of files.
pub fn pack(dir: &Path, out: impl Write, recipients: &[Recipient]) -> Result<u64> {
    if recipients.is_empty() {
        pack_into(dir, out)
    } else {
        let mut w = age::Encryptor::new(out, recipients)?;
        let n = pack_into(dir, &mut w)?;
        w.finish()?;
        Ok(n)
    }
}

fn pack_into(dir: &Path, out: impl Write) -> Result<u64> {
    let gz = flate2::write::GzEncoder::new(out, flate2::Compression::default());
    let mut tar = tar::Builder::new(gz);
    tar.follow_symlinks(false);
    let mut files = 0;
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        let mut entries = std::fs::read_dir(&d)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let path = e.path();
            let kind = e.file_type()?;
            let rel = path
                .strip_prefix(dir)
                .map_err(|_| Error::Archive("path".into()))?;
            if kind.is_dir() {
                todo.push(path);
            } else if kind.is_file() {
                tar.append_path_with_name(&path, rel)?;
                files += 1;
            } else {
                return Err(Error::Archive(format!(
                    "{} is not a regular file",
                    rel.display()
                )));
            }
        }
    }
    tar.into_inner()?.finish()?.flush()?;
    Ok(files)
}

/// Unpacks an archive into the empty directory `dir`. An encrypted archive needs a matching
/// identity. Only plain files and directories with relative paths are accepted.
pub fn unpack(input: impl Read, identities: &[Identity], dir: &Path) -> Result<u64> {
    let mut input = BufReader::new(input);
    let head = input.fill_buf()?;
    if head.starts_with(age::MAGIC.as_bytes()) {
        let r = age::Decryptor::new(input, identities)?;
        unpack_from(r, dir)
    } else if head.starts_with(&[0x1f, 0x8b]) {
        unpack_from(input, dir)
    } else {
        Err(Error::Archive(
            "not a backup archive (expected age or gzip)".into(),
        ))
    }
}

fn unpack_from(input: impl Read, dir: &Path) -> Result<u64> {
    std::fs::create_dir_all(dir)?;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(input));
    let mut files = 0;
    for entry in tar.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        if !path.components().all(|c| matches!(c, Component::Normal(_))) {
            return Err(Error::Archive(format!("unsafe path {}", path.display())));
        }
        match entry.header().entry_type() {
            tar::EntryType::Regular => {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(dir.join(parent))?;
                }
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(dir.join(&path))?;
                io::copy(&mut entry, &mut f)?;
                files += 1;
            }
            tar::EntryType::Directory => std::fs::create_dir_all(dir.join(&path))?,
            _ => {
                return Err(Error::Archive(format!(
                    "{} is not a regular file",
                    path.display()
                )));
            }
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(dir: &Path) {
        std::fs::create_dir_all(dir.join("data")).unwrap();
        std::fs::write(dir.join("manifest.json"), b"{\"format\":\"qala-backup\"}").unwrap();
        std::fs::write(dir.join("data/0001.bin"), vec![7u8; 200_000]).unwrap();
        std::fs::create_dir_all(dir.join("files")).unwrap();
        std::fs::write(dir.join("files/empty"), b"").unwrap();
    }

    fn same(a: &Path, b: &Path) {
        for f in ["manifest.json", "data/0001.bin", "files/empty"] {
            assert_eq!(
                std::fs::read(a.join(f)).unwrap(),
                std::fs::read(b.join(f)).unwrap()
            );
        }
    }

    #[test]
    fn round_trips_plain_and_encrypted() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        tree(&src);
        let (id1, id2) = (Identity::generate(), Identity::generate());

        let mut plain = Vec::new();
        assert_eq!(pack(&src, &mut plain, &[]).unwrap(), 3);
        assert!(plain.len() < 200_000, "compressed");
        unpack(&plain[..], &[], &tmp.path().join("p")).unwrap();
        same(&src, &tmp.path().join("p"));

        let mut sealed = Vec::new();
        pack(&src, &mut sealed, &[id1.recipient(), id2.recipient()]).unwrap();
        assert!(sealed.starts_with(age::MAGIC.as_bytes()));
        // Either recipient can open it; a stranger cannot, and neither can a plain reader.
        unpack(
            &sealed[..],
            std::slice::from_ref(&id2),
            &tmp.path().join("e"),
        )
        .unwrap();
        same(&src, &tmp.path().join("e"));
        assert!(matches!(
            unpack(&sealed[..], &[Identity::generate()], &tmp.path().join("x")),
            Err(Error::NoIdentity)
        ));
        // Any flipped byte in the payload is caught.
        let mut bad = sealed.clone();
        let i = bad.len() - 100;
        bad[i] ^= 1;
        assert!(unpack(&bad[..], &[id1], &tmp.path().join("y")).is_err());
    }

    #[test]
    fn refuses_unsafe_entries() {
        let mut buf = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut buf, flate2::Compression::fast());
            let mut t = tar::Builder::new(gz);
            let mut h = tar::Header::new_gnu();
            h.set_size(1);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            // `set_path` refuses `..`, so write the raw name.
            h.as_old_mut().name[..9].copy_from_slice(b"../escape");
            h.set_cksum();
            t.append(&h, &b"x"[..]).unwrap();
            t.into_inner().unwrap().finish().unwrap();
        }
        let tmp = tempfile::tempdir().unwrap();
        assert!(unpack(&buf[..], &[], &tmp.path().join("out")).is_err());
        assert!(!tmp.path().join("escape").exists());
    }
}
