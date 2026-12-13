//! Virus scanning of uploaded files: a pluggable `VirusScanner` trait and two implementations.
//!
//! - [`Clamd`]: the ClamAV daemon, `INSTREAM` protocol (TCP). Needs no key; `clamd` only has to
//!   be running (`QALA_CLAMAV=host:port`).
//! - [`Eicar`]: a local scanner that only recognizes the EICAR test string; for development and
//!   tests (`QALA_SCAN=eicar`). Provides no real protection.
//!
//! The scan runs after the file is written to a temporary location and before the record is
//! inserted. Malicious content gets `422`; if the scanner is unreachable the upload is rejected
//! with `503` (fail closed).

use std::fmt;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Scan result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    /// Signature name (e.g. `Eicar-Signature`).
    Infected(String),
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("scanner unreachable: {0}")]
    Io(#[from] std::io::Error),
    #[error("scanner did not respond")]
    Timeout,
    #[error("scanner error: {0}")]
    Scanner(String),
}

pub type ScanFuture<'a> = Pin<Box<dyn Future<Output = Result<Verdict, ScanError>> + Send + 'a>>;

/// File scanner. Implementations only read the file.
pub trait VirusScanner: Send + Sync + fmt::Debug {
    /// Name shown in logs.
    fn name(&self) -> &'static str;
    fn scan<'a>(&'a self, path: &'a Path) -> ScanFuture<'a>;
}

/// ClamAV `clamd` client.
#[derive(Debug, Clone)]
pub struct Clamd {
    addr: String,
    timeout: Duration,
}

/// The default `StreamMaxLength` of `clamd` is 25 MB; the chunk size is independent of it.
const CHUNK: usize = 64 * 1024;
const MAX_REPLY: usize = 4096;

impl Clamd {
    pub fn new(addr: impl Into<String>, timeout: Duration) -> Self {
        Self {
            addr: addr.into(),
            timeout,
        }
    }

    async fn instream(&self, path: &Path) -> Result<Verdict, ScanError> {
        let mut file = tokio::fs::File::open(path).await?;
        let mut sock = tokio::net::TcpStream::connect(&self.addr).await?;
        sock.write_all(b"zINSTREAM\0").await?;
        let mut buf = vec![0; CHUNK];
        loop {
            let n = file.read(&mut buf).await?;
            let len = u32::try_from(n).map_err(|_| ScanError::Scanner("chunk too large".into()))?;
            sock.write_all(&len.to_be_bytes()).await?;
            if n == 0 {
                break;
            }
            sock.write_all(&buf[..n]).await?;
        }
        sock.flush().await?;
        let mut reply = Vec::new();
        (&mut sock)
            .take(MAX_REPLY as u64)
            .read_to_end(&mut reply)
            .await?;
        parse_reply(&reply)
    }
}

/// `stream: OK`, `stream: <signature> FOUND`, `<text> ERROR` (NUL at the end).
fn parse_reply(raw: &[u8]) -> Result<Verdict, ScanError> {
    let s = String::from_utf8_lossy(raw);
    let s = s.trim_end_matches(['\0', '\n', '\r']).trim();
    let body = s.strip_prefix("stream:").map_or(s, str::trim);
    if body == "OK" {
        return Ok(Verdict::Clean);
    }
    if let Some(sig) = body.strip_suffix(" FOUND") {
        let sig: String = sig.chars().filter(|c| !c.is_control()).take(200).collect();
        return Ok(Verdict::Infected(sig.trim().to_owned()));
    }
    let msg: String = body.chars().filter(|c| !c.is_control()).take(200).collect();
    Err(ScanError::Scanner(if msg.is_empty() {
        "empty reply".into()
    } else {
        msg
    }))
}

impl VirusScanner for Clamd {
    fn name(&self) -> &'static str {
        "clamav"
    }

    fn scan<'a>(&'a self, path: &'a Path) -> ScanFuture<'a> {
        Box::pin(async move {
            tokio::time::timeout(self.timeout, self.instream(path))
                .await
                .map_err(|_| ScanError::Timeout)?
        })
    }
}

/// The EICAR standard antivirus test string (harmless; all scanners recognize it). It is joined
/// from two parts at run time, so it never appears contiguously in the source or the binary and
/// Qala itself is not flagged by antivirus software.
pub fn eicar() -> Vec<u8> {
    [
        &br"X5O!P%@AP[4\PZX54(P^)7CC)7}$"[..],
        b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat()
}

/// Only recognizes the EICAR test string: a file that starts with it counts as malicious.
#[derive(Debug, Clone, Copy, Default)]
pub struct Eicar;

impl VirusScanner for Eicar {
    fn name(&self) -> &'static str {
        "eicar"
    }

    fn scan<'a>(&'a self, path: &'a Path) -> ScanFuture<'a> {
        Box::pin(async move {
            let sig = eicar();
            let mut head = vec![0; sig.len()];
            let mut f = tokio::fs::File::open(path).await?;
            let mut got = 0;
            while got < head.len() {
                let n = f.read(&mut head[got..]).await?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            Ok(if head[..got] == sig[..] {
                Verdict::Infected("Eicar-Test-Signature".into())
            } else {
                Verdict::Clean
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_parse() {
        assert_eq!(parse_reply(b"stream: OK\0").unwrap(), Verdict::Clean);
        assert_eq!(
            parse_reply(b"stream: Win.Test.EICAR_HDB-1 FOUND\0").unwrap(),
            Verdict::Infected("Win.Test.EICAR_HDB-1".into())
        );
        assert!(matches!(
            parse_reply(b"INSTREAM size limit exceeded. ERROR\0"),
            Err(ScanError::Scanner(_))
        ));
        assert!(matches!(parse_reply(b""), Err(ScanError::Scanner(_))));
    }

    /// A fake `clamd` that speaks the protocol: collects the stream, FOUND if it contains EICAR.
    async fn fake_clamd(listener: tokio::net::TcpListener) {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut cmd = [0u8; 10];
                s.read_exact(&mut cmd).await.unwrap();
                assert_eq!(&cmd, b"zINSTREAM\0");
                let mut data = Vec::new();
                loop {
                    let mut len = [0u8; 4];
                    s.read_exact(&mut len).await.unwrap();
                    let n = u32::from_be_bytes(len) as usize;
                    if n == 0 {
                        break;
                    }
                    let mut chunk = vec![0; n];
                    s.read_exact(&mut chunk).await.unwrap();
                    data.extend_from_slice(&chunk);
                }
                let sig = eicar();
                let found = data.windows(sig.len()).any(|w| w == sig);
                let reply: &[u8] = if found {
                    b"stream: Eicar-Signature FOUND\0"
                } else {
                    b"stream: OK\0"
                };
                s.write_all(reply).await.unwrap();
            });
        }
    }

    #[tokio::test]
    async fn clamd_and_eicar_scanners() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(fake_clamd(listener));
        let dir = std::env::temp_dir().join(format!("qala-scan-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let clean = dir.join("clean");
        // A large clean file split into several chunks.
        std::fs::write(&clean, vec![b'a'; CHUNK * 3 + 17]).unwrap();
        let bad = dir.join("eicar");
        std::fs::write(&bad, eicar()).unwrap();

        let c = Clamd::new(addr, Duration::from_secs(5));
        assert_eq!(c.scan(&clean).await.unwrap(), Verdict::Clean);
        assert!(matches!(c.scan(&bad).await.unwrap(), Verdict::Infected(_)));
        assert_eq!(Eicar.scan(&clean).await.unwrap(), Verdict::Clean);
        assert!(matches!(
            Eicar.scan(&bad).await.unwrap(),
            Verdict::Infected(_)
        ));
        // An unreachable scanner returns an error (the upload fails closed).
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap().to_string();
        drop(dead);
        assert!(
            Clamd::new(dead_addr, Duration::from_secs(5))
                .scan(&clean)
                .await
                .is_err()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
