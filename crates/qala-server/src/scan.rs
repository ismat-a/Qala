//! Yüklenen dosyalarda virüs taraması: takılabilir `VirusScanner` arayüzü ve iki uygulama.
//!
//! - [`Clamd`]: ClamAV daemon'u, `INSTREAM` protokolü (TCP). Anahtar gerektirmez; `clamd`'in
//!   çalışıyor olması yeter (`QALA_CLAMAV=host:port`).
//! - [`Eicar`]: yalnızca EICAR test dizesini tanıyan yerel tarayıcı; geliştirme ve testler için
//!   (`QALA_SCAN=eicar`). Gerçek koruma sağlamaz.
//!
//! Tarama, dosya geçici yere yazıldıktan sonra ve kayıt eklenmeden önce çalışır. Zararlı içerik
//! `422`; tarayıcıya ulaşılamazsa yükleme `503` ile reddedilir (kapalı başarısızlık).

use std::fmt;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Tarama sonucu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    /// İmza adı (ör. `Eicar-Signature`).
    Infected(String),
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("tarayıcıya ulaşılamadı: {0}")]
    Io(#[from] std::io::Error),
    #[error("tarayıcı yanıt vermedi")]
    Timeout,
    #[error("tarayıcı hatası: {0}")]
    Scanner(String),
}

pub type ScanFuture<'a> = Pin<Box<dyn Future<Output = Result<Verdict, ScanError>> + Send + 'a>>;

/// Dosya tarayıcısı. Uygulama dosyayı yalnızca okur.
pub trait VirusScanner: Send + Sync + fmt::Debug {
    /// Günlüklerde görünen ad.
    fn name(&self) -> &'static str;
    fn scan<'a>(&'a self, path: &'a Path) -> ScanFuture<'a>;
}

/// ClamAV `clamd` istemcisi.
#[derive(Debug, Clone)]
pub struct Clamd {
    addr: String,
    timeout: Duration,
}

/// `clamd`'in varsayılan `StreamMaxLength`'i 25 MB'tır; parça boyutu bundan bağımsız.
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
            let len = u32::try_from(n).map_err(|_| ScanError::Scanner("parça çok büyük".into()))?;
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

/// `stream: OK`, `stream: <imza> FOUND`, `<metin> ERROR` (sonda NUL).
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
        "boş yanıt".into()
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

/// EICAR standart antivirüs test dizesi (zararsız; tüm tarayıcılar tanır). İki parçadan
/// çalışma anında birleşir; kaynakta ve ikili dosyada bitişik durmaz, Qala'nın kendisi
/// antivirüslere takılmaz.
pub fn eicar() -> Vec<u8> {
    [
        &br"X5O!P%@AP[4\PZX54(P^)7CC)7}$"[..],
        b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat()
}

/// Yalnızca EICAR test dizesini tanır: dosya bu diziyle başlıyorsa zararlı sayılır.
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

    /// Protokolü uygulayan sahte `clamd`: akışı toplar, EICAR içeriyorsa FOUND.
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
        let clean = dir.join("temiz");
        // Birden çok parçaya bölünen büyük temiz dosya.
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
        // Ulaşılamayan tarayıcı hata verir (yükleme kapalı başarısız olur).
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
