//! The age v1 format (<https://age-encryption.org/v1>) with X25519 recipients: a header with one
//! stanza per recipient that wraps a random 16-byte file key, an HMAC over the header, then the
//! payload in 64 KiB ChaCha20-Poly1305 chunks (STREAM). Stanzas of other types written by the
//! `age` tool (scrypt, ssh, grease) are parsed and skipped.

use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD as B64;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use ring::{hkdf, hmac};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result, bech32};

pub const MAGIC: &str = "age-encryption.org/v1";
const X25519_INFO: &[u8] = b"age-encryption.org/v1/X25519";
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
const FILE_KEY: usize = 16;
const COLUMNS: usize = 64;
/// Header limits while reading (a header is small; these stop an endless one).
const MAX_LINE: usize = 4096;
const MAX_STANZAS: usize = 64;

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    SystemRandom::new()
        .fill(&mut b)
        .expect("system random source");
    b
}

struct Len32;
impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(ikm)
        .expand(&[info], Len32)
        .and_then(|okm| okm.fill(&mut out[..]))
        .expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

fn aead(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("32-byte key"))
}

fn header_mac(file_key: &[u8], header: &[u8]) -> hmac::Tag {
    let k = hkdf(file_key, b"", b"header");
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &k[..]), header)
}

/// An X25519 public key (`age1…`): who can open an archive.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Recipient(PublicKey);

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Recipient({self})")
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&bech32::encode("age", self.0.as_bytes()))
    }
}

impl FromStr for Recipient {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match bech32::decode(s.trim()) {
            Some((hrp, data)) if hrp == "age" && data.len() == 32 => {
                let mut b = [0u8; 32];
                b.copy_from_slice(&data);
                Ok(Self(PublicKey::from(b)))
            }
            _ => Err(Error::Age("not an age X25519 recipient (age1…)")),
        }
    }
}

/// Parses a comma or whitespace separated list of recipients.
pub fn parse_recipients(s: &str) -> Result<Vec<Recipient>> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|p| !p.is_empty())
        .map(str::parse)
        .collect()
}

/// An X25519 secret key (`AGE-SECRET-KEY-1…`): opens archives made for its recipient.
#[derive(Clone)]
pub struct Identity(StaticSecret);

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({})", self.recipient())
    }
}

impl Identity {
    pub fn generate() -> Self {
        let mut b = random::<32>();
        let s = StaticSecret::from(b);
        b.zeroize();
        Self(s)
    }

    pub fn recipient(&self) -> Recipient {
        Recipient(PublicKey::from(&self.0))
    }

    /// The secret in age's text form, for an identity file.
    pub fn secret(&self) -> Zeroizing<String> {
        let bytes = Zeroizing::new(self.0.to_bytes());
        Zeroizing::new(bech32::encode("age-secret-key-", &bytes[..]).to_ascii_uppercase())
    }

    fn parse(s: &str) -> Result<Self> {
        match bech32::decode(s) {
            Some((hrp, mut data)) if hrp == "age-secret-key-" && data.len() == 32 => {
                let mut b = [0u8; 32];
                b.copy_from_slice(&data);
                data.zeroize();
                let id = Self(StaticSecret::from(b));
                b.zeroize();
                Ok(id)
            }
            _ => Err(Error::Age("not an age X25519 identity (AGE-SECRET-KEY-1…)")),
        }
    }
}

/// Reads an identity file as `age-keygen` writes it: `#` comments, one key per line.
pub fn parse_identities(text: &str) -> Result<Vec<Identity>> {
    let ids = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(Identity::parse)
        .collect::<Result<Vec<_>>>()?;
    if ids.is_empty() {
        return Err(Error::Age("the identity file has no keys"));
    }
    Ok(ids)
}

/// Base64 body lines: 64 columns, the last line always shorter (empty if needed).
fn wrap(body: &[u8]) -> String {
    let b = B64.encode(body);
    let mut out = String::new();
    let mut rest = b.as_str();
    loop {
        let (line, tail) = rest.split_at(rest.len().min(COLUMNS));
        out.push_str(line);
        out.push('\n');
        if line.len() < COLUMNS {
            return out;
        }
        rest = tail;
    }
}

fn nonce(counter: u64, last: bool) -> Nonce {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = u8::from(last);
    Nonce::assume_unique_for_key(n)
}

/// Encrypts everything written to it; call [`Encryptor::finish`] to write the last chunk.
pub struct Encryptor<W: Write> {
    out: W,
    key: LessSafeKey,
    buf: Vec<u8>,
    counter: u64,
}

impl<W: Write> fmt::Debug for Encryptor<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encryptor")
            .field("chunks", &self.counter)
            .finish()
    }
}

impl<W: Write> Encryptor<W> {
    /// Writes the header for `recipients` (at least one).
    pub fn new(mut out: W, recipients: &[Recipient]) -> Result<Self> {
        if recipients.is_empty() {
            return Err(Error::Age("no recipients"));
        }
        let file_key = Zeroizing::new(random::<FILE_KEY>());
        let mut header = format!("{MAGIC}\n");
        for r in recipients {
            let eph = StaticSecret::from(random::<32>());
            let share = PublicKey::from(&eph);
            let shared = eph.diffie_hellman(&r.0);
            if !shared.was_contributory() {
                return Err(Error::Age("invalid recipient key"));
            }
            let mut salt = [0u8; 64];
            salt[..32].copy_from_slice(share.as_bytes());
            salt[32..].copy_from_slice(r.0.as_bytes());
            let wrap_key = hkdf(shared.as_bytes(), &salt, X25519_INFO);
            let mut body = file_key.to_vec();
            aead(&wrap_key)
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key([0; 12]),
                    Aad::empty(),
                    &mut body,
                )
                .map_err(|_| Error::Age("wrap"))?;
            header.push_str(&format!("-> X25519 {}\n", B64.encode(share.as_bytes())));
            header.push_str(&wrap(&body));
        }
        header.push_str("---");
        let mac = header_mac(&file_key[..], header.as_bytes());
        let payload_nonce = random::<16>();
        out.write_all(header.as_bytes())?;
        out.write_all(format!(" {}\n", B64.encode(mac.as_ref())).as_bytes())?;
        out.write_all(&payload_nonce)?;
        let key = aead(&hkdf(&file_key[..], &payload_nonce, b"payload"));
        Ok(Self {
            out,
            key,
            buf: Vec::with_capacity(CHUNK + TAG),
            counter: 0,
        })
    }

    fn seal(&mut self, last: bool) -> io::Result<()> {
        self.key
            .seal_in_place_append_tag(nonce(self.counter, last), Aad::empty(), &mut self.buf)
            .map_err(|_| io::Error::other("seal"))?;
        self.out.write_all(&self.buf)?;
        self.buf.clear();
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| io::Error::other("too many chunks"))?;
        Ok(())
    }

    /// Seals the last chunk and returns the writer.
    pub fn finish(mut self) -> io::Result<W> {
        self.seal(true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl<W: Write> Write for Encryptor<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        // A full chunk is sealed only once more data arrives: the last chunk is marked.
        if self.buf.len() == CHUNK {
            self.seal(false)?;
        }
        let n = data.len().min(CHUNK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// One line without its `\n`, at most `MAX_LINE` bytes.
fn line(r: &mut impl BufRead) -> Result<String> {
    let mut buf = Vec::new();
    r.by_ref()
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', &mut buf)?;
    if buf.pop() != Some(b'\n') {
        return Err(Error::Age("malformed header"));
    }
    String::from_utf8(buf).map_err(|_| Error::Age("malformed header"))
}

/// Decrypts an age stream for one of `identities`.
pub struct Decryptor<R: BufRead> {
    input: R,
    key: LessSafeKey,
    counter: u64,
    plain: Vec<u8>,
    pos: usize,
    done: bool,
}

impl<R: BufRead> fmt::Debug for Decryptor<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decryptor")
            .field("chunks", &self.counter)
            .finish()
    }
}

impl<R: BufRead> Decryptor<R> {
    pub fn new(mut input: R, identities: &[Identity]) -> Result<Self> {
        if line(&mut input)? != MAGIC {
            return Err(Error::Age("not an age v1 file"));
        }
        let mut header = format!("{MAGIC}\n");
        let mut stanzas: Vec<(Vec<String>, Vec<u8>)> = Vec::new();
        let mac = loop {
            let l = line(&mut input)?;
            if let Some(mac) = l.strip_prefix("--- ") {
                header.push_str("---");
                break B64
                    .decode(mac)
                    .map_err(|_| Error::Age("malformed header MAC"))?;
            }
            let args = l
                .strip_prefix("-> ")
                .ok_or(Error::Age("malformed header"))?;
            if stanzas.len() == MAX_STANZAS {
                return Err(Error::Age("too many recipients"));
            }
            header.push_str(&l);
            header.push('\n');
            let mut body = String::new();
            loop {
                let b = line(&mut input)?;
                header.push_str(&b);
                header.push('\n');
                let short = b.len() < COLUMNS;
                if b.len() > COLUMNS {
                    return Err(Error::Age("malformed stanza body"));
                }
                body.push_str(&b);
                if short {
                    break;
                }
            }
            let body = B64
                .decode(&body)
                .map_err(|_| Error::Age("malformed stanza body"))?;
            stanzas.push((args.split(' ').map(str::to_owned).collect(), body));
        };
        let mut file_key = None;
        'find: for (args, body) in &stanzas {
            if args.first().map(String::as_str) != Some("X25519") {
                continue;
            }
            let share: [u8; 32] = match (args.len(), args.get(1).map(|a| B64.decode(a))) {
                (2, Some(Ok(b))) => b
                    .try_into()
                    .map_err(|_| Error::Age("malformed X25519 stanza"))?,
                _ => return Err(Error::Age("malformed X25519 stanza")),
            };
            if body.len() != FILE_KEY + TAG {
                return Err(Error::Age("malformed X25519 stanza"));
            }
            for id in identities {
                let shared = id.0.diffie_hellman(&PublicKey::from(share));
                if !shared.was_contributory() {
                    continue;
                }
                let mut salt = [0u8; 64];
                salt[..32].copy_from_slice(&share);
                salt[32..].copy_from_slice(id.recipient().0.as_bytes());
                let wrap_key = hkdf(shared.as_bytes(), &salt, X25519_INFO);
                let mut b = Zeroizing::new(body.clone());
                if let Ok(k) = aead(&wrap_key).open_in_place(
                    Nonce::assume_unique_for_key([0; 12]),
                    Aad::empty(),
                    &mut b,
                ) {
                    file_key = Some(Zeroizing::new(k.to_vec()));
                    break 'find;
                }
            }
        }
        let file_key = file_key.ok_or(Error::NoIdentity)?;
        let k = hkdf(&file_key, b"", b"header");
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA256, &k[..]),
            header.as_bytes(),
            &mac,
        )
        .map_err(|_| Error::Age("header MAC does not match"))?;
        let mut payload_nonce = [0u8; 16];
        input.read_exact(&mut payload_nonce)?;
        let key = aead(&hkdf(&file_key, &payload_nonce, b"payload"));
        Ok(Self {
            input,
            key,
            counter: 0,
            plain: Vec::with_capacity(CHUNK + TAG),
            pos: 0,
            done: false,
        })
    }

    fn next_chunk(&mut self) -> io::Result<()> {
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, format!("age: {m}"));
        self.plain.clear();
        self.pos = 0;
        let mut n = 0;
        self.plain.resize(CHUNK + TAG, 0);
        while n < CHUNK + TAG {
            let got = self.input.read(&mut self.plain[n..])?;
            if got == 0 {
                break;
            }
            n += got;
        }
        self.plain.truncate(n);
        let last = n < CHUNK + TAG || self.input.fill_buf()?.is_empty();
        if n < TAG || (n == TAG && self.counter > 0) {
            return Err(bad("truncated payload"));
        }
        let len = self
            .key
            .open_in_place(nonce(self.counter, last), Aad::empty(), &mut self.plain)
            .map_err(|_| bad("payload is damaged or truncated"))?
            .len();
        self.plain.truncate(len);
        self.counter += 1;
        self.done = last;
        Ok(())
    }
}

impl<R: BufRead> Read for Decryptor<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.plain.len() {
            if self.done {
                return Ok(0);
            }
            self.next_chunk()?;
        }
        let n = out.len().min(self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seal(data: &[u8], r: &[Recipient]) -> Vec<u8> {
        let mut e = Encryptor::new(Vec::new(), r).unwrap();
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn open(data: &[u8], ids: &[Identity]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        Decryptor::new(data, ids)?.read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn chunk_boundaries_round_trip() {
        let id = Identity::generate();
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 7] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let sealed = seal(&data, &[id.recipient()]);
            assert_eq!(
                open(&sealed, std::slice::from_ref(&id)).unwrap(),
                data,
                "{len}"
            );
            // Dropping the last chunk (or a byte of it) is detected.
            if len > CHUNK {
                let cut = sealed.len() - (len % CHUNK).max(1) - TAG;
                assert!(
                    open(&sealed[..cut], std::slice::from_ref(&id)).is_err(),
                    "{len}"
                );
            }
        }
    }

    #[test]
    fn keys_round_trip_as_text() {
        let id = Identity::generate();
        let text = format!(
            "# created: now\n# public key: {}\n{}\n",
            id.recipient(),
            *id.secret()
        );
        let ids = parse_identities(&text).unwrap();
        assert_eq!(ids[0].recipient(), id.recipient());
        let r: Recipient = id.recipient().to_string().parse().unwrap();
        assert_eq!(r, id.recipient());
        assert!(id.recipient().to_string().starts_with("age1"));
        assert!(id.secret().starts_with("AGE-SECRET-KEY-1"));
        assert!(format!("{id:?}").starts_with("Identity(age1"));
        assert!("age1xyz".parse::<Recipient>().is_err());
        assert!(parse_identities("# nothing\n").is_err());
        assert_eq!(parse_recipients(&format!("{r}, {r}")).unwrap().len(), 2);
    }

    #[test]
    fn header_is_authenticated() {
        let id = Identity::generate();
        let sealed = seal(b"hello", &[id.recipient()]);
        let text = String::from_utf8_lossy(&sealed).into_owned();
        // An extra (unknown) stanza changes the header, so the MAC no longer matches.
        let i = text.find("---").unwrap();
        let mut forged = sealed[..i].to_vec();
        forged.extend_from_slice(b"-> grease x\n\n");
        forged.extend_from_slice(&sealed[i..]);
        assert!(matches!(open(&forged, &[id]), Err(Error::Age(_))));
    }

    /// Interoperability with the reference `age` tool when it is installed (CI installs it).
    #[test]
    fn interoperates_with_age_tool() {
        use std::process::{Command, Stdio};
        let Ok(bin) = std::env::var("QALA_TEST_AGE") else {
            assert!(
                std::env::var("QALA_REQUIRE_AGE").is_err(),
                "QALA_REQUIRE_AGE is set but QALA_TEST_AGE is not"
            );
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let id = Identity::generate();
        let key = tmp.path().join("key.txt");
        std::fs::write(&key, format!("{}\n", *id.secret())).unwrap();
        let data: Vec<u8> = (0..(CHUNK * 2 + 5)).map(|i| (i % 7) as u8).collect();

        // Ours → age.
        let sealed = tmp.path().join("ours.age");
        std::fs::write(&sealed, seal(&data, &[id.recipient()])).unwrap();
        let out = Command::new(&bin)
            .args(["-d", "-i"])
            .arg(&key)
            .arg(&sealed)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, data);

        // age → ours (age adds a grease stanza sometimes; it is skipped).
        let mut child = Command::new(&bin)
            .args(["-r", &id.recipient().to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&data).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        assert_eq!(open(&out.stdout, &[id]).unwrap(), data);
    }
}
