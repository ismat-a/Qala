//! WebAuthn'ın kullandığı kadar CBOR (RFC 8949): tamsayı, bayt / metin dizisi, dizi, harita,
//! basit değerler. Belirsiz uzunluk ve etiketler reddedilir (CTAP2 kanonik CBOR'u kullanmaz).

use crate::Error;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

impl Value {
    pub fn get_int(&self, key: i128) -> Option<&Value> {
        self.map()?
            .iter()
            .find(|(k, _)| *k == Value::Int(key))
            .map(|(_, v)| v)
    }

    pub fn get_text(&self, key: &str) -> Option<&Value> {
        self.map()?
            .iter()
            .find(|(k, _)| matches!(k, Value::Text(t) if t == key))
            .map(|(_, v)| v)
    }

    pub fn map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }

    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    pub fn int(&self) -> Option<i128> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
}

const MAX_DEPTH: usize = 16;
const MAX_ITEMS: u64 = 1024;

/// Baştaki tek değeri çözer; değer ve tükettiği bayt sayısı döner (arkası çağırana kalır).
pub fn decode_prefix(input: &[u8]) -> Result<(Value, usize), Error> {
    let mut d = Decoder { buf: input, pos: 0 };
    let v = d.value(0)?;
    Ok((v, d.pos))
}

/// Girdinin tamamı tek bir değer olmalı.
pub fn decode(input: &[u8]) -> Result<Value, Error> {
    let (v, n) = decode_prefix(input)?;
    if n != input.len() {
        return Err(Error::Malformed("CBOR sonunda fazladan bayt"));
    }
    Ok(v)
}

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Decoder<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.buf.len())
            .ok_or(Error::Malformed("CBOR kısa"))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn arg(&mut self, info: u8) -> Result<u64, Error> {
        Ok(match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.take(1)?[0]),
            25 => u64::from(u16::from_be_bytes(
                self.take(2)?.try_into().unwrap_or_default(),
            )),
            26 => u64::from(u32::from_be_bytes(
                self.take(4)?.try_into().unwrap_or_default(),
            )),
            27 => u64::from_be_bytes(self.take(8)?.try_into().unwrap_or_default()),
            _ => return Err(Error::Malformed("CBOR belirsiz uzunluk desteklenmez")),
        })
    }

    fn len(&mut self, info: u8) -> Result<usize, Error> {
        let n = self.arg(info)?;
        usize::try_from(n)
            .ok()
            .filter(|n| *n <= self.buf.len())
            .ok_or(Error::Malformed("CBOR uzunluk"))
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Malformed("CBOR çok derin"));
        }
        let b = self.take(1)?[0];
        let (major, info) = (b >> 5, b & 0x1f);
        Ok(match major {
            0 => Value::Int(i128::from(self.arg(info)?)),
            1 => Value::Int(-1 - i128::from(self.arg(info)?)),
            2 => {
                let n = self.len(info)?;
                Value::Bytes(self.take(n)?.to_vec())
            }
            3 => {
                let n = self.len(info)?;
                let s = std::str::from_utf8(self.take(n)?)
                    .map_err(|_| Error::Malformed("CBOR metni UTF-8 değil"))?;
                Value::Text(s.to_owned())
            }
            4 => {
                let n = self.arg(info)?;
                if n > MAX_ITEMS {
                    return Err(Error::Malformed("CBOR dizi çok uzun"));
                }
                let mut v = Vec::new();
                for _ in 0..n {
                    v.push(self.value(depth + 1)?);
                }
                Value::Array(v)
            }
            5 => {
                let n = self.arg(info)?;
                if n > MAX_ITEMS {
                    return Err(Error::Malformed("CBOR harita çok uzun"));
                }
                let mut m: Vec<(Value, Value)> = Vec::new();
                for _ in 0..n {
                    let k = self.value(depth + 1)?;
                    let v = self.value(depth + 1)?;
                    if m.iter().any(|(x, _)| *x == k) {
                        return Err(Error::Malformed("CBOR haritada tekrar eden anahtar"));
                    }
                    m.push((k, v));
                }
                Value::Map(m)
            }
            7 => match info {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                22 | 23 => Value::Null,
                _ => {
                    return Err(Error::Malformed(
                        "CBOR kayan nokta / basit değer desteklenmez",
                    ));
                }
            },
            _ => return Err(Error::Malformed("CBOR etiketi desteklenmez")),
        })
    }
}

/// Testler ve yazılım doğrulayıcısı için kodlayıcı.
#[cfg(any(test, feature = "soft-authenticator"))]
pub fn encode(v: &Value, out: &mut Vec<u8>) {
    fn head(major: u8, n: u64, out: &mut Vec<u8>) {
        let m = major << 5;
        if n < 24 {
            out.push(m | n as u8);
        } else if n <= 0xff {
            out.extend([m | 24, n as u8]);
        } else if n <= 0xffff {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        } else if n <= 0xffff_ffff {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes());
        } else {
            out.push(m | 27);
            out.extend(n.to_be_bytes());
        }
    }
    match v {
        Value::Int(i) if *i >= 0 => head(0, *i as u64, out),
        Value::Int(i) => head(1, (-1 - *i) as u64, out),
        Value::Bytes(b) => {
            head(2, b.len() as u64, out);
            out.extend(b);
        }
        Value::Text(t) => {
            head(3, t.len() as u64, out);
            out.extend(t.as_bytes());
        }
        Value::Array(a) => {
            head(4, a.len() as u64, out);
            for x in a {
                encode(x, out);
            }
        }
        Value::Map(m) => {
            head(5, m.len() as u64, out);
            for (k, x) in m {
                encode(k, out);
                encode(x, out);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_limits() {
        let v = Value::Map(vec![
            (Value::Int(1), Value::Int(2)),
            (Value::Int(3), Value::Int(-7)),
            (Value::Int(-2), Value::Bytes(vec![0; 300])),
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (
                Value::Text("a".into()),
                Value::Array(vec![Value::Bool(true), Value::Null]),
            ),
        ]);
        let mut b = Vec::new();
        encode(&v, &mut b);
        assert_eq!(decode(&b).unwrap(), v);
        assert_eq!(v.get_int(3).unwrap().int(), Some(-7));
        assert_eq!(v.get_text("fmt").unwrap().text(), Some("none"));
        // Arkasında bayt
        let mut c = b.clone();
        c.push(0);
        assert!(decode(&c).is_err());
        assert_eq!(decode_prefix(&c).unwrap().1, b.len());
        // Kısa, belirsiz uzunluk, tekrar eden anahtar, aşırı uzunluk
        assert!(decode(&b[..b.len() - 1]).is_err());
        assert!(decode(&[0x5f]).is_err());
        assert!(decode(&[0xa2, 0x01, 0x01, 0x01, 0x02]).is_err());
        assert!(decode(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        let deep = [0x81u8; 40];
        assert!(decode(&deep).is_err());
    }
}
