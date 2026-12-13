//! SQL tanımlayıcıları. Kullanıcı girdisi SQL metnine yalnızca bu tip üzerinden girer.

use std::fmt;

/// PostgreSQL'in `NAMEDATALEN - 1` sınırı.
pub const MAX_IDENT_BYTES: usize = 63;

/// Şema önbelleğinden gelen, alıntılanarak SQL'e yazılan tanımlayıcı.
///
/// Alanı gizlidir; `From<&str>` yoktur. [`fmt::Display`] her zaman çift tırnaklı ve
/// kaçışlı biçimi yazar, bu yüzden `format!` ile SQL'e girdiğinde de güvenlidir.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ident(Box<str>);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentError {
    #[error("tanımlayıcı boş")]
    Empty,
    #[error("tanımlayıcı {MAX_IDENT_BYTES} baytı aşıyor")]
    TooLong,
    #[error("tanımlayıcı NUL karakteri içeriyor")]
    Nul,
}

impl Ident {
    /// **Yalnızca `qala-db` şema önbelleği çağırır** (`qala-it` testi denetler).
    /// `name`, `pg_catalog`'dan okunmuş gerçek nesne adıdır; kullanıcı girdisi değildir.
    pub fn from_catalog(name: &str) -> Result<Self, IdentError> {
        if name.is_empty() {
            return Err(IdentError::Empty);
        }
        if name.len() > MAX_IDENT_BYTES {
            return Err(IdentError::TooLong);
        }
        if name.contains('\0') {
            return Err(IdentError::Nul);
        }
        Ok(Self(name.into()))
    }

    /// Alıntısız ad: yanıt gövdeleri ve hata mesajları için. SQL'e yazmak için kullanılmaz.
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// `"ad"` biçiminde, içteki `"` karakterleri iki kez yazılarak.
pub(crate) fn write_quoted(f: &mut fmt::Formatter<'_>, name: &str) -> fmt::Result {
    f.write_str("\"")?;
    for (i, part) in name.split('"').enumerate() {
        if i > 0 {
            f.write_str("\"\"")?;
        }
        f.write_str(part)?;
    }
    f.write_str("\"")
}

impl fmt::Display for Ident {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_quoted(f, &self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_quotes_and_escapes() {
        assert_eq!(
            Ident::from_catalog("notes").unwrap().to_string(),
            r#""notes""#
        );
        assert_eq!(
            Ident::from_catalog(r#"a"; DROP TABLE x; --"#)
                .unwrap()
                .to_string(),
            r#""a""; DROP TABLE x; --""#
        );
        assert_eq!(
            Ident::from_catalog(r#""""#).unwrap().to_string(),
            r#""""""""#
        );
    }

    #[test]
    fn rejects_invalid_names() {
        assert_eq!(Ident::from_catalog(""), Err(IdentError::Empty));
        assert_eq!(Ident::from_catalog("a\0b"), Err(IdentError::Nul));
        assert_eq!(
            Ident::from_catalog(&"x".repeat(64)),
            Err(IdentError::TooLong)
        );
        assert!(Ident::from_catalog(&"x".repeat(63)).is_ok());
        // 63 bayt sınırı karakter değil bayt sayar: "ş" 2 bayttır.
        assert_eq!(
            Ident::from_catalog(&"ş".repeat(32)),
            Err(IdentError::TooLong)
        );
    }

    #[test]
    fn name_is_unquoted() {
        assert_eq!(Ident::from_catalog("Tablo").unwrap().name(), "Tablo");
    }
}
