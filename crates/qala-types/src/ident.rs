//! SQL identifiers. User input reaches SQL text only through this type.

use std::fmt;

/// PostgreSQL's `NAMEDATALEN - 1` limit.
pub const MAX_IDENT_BYTES: usize = 63;

/// An identifier from the schema cache, written into SQL quoted.
///
/// Its field is private and there is no `From<&str>`. [`fmt::Display`] always writes the
/// double-quoted, escaped form, so it is safe even when put into SQL with `format!`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ident(Box<str>);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentError {
    #[error("identifier is empty")]
    Empty,
    #[error("identifier exceeds {MAX_IDENT_BYTES} bytes")]
    TooLong,
    #[error("identifier contains a NUL character")]
    Nul,
}

impl Ident {
    /// **Called only by the `qala-db` schema cache** (checked by a `qala-it` test).
    /// `name` is a real object name read from `pg_catalog`, not user input.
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

    /// Unquoted name: for response bodies and error messages. Not for writing into SQL.
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// In the form `"name"`, with inner `"` characters doubled.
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
        // The 63-byte limit counts bytes, not characters: "ş" is 2 bytes.
        assert_eq!(
            Ident::from_catalog(&"ş".repeat(32)),
            Err(IdentError::TooLong)
        );
    }

    #[test]
    fn name_is_unquoted() {
        assert_eq!(Ident::from_catalog("Table").unwrap().name(), "Table");
    }
}
