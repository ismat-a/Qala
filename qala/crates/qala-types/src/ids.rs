//! Birbirinin yerine geçemeyen kimlik tipleri.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Proje kimliği: meta veritabanındaki pozitif tam sayı. Rol öneki `p_<id>_` bundan türer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "i64", into = "i64")]
pub struct ProjectId(i64);

impl ProjectId {
    /// Yalnızca pozitif değerler geçerlidir.
    pub const fn new(id: i64) -> Option<Self> {
        if id > 0 { Some(Self(id)) } else { None }
    }

    pub const fn get(self) -> i64 {
        self.0
    }
}

impl TryFrom<i64> for ProjectId {
    type Error = &'static str;

    fn try_from(id: i64) -> Result<Self, Self::Error> {
        Self::new(id).ok_or("proje kimliği pozitif olmalı")
    }
}

impl From<ProjectId> for i64 {
    fn from(id: ProjectId) -> Self {
        id.0
    }
}

impl fmt::Display for ProjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

macro_rules! uuid_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            pub const fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            pub const fn as_uuid(&self) -> &Uuid {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl std::str::FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(Self)
            }
        }
    };
}

uuid_id!(
    /// Proje içindeki kullanıcı (`auth.users.id`).
    UserId
);
uuid_id!(
    /// Refresh token ailesi / oturum.
    SessionId
);
uuid_id!(
    /// API anahtarı kaydı.
    ApiKeyId
);
uuid_id!(
    /// İstek kimliği (uuidv7, D11). Üretim `qala-server`'dadır; bu crate IO yapmaz.
    RequestId
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_id_rejects_zero_and_negative() {
        assert!(ProjectId::new(0).is_none());
        assert!(ProjectId::new(-1).is_none());
        assert_eq!(ProjectId::new(42).unwrap().get(), 42);
    }

    #[test]
    fn project_id_deserialization_validates() {
        assert!(serde_json::from_str::<ProjectId>("0").is_err());
        assert_eq!(serde_json::from_str::<ProjectId>("7").unwrap().get(), 7);
        assert_eq!(
            serde_json::to_string(&ProjectId::new(7).unwrap()).unwrap(),
            "7"
        );
    }

    #[test]
    fn uuid_ids_serialize_as_plain_uuid() {
        let u = Uuid::nil();
        assert_eq!(
            serde_json::to_string(&UserId::from_uuid(u)).unwrap(),
            format!("\"{u}\"")
        );
    }
}
