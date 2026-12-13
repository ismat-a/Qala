//! Id types that cannot be used in place of one another.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Project id: a positive integer in the meta database. The role prefix `p_<id>_` derives from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "i64", into = "i64")]
pub struct ProjectId(i64);

impl ProjectId {
    /// Only positive values are valid.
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
        Self::new(id).ok_or("project id must be positive")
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
    /// A user within a project (`auth.users.id`).
    UserId
);
uuid_id!(
    /// Refresh token family / session.
    SessionId
);
uuid_id!(
    /// API key record.
    ApiKeyId
);
uuid_id!(
    /// Request id (uuidv7, D11). It is generated in `qala-server`; this crate does no IO.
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
