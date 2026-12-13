//! Project roles. Role names are derived only from the project id and cannot be written by hand.

use std::fmt;

use crate::ident::write_quoted;
use crate::ids::ProjectId;

/// PostgreSQL role name. Its constructor is not exposed outside this module.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoleName(Box<str>);

impl RoleName {
    fn project(id: ProjectId, suffix: &str) -> Self {
        Self(format!("p_{}_{suffix}", id.get()).into())
    }

    /// Unquoted name (e.g. `p_42_anon`): for logs and comparisons.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The form written into SQL: `"p_42_anon"`.
impl fmt::Display for RoleName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_quoted(f, &self.0)
    }
}

/// Roles used by the API path. `owner`, `migrator` and `system` are not here:
/// request-handling code cannot reach a migration or system role through this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectRoles {
    project: ProjectId,
    login: RoleName,
    anon: RoleName,
    user: RoleName,
    service: RoleName,
    sql: RoleName,
}

impl ProjectRoles {
    pub fn for_project(id: ProjectId) -> Self {
        Self {
            project: id,
            login: RoleName::project(id, "login"),
            anon: RoleName::project(id, "anon"),
            user: RoleName::project(id, "user"),
            service: RoleName::project(id, "service"),
            sql: RoleName::project(id, "sql"),
        }
    }

    pub fn project(&self) -> ProjectId {
        self.project
    }
    /// Login role of the pool connection (a member of anon/user/service).
    pub fn login(&self) -> &RoleName {
        &self.login
    }
    pub fn anon(&self) -> &RoleName {
        &self.anon
    }
    pub fn user(&self) -> &RoleName {
        &self.user
    }
    /// `BYPASSRLS`; only with a verified, scoped service key.
    pub fn service(&self) -> &RoleName {
        &self.service
    }
    /// Separate login role for free-form SQL; it is a member of no role.
    pub fn sql(&self) -> &RoleName {
        &self.sql
    }
}

/// Provisioning and migration roles. Only `qala-tenant` uses them;
/// request-handling code has no need for this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRoles {
    owner: RoleName,
    migrator: RoleName,
    system: RoleName,
}

impl AdminRoles {
    pub fn for_project(id: ProjectId) -> Self {
        Self {
            owner: RoleName::project(id, "owner"),
            migrator: RoleName::project(id, "migrator"),
            system: RoleName::project(id, "system"),
        }
    }

    /// Owner of user objects; granted only to the migrator.
    pub fn owner(&self) -> &RoleName {
        &self.owner
    }
    /// `LOGIN` only for the duration of a migration.
    pub fn migrator(&self) -> &RoleName {
        &self.migrator
    }
    /// Owner of the `auth`, `storage` and `qala` schemas.
    pub fn system(&self) -> &RoleName {
        &self.system
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_design() {
        let id = ProjectId::new(42).unwrap();
        let r = ProjectRoles::for_project(id);
        let names = [r.login(), r.anon(), r.user(), r.service(), r.sql()].map(RoleName::as_str);
        assert_eq!(
            names,
            [
                "p_42_login",
                "p_42_anon",
                "p_42_user",
                "p_42_service",
                "p_42_sql"
            ]
        );
        let a = AdminRoles::for_project(id);
        let names = [a.owner(), a.migrator(), a.system()].map(RoleName::as_str);
        assert_eq!(names, ["p_42_owner", "p_42_migrator", "p_42_system"]);
        assert_eq!(r.anon().to_string(), r#""p_42_anon""#);
    }

    #[test]
    fn longest_name_fits_postgres_limit() {
        let a = AdminRoles::for_project(ProjectId::new(i64::MAX).unwrap());
        assert!(a.migrator().as_str().len() <= crate::ident::MAX_IDENT_BYTES);
    }
}
