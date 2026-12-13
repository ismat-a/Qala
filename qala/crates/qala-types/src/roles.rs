//! Proje rolleri. Rol adları yalnızca proje kimliğinden türetilir, elle yazılamaz.

use std::fmt;

use crate::ident::write_quoted;
use crate::ids::ProjectId;

/// PostgreSQL rol adı. Kurucusu bu modülün dışına açık değildir.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoleName(Box<str>);

impl RoleName {
    fn project(id: ProjectId, suffix: &str) -> Self {
        Self(format!("p_{}_{suffix}", id.get()).into())
    }

    /// Alıntısız ad (ör. `p_42_anon`): log ve karşılaştırma için.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// SQL'e yazıldığı biçim: `"p_42_anon"`.
impl fmt::Display for RoleName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_quoted(f, &self.0)
    }
}

/// API yolunun kullandığı roller. `owner`, `migrator` ve `system` burada yoktur:
/// istek işleyen kod bu tiple migration veya sistem rolüne ulaşamaz.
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
    /// Havuz bağlantısının login rolü (anon/user/service üyesi).
    pub fn login(&self) -> &RoleName {
        &self.login
    }
    pub fn anon(&self) -> &RoleName {
        &self.anon
    }
    pub fn user(&self) -> &RoleName {
        &self.user
    }
    /// `BYPASSRLS`; yalnızca doğrulanmış, kapsamlı servis anahtarıyla.
    pub fn service(&self) -> &RoleName {
        &self.service
    }
    /// Serbest SQL'in ayrı login rolü; hiçbir role üye değildir.
    pub fn sql(&self) -> &RoleName {
        &self.sql
    }
}

/// Provisioning ve migration rolleri. Yalnızca `qala-tenant` kullanır;
/// istek işleyen kodun bu tipe ihtiyacı yoktur.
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

    /// Kullanıcı nesnelerinin sahibi; yalnızca migrator'a verilir.
    pub fn owner(&self) -> &RoleName {
        &self.owner
    }
    /// Yalnızca migration süresince `LOGIN`.
    pub fn migrator(&self) -> &RoleName {
        &self.migrator
    }
    /// `auth`, `storage`, `qala` şemalarının sahibi.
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
