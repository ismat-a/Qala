//! İstek bağlamı. Bağlamın durumu (anon / oturumlu / servis) veritabanı rolünü belirler;
//! rol hiçbir zaman istemcinin gönderdiği bir claim'den okunmaz.

use qala_types::{ApiKeyId, ProjectId, ProjectRoles, RequestId, RoleName, UserId, VerifiedClaims};

use crate::error::DbError;

mod sealed {
    pub trait Sealed {}
}

/// Bağlam durumu. Mühürlüdür: başka crate kendi durumunu tanımlayıp
/// keyfi bir role (ör. `service`) geçemez.
pub trait RoleState: sealed::Sealed + Send + Sync {
    /// Transaction'ın geçeceği rol.
    fn role<'r>(&self, roles: &'r ProjectRoles) -> &'r RoleName;
    /// `request.jwt.claims` değeri; `None` boş metin olarak yazılır. `auth.uid()` boş metni
    /// jsonb'ye çevirmeden önce NULL'a indirger, bu yüzden NULL döner.
    fn claims_json(&self) -> Option<String>;
}

/// `pk_` anahtarıyla gelen, oturumsuz istek.
#[derive(Debug, Clone, Copy)]
pub struct Anon;

/// Geçerli JWT'si olan kullanıcı.
#[derive(Debug, Clone)]
pub struct Authed {
    claims: VerifiedClaims,
}

/// Doğrulanmış, kapsamlı `sk_` anahtarı. `BYPASSRLS` rolüne geçer.
#[derive(Debug, Clone)]
pub struct Service {
    project: ProjectId,
    key: ApiKeyId,
}

impl Service {
    /// **Yalnızca anahtar doğrulayıcısı (`qala-auth`) çağırır** (`qala-it` testi denetler),
    /// anahtarın hash'i, projesi, kapsamı ve süresi doğrulandıktan sonra.
    pub fn from_verified_key(project: ProjectId, key: ApiKeyId) -> Self {
        Self { project, key }
    }

    pub fn key(&self) -> ApiKeyId {
        self.key
    }
}

impl sealed::Sealed for Anon {}
impl sealed::Sealed for Authed {}
impl sealed::Sealed for Service {}

impl RoleState for Anon {
    fn role<'r>(&self, roles: &'r ProjectRoles) -> &'r RoleName {
        roles.anon()
    }
    fn claims_json(&self) -> Option<String> {
        None
    }
}

impl RoleState for Authed {
    fn role<'r>(&self, roles: &'r ProjectRoles) -> &'r RoleName {
        roles.user()
    }
    fn claims_json(&self) -> Option<String> {
        // `role` claim'i bilerek yazılmaz.
        Some(
            serde_json::json!({
                "sub": self.claims.sub(),
                "aud": self.claims.project().to_string(),
                "tv": self.claims.tv(),
            })
            .to_string(),
        )
    }
}

impl RoleState for Service {
    fn role<'r>(&self, roles: &'r ProjectRoles) -> &'r RoleName {
        roles.service()
    }
    fn claims_json(&self) -> Option<String> {
        None
    }
}

/// Bir isteğin bağlamı. Kurucular proje eşleşmesini denetler.
#[derive(Debug, Clone)]
pub struct Ctx<S: RoleState> {
    project: ProjectId,
    request_id: Option<RequestId>,
    state: S,
}

impl Ctx<Anon> {
    pub fn anon(project: ProjectId) -> Self {
        Self {
            project,
            request_id: None,
            state: Anon,
        }
    }
}

impl Ctx<Authed> {
    /// Token başka projeye aitse reddedilir.
    pub fn authed(project: ProjectId, claims: VerifiedClaims) -> Result<Self, DbError> {
        if claims.project() != project {
            return Err(DbError::ProjectMismatch {
                ctx: claims.project(),
                pool: project,
            });
        }
        Ok(Self {
            project,
            request_id: None,
            state: Authed { claims },
        })
    }

    pub fn user(&self) -> UserId {
        self.state.claims.sub()
    }

    pub fn claims(&self) -> &VerifiedClaims {
        &self.state.claims
    }
}

impl Ctx<Service> {
    /// Anahtar başka projeye aitse reddedilir.
    pub fn service(project: ProjectId, service: Service) -> Result<Self, DbError> {
        if service.project != project {
            return Err(DbError::ProjectMismatch {
                ctx: service.project,
                pool: project,
            });
        }
        Ok(Self {
            project,
            request_id: None,
            state: service,
        })
    }
}

impl<S: RoleState> Ctx<S> {
    /// `application_name` olarak SQL'e taşınır (loglarda istekle eşleşme).
    pub fn with_request_id(mut self, id: RequestId) -> Self {
        self.request_id = Some(id);
        self
    }

    pub fn project(&self) -> ProjectId {
        self.project
    }

    pub fn request_id(&self) -> Option<RequestId> {
        self.request_id
    }

    pub fn state(&self) -> &S {
        &self.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qala_types::{KeyId, UnixTime};

    fn pid(n: i64) -> ProjectId {
        ProjectId::new(n).unwrap()
    }

    fn claims(project: i64) -> VerifiedClaims {
        VerifiedClaims::from_verified_jwt(
            pid(project),
            UserId::from_uuid(Default::default()),
            3,
            KeyId::parse("k1").unwrap(),
            UnixTime::from_secs(0),
        )
    }

    #[test]
    fn authed_rejects_token_of_other_project() {
        assert!(Ctx::authed(pid(1), claims(1)).is_ok());
        assert!(matches!(
            Ctx::authed(pid(2), claims(1)),
            Err(DbError::ProjectMismatch { .. })
        ));
    }

    #[test]
    fn service_rejects_key_of_other_project() {
        let key = Service::from_verified_key(pid(1), ApiKeyId::from_uuid(Default::default()));
        assert!(Ctx::service(pid(2), key).is_err());
    }

    #[test]
    fn roles_and_claims_per_state() {
        let roles = ProjectRoles::for_project(pid(7));
        assert_eq!(Anon.role(&roles).as_str(), "p_7_anon");
        assert_eq!(Anon.claims_json(), None);

        let ctx = Ctx::authed(pid(7), claims(7)).unwrap();
        assert_eq!(ctx.state().role(&roles).as_str(), "p_7_user");
        let json: serde_json::Value =
            serde_json::from_str(&ctx.state().claims_json().unwrap()).unwrap();
        assert_eq!(json["aud"], "7");
        assert_eq!(json["tv"], 3);
        assert!(json.get("role").is_none());

        let svc = Service::from_verified_key(pid(7), ApiKeyId::from_uuid(Default::default()));
        assert_eq!(svc.role(&roles).as_str(), "p_7_service");
    }
}
