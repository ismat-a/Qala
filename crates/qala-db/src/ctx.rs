//! Request context. The context state (anon / signed in / service) decides the database role;
//! the role is never read from a claim sent by the client.

use qala_types::{ApiKeyId, ProjectId, ProjectRoles, RequestId, RoleName, UserId, VerifiedClaims};

use crate::error::DbError;

mod sealed {
    pub trait Sealed {}
}

/// Context state. It is sealed: another crate cannot define its own state and switch to an
/// arbitrary role (e.g. `service`).
pub trait RoleState: sealed::Sealed + Send + Sync {
    /// The role the transaction switches to.
    fn role<'r>(&self, roles: &'r ProjectRoles) -> &'r RoleName;
    /// The `request.jwt.claims` value; `None` is written as empty text. `auth.uid()` turns empty
    /// text into NULL before casting to jsonb, so it returns NULL.
    fn claims_json(&self) -> Option<String>;
}

/// A request without a session, made with a `pk_` key.
#[derive(Debug, Clone, Copy)]
pub struct Anon;

/// A user with a valid JWT.
#[derive(Debug, Clone)]
pub struct Authed {
    claims: VerifiedClaims,
}

/// A verified, scoped `sk_` key. Switches to the `BYPASSRLS` role.
#[derive(Debug, Clone)]
pub struct Service {
    project: ProjectId,
    key: ApiKeyId,
}

impl Service {
    /// **Only the key verifier (`qala-auth`) calls this** (a `qala-it` test checks it), after the
    /// key's hash, project, scope and expiry have been verified.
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
        // The `role` claim is deliberately not written.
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

/// The context of a request. The constructors check that the project matches.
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
    /// Rejected if the token belongs to another project.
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
    /// Rejected if the key belongs to another project.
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
    /// Carried to SQL as `application_name` (to match log lines with the request).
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
