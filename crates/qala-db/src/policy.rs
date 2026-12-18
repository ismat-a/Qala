//! Read through to the shared database on each password write. No replica-local policy cache.
use crate::{DbError, MetaDb};
use qala_types::ProjectId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordPolicy {
    pub version: i64,
    pub editable: bool,
    pub signup: bool,
    pub min_chars: i32,
}

impl MetaDb {
    pub async fn password_policy(&self, project: ProjectId) -> Result<PasswordPolicy, DbError> {
        let (version, editable, signup, min_chars) = sqlx::query_as(
            "SELECT password_policy_version, password_policy_editable, password_signup, password_min_chars
             FROM projects WHERE id=$1",
        ).bind(project.get()).fetch_optional(self.pool()).await?
        .ok_or(DbError::ProjectNotFound(project))?;
        Ok(PasswordPolicy {
            version,
            editable,
            signup,
            min_chars,
        })
    }

    /// Operator-only write. The HTTP role has no UPDATE privilege on the delegation column.
    pub async fn set_password_policy(
        &self,
        project: ProjectId,
        policy: PasswordPolicy,
    ) -> Result<bool, DbError> {
        let result = sqlx::query(
            "UPDATE projects SET password_policy_version=password_policy_version+1,
             password_policy_editable=$3, password_signup=$4, password_min_chars=$5, updated_at=now()
             WHERE id=$1 AND password_policy_version=$2 AND status='active'",
        ).bind(project.get()).bind(policy.version).bind(policy.editable)
        .bind(policy.signup).bind(policy.min_chars).execute(self.pool()).await?;
        Ok(result.rows_affected() == 1)
    }

    /// Compare and update in one statement, including the operator's delegation check.
    pub async fn edit_password_policy(
        &self,
        ctx: &crate::Ctx<crate::Service>,
        version: i64,
        signup: bool,
        min_chars: i32,
    ) -> Result<bool, DbError> {
        let result = sqlx::query(
            "UPDATE projects SET password_policy_version=password_policy_version+1,
             password_signup=$3, password_min_chars=$4
             WHERE id=$1 AND password_policy_version=$2 AND password_policy_editable AND status='active'",
        ).bind(ctx.project().get()).bind(version).bind(signup).bind(min_chars).execute(self.pool()).await?;
        Ok(result.rows_affected() == 1)
    }
}
