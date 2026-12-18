//! Atomic issuance and redemption, scoped by project, identity and purpose.
use crate::{DbError, MetaDb};
use qala_types::{ProjectId, secret::TokenHash};
use uuid::Uuid;

impl MetaDb {
    pub async fn email_verified(
        &self,
        p: ProjectId,
        user: Uuid,
        address: &TokenHash,
    ) -> Result<bool, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM email_actions WHERE project_id=$1 AND user_id=$2
            AND purpose='verify' AND address_hash=$3 AND confirmed_at IS NOT NULL)",
        )
        .bind(p.get())
        .bind(user)
        .bind(address.as_bytes().as_slice())
        .fetch_one(self.pool())
        .await?)
    }

    /// Keep a single pending code per purpose. A reset requires an exact verified address.
    pub async fn issue_email_code(
        &self,
        p: ProjectId,
        user: Uuid,
        address: &TokenHash,
        tv: i32,
        token: &TokenHash,
        reset: bool,
    ) -> Result<bool, DbError> {
        let result = sqlx::query("INSERT INTO email_actions(project_id,user_id,purpose,address_hash,tv,token_hash)
          SELECT $1,$2,$3,$4,$5,$6 WHERE $3='verify' OR EXISTS (
            SELECT FROM email_actions WHERE project_id=$1 AND user_id=$2 AND purpose='verify'
            AND address_hash=$4 AND confirmed_at IS NOT NULL)
          ON CONFLICT(project_id,user_id,purpose) DO UPDATE SET address_hash=excluded.address_hash,
            tv=excluded.tv,token_hash=excluded.token_hash,issued_at=now(),confirmed_at=NULL
          WHERE email_actions.issued_at <= now()-interval '60 seconds'
            AND (email_actions.confirmed_at IS NULL OR email_actions.address_hash <> excluded.address_hash)")
            .bind(p.get()).bind(user).bind(if reset {"reset"} else {"verify"})
            .bind(address.as_bytes().as_slice()).bind(tv).bind(token.as_bytes().as_slice())
            .execute(self.pool()).await?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn reset_code_valid(
        &self,
        p: ProjectId,
        user: Uuid,
        address: &TokenHash,
        tv: i32,
        token: &TokenHash,
    ) -> Result<bool, DbError> {
        Ok(sqlx::query_scalar("SELECT EXISTS(SELECT FROM email_actions WHERE project_id=$1 AND user_id=$2
          AND purpose='reset' AND address_hash=$3 AND tv=$4 AND token_hash=$5 AND issued_at>now()-interval '15 minutes')")
            .bind(p.get()).bind(user).bind(address.as_bytes().as_slice()).bind(tv).bind(token.as_bytes().as_slice())
            .fetch_one(self.pool()).await?)
    }

    pub async fn redeem_email_code(
        &self,
        p: ProjectId,
        user: Uuid,
        address: &TokenHash,
        tv: i32,
        token: &TokenHash,
        reset: bool,
    ) -> Result<bool, DbError> {
        let result = sqlx::query(
            "UPDATE email_actions SET token_hash=NULL,
          confirmed_at=CASE WHEN purpose='verify' THEN now() END
          WHERE project_id=$1 AND user_id=$2 AND purpose=$3 AND address_hash=$4 AND tv=$5
          AND token_hash=$6 AND issued_at>now()-interval '15 minutes'",
        )
        .bind(p.get())
        .bind(user)
        .bind(if reset { "reset" } else { "verify" })
        .bind(address.as_bytes().as_slice())
        .bind(tv)
        .bind(token.as_bytes().as_slice())
        .execute(self.pool())
        .await?;
        Ok(result.rows_affected() == 1)
    }
}
