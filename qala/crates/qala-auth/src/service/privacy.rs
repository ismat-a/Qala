//! Kişisel veri hakları (KVKK md. 11, GDPR md. 15, 17, 20): kullanıcı kendi verisini dışa
//! aktarır ya da kendini sildirir; gizli (`sk`) anahtarla sunucu aynısını bir kullanıcı için yapar.
//!
//! "Kullanıcının verisi" proje veritabanında `qala.user_data` ile bulunur: `auth.users (id)`'ye
//! yabancı anahtarla bağlı tablolardaki satırlar ve sahibi kullanıcı olan Storage nesneleri.
//! Silme tek transaction'dır (veri, kullanıcı kaydı ve `user.deleted` olayı birlikte); meta
//! veritabanındaki oturumlar ve ikinci adım faktörü hemen ardından silinir. Diskteki dosyaları
//! çağıran (sunucu) kaldırır: dönen [`Forgotten::objects`].
// shortcut: kullanıcı kapsamlı şifreli kolon (kripto-imha) henüz yok; silme gerçek `DELETE`.
// Yedeklerde eski satırlar yedek saklama süresi boyunca kalır (docs/privacy.md).

use serde_json::Value;

use super::*;

/// Silinen kullanıcıdan kalanlar.
#[derive(Debug, Serialize)]
pub struct Forgotten {
    /// `şema.tablo.kolon` → silinen satır sayısı.
    pub tables: Value,
    /// Silinen Storage nesnelerinin kimlikleri (dosyaları diskten kaldırılır).
    pub objects: Vec<Uuid>,
}

impl Auth {
    /// Oturumdaki kullanıcının verisi, JSON olarak. Kullanıcı başına günde bir kez.
    pub async fn export_me(&self, ctx: &Ctx<Authed>) -> Result<Value, AuthError> {
        let project = ctx.project();
        let user = *ctx.user().as_uuid();
        if let Some(wait) = self.meta.take_export_slot(project, user).await? {
            return Err(AuthError::TooManyAttempts {
                retry_after_secs: u32::try_from(wait).unwrap_or(u32::MAX),
            });
        }
        let r = async {
            let pool = self.registry.get(project).await?;
            let mut tx = pool.begin(ctx).await?;
            let data: Option<Value> = sqlx::query_scalar("SELECT qala.export_me()")
                .fetch_one(tx.conn())
                .await?;
            tx.commit().await?;
            data.ok_or(AuthError::InvalidToken)
        }
        .await;
        let data = match r {
            Ok(d) => d,
            Err(e) => {
                self.meta.refund_export_slot(project, user).await?;
                return Err(e);
            }
        };
        self.with_meta_data(project, user, data).await
    }

    /// Sunucunun (gizli anahtar) bir kullanıcı için dışa aktarması; sınır yok.
    pub async fn export_user(&self, ctx: &Ctx<Service>, user: Uuid) -> Result<Value, AuthError> {
        let pool = self.registry.get(ctx.project()).await?;
        let mut tx = pool.begin(ctx).await?;
        let data: Option<Value> = sqlx::query_scalar("SELECT qala.export_user($1)")
            .bind(user)
            .fetch_one(tx.conn())
            .await?;
        tx.commit().await?;
        let data = data.ok_or(AuthError::UserNotFound)?;
        self.with_meta_data(ctx.project(), user, data).await
    }

    /// Meta veritabanında tutulanlar: oturumlar ve ikinci adım durumu.
    async fn with_meta_data(
        &self,
        project: ProjectId,
        user: Uuid,
        mut data: Value,
    ) -> Result<Value, AuthError> {
        let tv = self
            .current_token_version(project, user)
            .await?
            .unwrap_or(0);
        let tv = i32::try_from(tv).map_err(|_| AuthError::Internal("token_version taştı"))?;
        let sessions: Vec<SessionView> = self
            .meta
            .list_sessions(project, user, tv)
            .await?
            .into_iter()
            .map(|s| SessionView {
                id: s.id,
                started_at: s.started_at,
                last_refreshed_at: s.last_refreshed_at,
                expires_at: s.expires_at,
            })
            .collect();
        let mfa = self.meta.totp_factor(project, user).await?;
        if let Value::Object(map) = &mut data {
            map.insert(
                "sessions".into(),
                serde_json::to_value(sessions)
                    .map_err(|_| AuthError::Internal("oturumlar yazılamadı"))?,
            );
            map.insert(
                "mfa".into(),
                serde_json::json!({ "totp": mfa.is_some_and(|f| f.confirmed) }),
            );
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            map.insert("exported_at".into(), Value::from(now));
        }
        Ok(data)
    }

    /// Kullanıcı kendini siler. Parola ve (açıksa) TOTP / kurtarma kodu istenir: çalınmış bir
    /// access token hesabı silemez.
    pub async fn forget_me(
        &self,
        ctx: &Ctx<Authed>,
        password: &str,
        code: Option<&str>,
    ) -> Result<Forgotten, AuthError> {
        let project = ctx.project();
        let user = self.user(ctx).await?;
        let id = *user.id.as_uuid();
        self.reauthenticate(project, &user.email, password).await?;
        if let Some(factor) = self
            .meta
            .totp_factor(project, id)
            .await?
            .filter(|f| f.confirmed)
        {
            let code = code.ok_or(AuthError::InvalidMfaCode)?;
            self.second_factor(project, id, &factor, code).await?;
        }
        let pool = self.registry.get(project).await?;
        let mut tx = pool.begin(ctx).await?;
        let data: Option<Value> = sqlx::query_scalar("SELECT qala.forget_me()")
            .fetch_one(tx.conn())
            .await?;
        tx.commit().await?;
        let data = data.ok_or(AuthError::InvalidToken)?;
        self.after_forget(project, id, data).await
    }

    /// Sunucunun (gizli anahtar) bir kullanıcıyı silmesi.
    pub async fn forget_user(
        &self,
        ctx: &Ctx<Service>,
        user: Uuid,
    ) -> Result<Forgotten, AuthError> {
        let project = ctx.project();
        let pool = self.registry.get(project).await?;
        let mut tx = pool.begin(ctx).await?;
        let data: Option<Value> = sqlx::query_scalar("SELECT qala.forget_user($1)")
            .bind(user)
            .fetch_one(tx.conn())
            .await?;
        tx.commit().await?;
        let data = data.ok_or(AuthError::UserNotFound)?;
        self.after_forget(project, user, data).await
    }

    async fn after_forget(
        &self,
        project: ProjectId,
        user: Uuid,
        data: Value,
    ) -> Result<Forgotten, AuthError> {
        // Kayıt silindi: önbellekteki sürüm de gider, eski access token'lar bir sonraki
        // doğrulamada reddedilir.
        self.token_versions.remove(&(project, user));
        self.announce_token_version(project, user).await;
        self.meta.forget_user(project, user).await?;
        self.relay_events_now(project).await;
        let objects = data["storage"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Forgotten {
            tables: data["tables"].clone(),
            objects,
        })
    }

    /// Hassas işlemden önce parola yeniden doğrulanır; girişle aynı sayaç.
    async fn reauthenticate(
        &self,
        project: ProjectId,
        email: &str,
        password: &str,
    ) -> Result<(), AuthError> {
        let password = Password::for_login(password).map_err(|_| AuthError::InvalidCredentials)?;
        self.limit_attempt(Limit::Login, project, email).await?;
        let r = async {
            let pool = self.registry.get(project).await?;
            let mut tx = pool.begin(&Ctx::anon(project)).await?;
            let stored: Option<String> =
                sqlx::query_scalar("SELECT password_hash FROM auth.login_lookup($1)")
                    .bind(email)
                    .fetch_optional(tx.conn())
                    .await?;
            tx.commit().await?;
            if self.hasher.verify(password, stored).await? {
                Ok(())
            } else {
                Err(AuthError::InvalidCredentials)
            }
        }
        .await;
        let settle = match &r {
            Ok(_) => Settle::Success,
            Err(AuthError::InvalidCredentials) => Settle::Counted,
            Err(_) => Settle::Refund,
        };
        self.limit_settle(Limit::Login, project, email, settle)
            .await;
        r
    }
}
