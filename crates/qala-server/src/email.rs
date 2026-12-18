//! Optional email actions through a trusted loopback SMTP relay.
//! Only the relay handles external delivery, TLS and upstream credentials.
use super::*;
use qala_types::secret::{ExposeSecret, SecretString};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

#[derive(Debug)]
pub struct EmailRelay {
    address: SocketAddr,
    sender: String,
    slots: Arc<Semaphore>,
}

fn mailbox(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && s.len() <= 254
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
}

impl EmailRelay {
    pub fn new(address: SocketAddr, sender: String) -> Result<Self, &'static str> {
        if !address.ip().is_loopback() || address.port() == 0 || !mailbox(&sender) {
            return Err("expected a loopback SMTP address and a valid sender");
        }
        Ok(Self {
            address,
            sender,
            slots: Arc::new(Semaphore::new(16)),
        })
    }

    async fn send(
        &self,
        recipient: &str,
        code: &SecretString,
        reset: bool,
        project: ProjectId,
    ) -> std::io::Result<()> {
        let mut stream = BufReader::new(TcpStream::connect(self.address).await?);
        let purpose = if reset {
            "Password reset"
        } else {
            "Email verification"
        };
        let data = format!(
            "From: {}\r\nTo: {recipient}\r\nSubject: Qala {purpose} (project {})\r\n\r\nUse this code within 15 minutes. Never share it.\r\n{}\r\n.\r\n",
            self.sender,
            project.get(),
            code.expose_secret()
        );
        for (command, expected) in [
            (String::new(), "220"),
            ("HELO localhost\r\n".into(), "250"),
            (format!("MAIL FROM:<{}>\r\n", self.sender), "250"),
            (format!("RCPT TO:<{recipient}>\r\n"), "250"),
            ("DATA\r\n".into(), "354"),
            (data, "250"),
        ] {
            stream.get_mut().write_all(command.as_bytes()).await?;
            loop {
                let mut line = String::new();
                (&mut stream).take(1024).read_line(&mut line).await?;
                if !line.starts_with(expected) || !line.ends_with("\r\n") {
                    return Err(std::io::Error::other("SMTP relay rejected command"));
                }
                if line.as_bytes().get(3) != Some(&b'-') {
                    break;
                }
            }
        }
        let _ = stream.get_mut().write_all(b"QUIT\r\n").await;
        Ok(())
    }
}

type Relay = Option<Extension<Arc<EmailRelay>>>;

pub fn with_email(router: Router, relay: EmailRelay) -> Router {
    router.layer(Extension(Arc::new(relay)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Address {
    email: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reset {
    email: String,
    code: String,
    password: String,
    mfa: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Verify {
    code: String,
}

pub(crate) async fn request(
    State(auth): State<Arc<Auth>>,
    Path((id, kind)): Path<(i64, String)>,
    relay: Relay,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let Extension(relay) = relay.ok_or(ApiError::NotFound)?;
    let p = limited_project(&auth, id, &headers, peer).await?;
    let reset = match kind.as_str() {
        "recovery" => true,
        "verification" => false,
        _ => return Err(ApiError::NotFound.into()),
    };
    let permit = relay
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::Unavailable {
            retry_after_secs: 10,
        })?;
    let message = if reset {
        let Address { email } = serde_json::from_slice(&body)
            .map_err(|_| ApiError::InvalidInput("expected email".into()))?;
        if !mailbox(&email) {
            return Err(ApiError::InvalidInput("unsupported email address".into()).into());
        }
        auth.request_password_reset(p, &email)
            .await?
            .map(|token| (email, token))
    } else {
        let ctx = auth
            .authenticate(p, bearer(&headers)?.ok_or(ApiError::Unauthorized)?)
            .await?;
        auth.request_verification(&ctx).await?
    };
    if let Some((recipient, code)) = message {
        if !mailbox(&recipient) {
            return Err(ApiError::InvalidInput("unsupported email address".into()).into());
        }
        tokio::spawn(async move {
            let _permit = permit;
            if !matches!(
                tokio::time::timeout(
                    Duration::from_secs(10),
                    relay.send(&recipient, &code, reset, p)
                )
                .await,
                Ok(Ok(()))
            ) {
                tracing::warn!(project = p.get(), "email delivery failed");
            }
        });
    }
    Ok(StatusCode::ACCEPTED)
}

pub(crate) async fn confirm(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    relay: Relay,
    peer: Peer,
    headers: HeaderMap,
    Json(v): Json<Verify>,
) -> ApiResult<StatusCode> {
    let _relay = relay.ok_or(ApiError::NotFound)?;
    let p = limited_project(&auth, id, &headers, peer).await?;
    let ctx = auth
        .authenticate(p, bearer(&headers)?.ok_or(ApiError::Unauthorized)?)
        .await?;
    auth.verify_email(&ctx, &v.code).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn status(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    relay: Relay,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let _relay = relay.ok_or(ApiError::NotFound)?;
    let p = project(&auth, id, &headers).await?;
    let ctx = auth
        .authenticate(p, bearer(&headers)?.ok_or(ApiError::Unauthorized)?)
        .await?;
    Ok(Json(
        serde_json::json!({"verified":auth.email_verified(&ctx).await?}),
    ))
}

pub(crate) async fn reset(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    relay: Relay,
    peer: Peer,
    headers: HeaderMap,
    Json(v): Json<Reset>,
) -> ApiResult<StatusCode> {
    let _relay = relay.ok_or(ApiError::NotFound)?;
    let p = limited_project(&auth, id, &headers, peer).await?;
    auth.reset_password(p, &v.email, &v.code, &v.password, v.mfa.as_deref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
