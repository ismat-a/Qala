//! Tek hata tipi ve SQLSTATE → HTTP eşlemesi.
//!
//! İstemci yalnızca `code`, genel bir `message` ve `request_id` görür. İç ayrıntı
//! (SQL hatası, dosya yolu) [`ApiError::Internal`] içinde kalır ve yalnızca log'a gider.
//! HTTP yanıtına çeviren `IntoResponse` sarıcısı `qala-server`'dadır; bu crate IO yapmaz.

use std::borrow::Cow;
use std::fmt;

use serde::Serialize;

use crate::ids::RequestId;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApiError {
    /// 400. Mesaj istemciye gider; iç ayrıntı içermemelidir.
    #[error("invalid input: {0}")]
    InvalidInput(Cow<'static, str>),
    /// 401.
    #[error("unauthorized")]
    Unauthorized,
    /// 403.
    #[error("forbidden")]
    Forbidden,
    /// 404.
    #[error("not found")]
    NotFound,
    /// 409. Unique / FK ihlalleri RLS altında satır varlığını sızdırmamak için genel kalır.
    #[error("conflict")]
    Conflict,
    /// 410: geri dönüşüm kutusundaki proje (Y2).
    #[error("gone")]
    Gone,
    /// 413.
    #[error("payload too large")]
    PayloadTooLarge,
    /// 422. Mesaj istemciye gider.
    #[error("unprocessable: {0}")]
    Unprocessable(Cow<'static, str>),
    /// 429.
    #[error("rate limited, retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u32 },
    /// 503: bağlantı bütçesi dolu, kilit zaman aşımı, serileştirme çakışması.
    #[error("unavailable, retry after {retry_after_secs}s")]
    Unavailable { retry_after_secs: u32 },
    /// 504: `statement_timeout`.
    #[error("timeout")]
    Timeout,
    /// 500. Ayrıntı yalnızca log'a gider.
    #[error("internal: {0}")]
    Internal(InternalDetail),
}

/// İç hata ayrıntısı. `Serialize` uygulamaz; yanıt gövdesine giremez.
#[derive(Debug)]
pub struct InternalDetail(String);

impl fmt::Display for InternalDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Her yerde aynı hata gövdesi: `{"error": {"code", "message", "request_id"}}`.
#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub error: ErrorObject,
}

#[derive(Debug, Serialize)]
pub struct ErrorObject {
    pub code: &'static str,
    pub message: Cow<'static, str>,
    pub request_id: RequestId,
}

impl ApiError {
    pub fn internal(detail: impl fmt::Display) -> Self {
        Self::Internal(InternalDetail(detail.to_string()))
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::Conflict => 409,
            Self::Gone => 410,
            Self::PayloadTooLarge => 413,
            Self::Unprocessable(_) => 422,
            Self::RateLimited { .. } => 429,
            Self::Unavailable { .. } => 503,
            Self::Timeout => 504,
            Self::Internal(_) => 500,
        }
    }

    /// Kararlı, makinece okunur kod.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "invalid_input",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::Gone => "gone",
            Self::PayloadTooLarge => "payload_too_large",
            Self::Unprocessable(_) => "unprocessable",
            Self::RateLimited { .. } => "rate_limited",
            Self::Unavailable { .. } => "unavailable",
            Self::Timeout => "timeout",
            Self::Internal(_) => "internal",
        }
    }

    /// İstemciye gösterilen mesaj. `Internal` için ayrıntı değil sabit metin döner.
    pub fn public_message(&self) -> Cow<'static, str> {
        match self {
            Self::InvalidInput(m) | Self::Unprocessable(m) => m.clone(),
            Self::Unauthorized => "authentication required".into(),
            Self::Forbidden => "not allowed".into(),
            Self::NotFound => "not found".into(),
            Self::Conflict => "conflicts with existing data".into(),
            Self::Gone => "project has been deleted".into(),
            Self::PayloadTooLarge => "request body too large".into(),
            Self::RateLimited { .. } => "too many requests".into(),
            Self::Unavailable { .. } => "temporarily unavailable".into(),
            Self::Timeout => "request took too long".into(),
            Self::Internal(_) => "internal error".into(),
        }
    }

    /// `Retry-After` başlığı için.
    pub fn retry_after_secs(&self) -> Option<u32> {
        match self {
            Self::RateLimited { retry_after_secs } | Self::Unavailable { retry_after_secs } => {
                Some(*retry_after_secs)
            }
            _ => None,
        }
    }

    pub fn body(&self, request_id: RequestId) -> ErrorBody {
        ErrorBody {
            error: ErrorObject {
                code: self.code(),
                message: self.public_message(),
                request_id,
            },
        }
    }

    /// PostgreSQL hata kodunu (SQLSTATE) API hatasına çevirir. Tek `match`; yeni kodlar buraya.
    pub fn from_sqlstate(sqlstate: &str) -> Self {
        match sqlstate {
            "23502" => Self::InvalidInput("missing required value".into()),
            "23514" => Self::InvalidInput("check constraint violated".into()),
            "22001" => Self::InvalidInput("value too long".into()),
            "23505" | "23P01" | "23503" => Self::Conflict,
            "42501" => Self::Forbidden,
            "57014" => Self::Timeout,
            // lock_timeout, serileştirme çakışması, kilitlenme, bağlantı sınırı: tekrar denenebilir
            "55P03" | "40001" | "40P01" | "53300" => Self::Unavailable {
                retry_after_secs: 1,
            },
            // 22xxx: veri istisnaları (geçersiz metin gösterimi, aralık dışı sayı, tarih...)
            s if s.starts_with("22") && s.len() == 5 => Self::InvalidInput("invalid value".into()),
            s => Self::internal(format_args!("unmapped sqlstate {s}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn sqlstate_mapping() {
        let cases = [
            ("22P02", 400),
            ("22003", 400),
            ("23502", 400),
            ("23505", 409),
            ("23503", 409),
            ("42501", 403),
            ("57014", 504),
            ("55P03", 503),
            ("40001", 503),
            ("XX000", 500),
            ("42P01", 500),
            ("22", 500),
        ];
        for (code, status) in cases {
            assert_eq!(ApiError::from_sqlstate(code).status(), status, "{code}");
        }
    }

    #[test]
    fn internal_detail_never_reaches_body() {
        let e = ApiError::internal("relation \"secret_table\" at /var/lib/x");
        let json = serde_json::to_string(&e.body(RequestId::from_uuid(Uuid::nil()))).unwrap();
        assert!(!json.contains("secret_table"), "{json}");
        assert!(json.contains(r#""code":"internal""#));
        // log tarafı ayrıntıyı görür
        assert!(e.to_string().contains("secret_table"));
    }

    #[test]
    fn body_shape() {
        let e = ApiError::RateLimited {
            retry_after_secs: 3,
        };
        let v: serde_json::Value =
            serde_json::to_value(e.body(RequestId::from_uuid(Uuid::nil()))).unwrap();
        assert_eq!(v["error"]["code"], "rate_limited");
        assert_eq!(v["error"]["request_id"], Uuid::nil().to_string());
        assert_eq!(e.retry_after_secs(), Some(3));
    }

    #[test]
    fn unique_violation_is_generic() {
        // RLS altında başka kullanıcının satırının varlığını sızdırmamalı
        assert_eq!(
            ApiError::from_sqlstate("23505").public_message(),
            "conflicts with existing data"
        );
    }
}
