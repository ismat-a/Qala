//! Eklentiye giden ve gelen JSON. Girdi her zaman bir nesnedir; çıktı türüne göre yorumlanır.

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::PluginError;
use crate::manifest::Event;

/// Çağıranın kimliği (eklentiye bilgi olarak gider; yetki veritabanında RLS ile uygulanır).
#[derive(Debug, Clone, Serialize)]
pub struct Auth {
    /// `anon`, `user` ya da `service`.
    pub role: &'static str,
    pub user: Option<String>,
}

/// Endpoint girdisi.
pub fn endpoint_input(name: &str, body: &Value, auth: &Auth) -> Vec<u8> {
    let v = json!({"kind": "endpoint", "name": name, "body": body, "auth": auth});
    v.to_string().into_bytes()
}

/// Hook girdisi.
pub fn hook_input(event: Event, table: &str, row: &Map<String, Value>, auth: &Auth) -> Vec<u8> {
    let v =
        json!({"kind": "hook", "event": event.as_str(), "table": table, "row": row, "auth": auth});
    v.to_string().into_bytes()
}

/// Endpoint yanıtı. Çıktı yalnızca `status` ve / veya `body` anahtarlı bir nesneyse zarf sayılır;
/// başka her JSON 200 ile gövde olarak döner. Boş çıktı `204`.
#[derive(Debug, Clone, PartialEq)]
pub struct EndpointReply {
    pub status: u16,
    pub body: Option<Value>,
}

impl EndpointReply {
    pub fn parse(bytes: &[u8]) -> Result<Self, PluginError> {
        if bytes.is_empty() {
            return Ok(Self {
                status: 204,
                body: None,
            });
        }
        let v: Value = serde_json::from_slice(bytes)
            .map_err(|_| PluginError::Output("çıktı JSON değil".into()))?;
        if let Value::Object(o) = &v
            && !o.is_empty()
            && o.keys().all(|k| k == "status" || k == "body")
        {
            let status = match o.get("status") {
                None => 200,
                Some(s) => s
                    .as_u64()
                    .and_then(|s| u16::try_from(s).ok())
                    .filter(|s| (200..=499).contains(s) && *s != 204 && *s != 304)
                    .ok_or_else(|| PluginError::Output("status 200-499 olmalı".into()))?,
            };
            return Ok(Self {
                status,
                body: Some(o.get("body").cloned().unwrap_or(Value::Null)),
            });
        }
        Ok(Self {
            status: 200,
            body: Some(v),
        })
    }
}

/// Hook kararı.
#[derive(Debug, Clone, PartialEq)]
pub enum HookReply {
    /// Satır değişmeden devam.
    Continue,
    /// Satır bununla değişir.
    Replace(Map<String, Value>),
    /// İstek 422 ile reddedilir (mesaj istemciye gider).
    Reject(String),
}

impl HookReply {
    /// Boş çıktı ya da `{}`: devam. `{"row": {...}}`: değiştir. `{"reject": "mesaj"}`: reddet.
    pub fn parse(bytes: &[u8]) -> Result<Self, PluginError> {
        if bytes.is_empty() {
            return Ok(Self::Continue);
        }
        let v: Value = serde_json::from_slice(bytes)
            .map_err(|_| PluginError::Output("çıktı JSON değil".into()))?;
        let Value::Object(mut o) = v else {
            return Err(PluginError::Output("hook çıktısı nesne olmalı".into()));
        };
        if o.keys().any(|k| k != "row" && k != "reject") {
            return Err(PluginError::Output(
                "hook çıktısı yalnızca row ya da reject alır".into(),
            ));
        }
        match (o.remove("row"), o.remove("reject")) {
            (None, None) => Ok(Self::Continue),
            (Some(Value::Object(r)), None) => Ok(Self::Replace(r)),
            (None, Some(Value::String(m))) => {
                let m: String = m.chars().filter(|c| !c.is_control()).take(200).collect();
                Ok(Self::Reject(if m.is_empty() {
                    "eklenti isteği reddetti".into()
                } else {
                    m
                }))
            }
            _ => Err(PluginError::Output(
                "row nesne, reject metin olmalı; ikisi birden olmaz".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_replies() {
        assert_eq!(EndpointReply::parse(b"").unwrap().status, 204);
        let r = EndpointReply::parse(br#"{"status":201,"body":{"ok":true}}"#).unwrap();
        assert_eq!((r.status, r.body), (201, Some(json!({"ok": true}))));
        let r = EndpointReply::parse(br#"{"kind":"endpoint"}"#).unwrap();
        assert_eq!(r.body, Some(json!({"kind": "endpoint"})));
        let r = EndpointReply::parse(b"[1,2]").unwrap();
        assert_eq!(r.body, Some(json!([1, 2])));
        assert!(EndpointReply::parse(br#"{"status":500}"#).is_err());
        assert!(EndpointReply::parse(b"nope").is_err());
    }

    #[test]
    fn hook_replies() {
        assert_eq!(HookReply::parse(b"").unwrap(), HookReply::Continue);
        assert_eq!(HookReply::parse(b"{}").unwrap(), HookReply::Continue);
        assert!(matches!(
            HookReply::parse(br#"{"row":{"a":1}}"#).unwrap(),
            HookReply::Replace(_)
        ));
        assert_eq!(
            HookReply::parse(br#"{"reject":"yasak\n"}"#).unwrap(),
            HookReply::Reject("yasak".into())
        );
        for bad in [
            &b"[1]"[..],
            br#"{"row":1}"#,
            br#"{"x":1}"#,
            br#"{"row":{},"reject":"a"}"#,
        ] {
            assert!(HookReply::parse(bad).is_err());
        }
    }
}
