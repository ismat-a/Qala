//! JSON sent to and received from a plugin. Input is always an object; output is interpreted by
//! plugin kind.

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::PluginError;
use crate::manifest::Event;

/// The caller's identity (passed to the plugin for information; authorization is enforced by RLS
/// in the database).
#[derive(Debug, Clone, Serialize)]
pub struct Auth {
    /// `anon`, `user` or `service`.
    pub role: &'static str,
    pub user: Option<String>,
}

/// Endpoint input.
pub fn endpoint_input(name: &str, body: &Value, auth: &Auth) -> Vec<u8> {
    let v = json!({"kind": "endpoint", "name": name, "body": body, "auth": auth});
    v.to_string().into_bytes()
}

/// Hook input.
pub fn hook_input(event: Event, table: &str, row: &Map<String, Value>, auth: &Auth) -> Vec<u8> {
    let v =
        json!({"kind": "hook", "event": event.as_str(), "table": table, "row": row, "auth": auth});
    v.to_string().into_bytes()
}

/// Endpoint reply. Output is treated as an envelope only if it is an object whose keys are just
/// `status` and/or `body`; any other JSON is returned as the body with 200. Empty output is `204`.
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
            .map_err(|_| PluginError::Output("output is not JSON".into()))?;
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
                    .ok_or_else(|| PluginError::Output("status must be 200-499".into()))?,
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

/// Hook decision.
#[derive(Debug, Clone, PartialEq)]
pub enum HookReply {
    /// Continue with the row unchanged.
    Continue,
    /// Replace the row with this one.
    Replace(Map<String, Value>),
    /// Reject the request with 422 (the message is sent to the client).
    Reject(String),
}

impl HookReply {
    /// Empty output or `{}`: continue. `{"row": {...}}`: replace. `{"reject": "message"}`: reject.
    pub fn parse(bytes: &[u8]) -> Result<Self, PluginError> {
        if bytes.is_empty() {
            return Ok(Self::Continue);
        }
        let v: Value = serde_json::from_slice(bytes)
            .map_err(|_| PluginError::Output("output is not JSON".into()))?;
        let Value::Object(mut o) = v else {
            return Err(PluginError::Output("hook output must be an object".into()));
        };
        if o.keys().any(|k| k != "row" && k != "reject") {
            return Err(PluginError::Output(
                "hook output takes only row or reject".into(),
            ));
        }
        match (o.remove("row"), o.remove("reject")) {
            (None, None) => Ok(Self::Continue),
            (Some(Value::Object(r)), None) => Ok(Self::Replace(r)),
            (None, Some(Value::String(m))) => {
                let m: String = m.chars().filter(|c| !c.is_control()).take(200).collect();
                Ok(Self::Reject(if m.is_empty() {
                    "the plugin rejected the request".into()
                } else {
                    m
                }))
            }
            _ => Err(PluginError::Output(
                "row must be an object, reject a string; not both".into(),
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
            HookReply::parse(br#"{"reject":"forbidden\n"}"#).unwrap(),
            HookReply::Reject("forbidden".into())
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
