use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use serde::Deserialize;
use serde_json::Value;
use sha2::Sha256;
use zeroize::Zeroizing;

pub(crate) const ORIGIN: &str = "https://api.openai.com";
pub(crate) const RESPONSES: &str = "/v1/responses";
const KEY_CONTEXT: &[u8] = b"gaze chatgpt plan loopback capability v1";

#[derive(Clone)]
pub(crate) struct ChatGptPlan {
    token_file: PathBuf,
    key_digest: [u8; 32],
    pub(crate) session_id: String,
}

impl ChatGptPlan {
    pub(crate) fn new(bind: SocketAddr, key: &str, token_file: PathBuf) -> Option<Self> {
        if !bind.ip().is_loopback()
            || !token_file.is_absolute()
            || key.len() != 64
            || !key.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return None;
        }
        let key_digest = capability_mac(key.as_bytes())
            .finalize()
            .into_bytes()
            .into();
        Some(Self {
            token_file,
            key_digest,
            session_id: uuid::Uuid::new_v4().to_string(),
        })
    }

    pub(crate) fn admit(
        &self,
        peer: SocketAddr,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Result<(), StatusCode> {
        if method != Method::POST || uri.path() != RESPONSES || uri.query().is_some() {
            return Err(StatusCode::NOT_FOUND);
        }
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let key = values
            .next()
            .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
            .filter(|key| key.len() == 64);
        if let Some(key) = key {
            if peer.ip().is_loopback()
                && values.next().is_none()
                && capability_mac(key).verify_slice(&self.key_digest).is_ok()
            {
                return Ok(());
            }
        }
        Err(StatusCode::UNAUTHORIZED)
    }

    pub(crate) async fn bearer(&self) -> Option<HeaderValue> {
        let path = self.token_file.clone();
        tokio::task::spawn_blocking(move || {
            use std::io::Read;

            let mut options = std::fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let file = options.open(path).ok()?;
            let metadata = file.metadata().ok()?;
            if !metadata.is_file() || metadata.len() > 32 * 1024 {
                return None;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return None;
                }
            }
            let mut file = file.take(32 * 1024);
            let mut bytes = Zeroizing::new(Vec::new());
            file.read_to_end(&mut bytes).ok()?;
            let token: SessionToken<'_> = serde_json::from_slice(&bytes).ok()?;
            let expiry = UNIX_EPOCH.checked_add(Duration::from_secs(token.expires_at))?;
            if expiry <= SystemTime::now() || token.access_token.is_empty() {
                return None;
            }
            let mut header =
                HeaderValue::from_str(&Zeroizing::new(format!("Bearer {}", token.access_token)))
                    .ok()?;
            header.set_sensitive(true);
            Some(header)
        })
        .await
        .ok()
        .flatten()
    }
}

#[derive(Deserialize)]
struct SessionToken<'a> {
    access_token: &'a str,
    expires_at: u64,
}

fn capability_mac(key: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(KEY_CONTEXT);
    mac
}

pub(crate) fn prepare_body(body: &mut Value) -> bool {
    let Some(root) = body.as_object_mut() else {
        return false;
    };
    // Codex includes internal transport metadata that the Responses request does
    // not need. It can contain local session identifiers and is kept on the host.
    for field in ["client_metadata", "prompt_cache_options", "stream_options"] {
        root.remove(field);
    }
    const TEXT_RESPONSES_FIELDS: &[&str] = &[
        "include",
        "input",
        "instructions",
        "model",
        "parallel_tool_calls",
        "prompt_cache_key",
        "reasoning",
        "service_tier",
        "store",
        "stream",
        "text",
        "tool_choice",
        "tools",
    ];
    if root
        .keys()
        .any(|key| !TEXT_RESPONSES_FIELDS.contains(&key.as_str()))
        || root.get("stream") != Some(&Value::Bool(true))
        || root.get("store") != Some(&Value::Bool(false))
    {
        return false;
    }
    let Some(input) = root.get_mut("input").and_then(Value::as_array_mut) else {
        return false;
    };
    // Provider reasoning ciphertext is opaque to the PII pipeline. Preserve the
    // inspectable summary and history, and leave the ciphertext on the client side.
    for item in input.iter_mut() {
        let Some(item) = item.as_object_mut() else {
            return false;
        };
        match item.get("type").and_then(Value::as_str) {
            Some("reasoning") => {
                item.remove("encrypted_content");
            }
            Some(
                "message"
                | "function_call"
                | "function_call_output"
                | "custom_tool_call"
                | "custom_tool_call_output"
                | "additional_tools"
                | "web_search_call",
            ) => {}
            None if item.contains_key("role") => {}
            _ => return false,
        }
    }
    safe_data(body)
}

fn safe_data(value: &Value) -> bool {
    match value {
        Value::Object(object) => {
            let unsupported = object
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|kind| {
                    matches!(
                        kind,
                        "input_image"
                            | "input_file"
                            | "input_audio"
                            | "input_video"
                            | "file_search"
                            | "image_generation"
                            | "code_interpreter"
                            | "computer_use"
                            | "computer_use_preview"
                            | "mcp"
                            | "tool_search"
                            | "item_reference"
                    )
                });
            !unsupported
                && object.get("role").and_then(Value::as_str) != Some("system")
                && object.iter().all(|(key, value)| {
                    !matches!(
                        key.as_str(),
                        "encrypted_content"
                            | "encrypted_function_args"
                            | "image_url"
                            | "file_data"
                            | "file_url"
                    ) && safe_data(value)
                })
        }
        Value::Array(items) => items.iter().all(safe_data),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn plan_ingress_requires_one_local_capability_and_exact_route() {
        let key = "a".repeat(64);
        let local = "127.0.0.1:0".parse().unwrap();
        let public = "0.0.0.0:0".parse().unwrap();
        let path = PathBuf::from(if cfg!(windows) { "C:\\token" } else { "/token" });
        assert!(ChatGptPlan::new(public, &key, path.clone()).is_none());
        let plan = ChatGptPlan::new(local, &key, path).unwrap();
        let mut headers = HeaderMap::new();
        let uri = RESPONSES.parse().unwrap();
        assert_eq!(
            plan.admit(local, &Method::POST, &uri, &headers),
            Err(StatusCode::UNAUTHORIZED)
        );
        headers.append(
            header::AUTHORIZATION,
            format!("Bearer {key}").parse().unwrap(),
        );
        assert!(plan.admit(local, &Method::POST, &uri, &headers).is_ok());
        assert_eq!(
            plan.admit(local, &Method::GET, &uri, &headers),
            Err(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            plan.admit(
                local,
                &Method::POST,
                &"/v1/responses?foo=bar".parse().unwrap(),
                &headers
            ),
            Err(StatusCode::NOT_FOUND)
        );
        headers.append(header::AUTHORIZATION, "Bearer duplicate".parse().unwrap());
        assert_eq!(
            plan.admit(local, &Method::POST, &uri, &headers),
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    #[tokio::test]
    async fn expired_or_missing_tokens_stop_upstream_authentication() {
        use std::io::Write;

        let mut file = tempfile::NamedTempFile::new().unwrap();
        let expiry = (SystemTime::now() + Duration::from_secs(60))
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        write!(
            file,
            "{{\"access_token\":\"synthetic\",\"expires_at\":{expiry}}}"
        )
        .unwrap();
        let plan = ChatGptPlan::new(
            "127.0.0.1:0".parse().unwrap(),
            &"a".repeat(64),
            file.path().to_path_buf(),
        )
        .unwrap();
        let header = plan.bearer().await.unwrap();
        assert_eq!(header, "Bearer synthetic");
        assert!(header.is_sensitive());
        std::fs::write(
            file.path(),
            r#"{"access_token":"synthetic","expires_at":1}"#,
        )
        .unwrap();
        assert!(plan.bearer().await.is_none());
        drop(file);
        assert!(plan.bearer().await.is_none());
    }

    #[test]
    fn plan_requires_stateless_sse_and_removes_only_reasoning_ciphertext() {
        let valid = json!({"model":"gpt-6.2-sol","store":false,"stream":true,"input":[
            {"type":"message","role":"developer","content":[{"type":"input_text","text":"Example"}]},
            {"type":"reasoning","summary":[],"encrypted_content":"opaque"}
        ]});
        let mut prepared = valid.clone();
        assert!(prepare_body(&mut prepared));
        assert_eq!(prepared["input"][0], valid["input"][0]);
        assert!(prepared["input"][1].get("encrypted_content").is_none());
        let mut metadata = valid.clone();
        metadata["client_metadata"] = json!({"session": "local-only"});
        assert!(prepare_body(&mut metadata));
        assert!(metadata.get("client_metadata").is_none());

        for (key, value) in [
            ("previous_response_id", json!("resp_1")),
            ("stream", json!(false)),
            ("input", json!(["opaque"])),
            (
                "input",
                json!([{"type": "compaction", "encrypted_content": "opaque"}]),
            ),
            ("unknown_carrier", json!("opaque")),
            (
                "input",
                json!([{"type":"input_image","image_url":"data:image/png;base64,dGVzdA=="}]),
            ),
            (
                "tools",
                json!([{"type":"mcp","server_url":"https://example.invalid"}]),
            ),
        ] {
            let mut invalid = valid.clone();
            invalid[key] = value;
            assert!(!prepare_body(&mut invalid));
        }
    }
}
