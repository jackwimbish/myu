use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use url::Url;

pub const HEADER_ACTOR: &str = "X-Myu-Actor";
pub const HEADER_KEY_ID: &str = "X-Myu-Key-Id";
pub const HEADER_TIMESTAMP: &str = "X-Myu-Timestamp";
pub const HEADER_NONCE: &str = "X-Myu-Nonce";
pub const HEADER_SIGNATURE: &str = "X-Myu-Signature";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ParsedHandle {
    pub normalized: String,
    pub kind: String, // "domain" | "hosted"
    pub user: String,
    pub host: String,
    pub scheme: String,
    pub manifest_url: String,
}

pub const SCOPE_OWNER_ADMIN: &str = "owner:admin";
pub const SCOPE_OWNER_READ: &str = "owner:read";
pub const SCOPE_PEER_VISIT: &str = "peer:visit";
pub const SCOPE_STEWARD_DRAFT: &str = "steward:draft";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceKey {
    pub key_id: String,
    pub public_key: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub root_sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub myu_version: String,
    pub handle: String,
    pub kind: String,
    pub display_name: String,
    pub root_key: String,
    pub handle_sig: String,
    pub endpoint: String,
    #[serde(default)]
    pub device_keys: Vec<DeviceKey>,
    #[serde(default)]
    pub capabilities: Vec<serde_json::Value>,
}

pub fn parse_handle(raw: &str, allow_local_http: bool) -> Result<ParsedHandle, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty handle".into());
    }
    if s.chars()
        .any(|c| c.is_whitespace() || matches!(c, '?' | '#'))
    {
        return Err("handle contains invalid whitespace or URL delimiters".into());
    }

    let mut lower = s.to_ascii_lowercase();
    if let Some(stripped) = lower.strip_prefix("myu://") {
        lower = stripped.to_string();
    }
    if let Some(stripped) = lower.strip_suffix('/') {
        lower = stripped.to_string();
    }
    if lower.is_empty() || lower.contains('/') {
        return Err("handle must not contain path segments".into());
    }

    let (kind, user, host_part) = if lower.contains('@') {
        let parts: Vec<&str> = lower.split('@').collect();
        if parts.len() != 2 {
            return Err("handle must contain at most one '@'".into());
        }
        let user = parts[0];
        if !is_valid_user(user) {
            return Err(format!("invalid username {:?}", user));
        }
        ("hosted".to_string(), user.to_string(), parts[1])
    } else {
        ("domain".to_string(), String::new(), lower.as_str())
    };

    if host_part.is_empty() {
        return Err("empty host".into());
    }

    let (hostname, port) = split_host_port_optional(host_part)?;
    let is_local = is_local_host(&hostname);
    if is_local {
        if !allow_local_http {
            return Err(format!(
                "local host {:?} not allowed when local HTTP is disabled",
                hostname
            ));
        }
    } else if !is_valid_domain(&hostname) {
        return Err(format!("invalid domain {:?}", hostname));
    }

    let scheme = if is_local && allow_local_http {
        "http"
    } else {
        "https"
    };

    let mut normalized_host = if hostname.contains(':') {
        format!("[{}]", hostname)
    } else {
        hostname.clone()
    };
    if let Some(p) = port {
        normalized_host.push(':');
        normalized_host.push_str(&p);
    }

    let (normalized, manifest_url) = if kind == "hosted" {
        (
            format!("{}@{}", user, normalized_host),
            format!("{}://{}/.well-known/myu/{}.json", scheme, normalized_host, user),
        )
    } else {
        (
            normalized_host.clone(),
            format!("{}://{}/.well-known/myu.json", scheme, normalized_host),
        )
    };

    Ok(ParsedHandle {
        normalized,
        kind,
        user,
        host: normalized_host,
        scheme: scheme.to_string(),
        manifest_url,
    })
}

fn is_valid_user(u: &str) -> bool {
    if u.is_empty() || u.len() > 64 || u.contains("..") {
        return false;
    }
    let bytes = u.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

fn split_host_port_optional(host_part: &str) -> Result<(String, Option<String>), String> {
    if host_part.starts_with('[') {
        if let Some(inner) = host_part.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            return Ok((inner.to_string(), None));
        }
        let Some((h, p)) = host_part.rsplit_once("]:") else {
            return Err(format!("invalid IPv6 host:port {:?}", host_part));
        };
        validate_port(p)?;
        return Ok((h.trim_start_matches('[').to_string(), Some(p.to_string())));
    }
    if let Some((h, p)) = host_part.rsplit_once(':') {
        validate_port(p)?;
        return Ok((h.to_string(), Some(p.to_string())));
    }
    Ok((host_part.to_string(), None))
}

fn validate_port(p: &str) -> Result<(), String> {
    let n: u16 = p.parse().map_err(|_| format!("invalid port {:?}", p))?;
    if n == 0 {
        return Err("port must be >= 1".into());
    }
    Ok(())
}

fn is_local_host(hostname: &str) -> bool {
    if hostname == "localhost" {
        return true;
    }
    if let Ok(ip) = hostname.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

fn is_valid_domain(hostname: &str) -> bool {
    if hostname.is_empty() || hostname.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = hostname.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|lbl| {
        if lbl.is_empty() || lbl.len() > 63 {
            return false;
        }
        let b = lbl.as_bytes();
        let edge_ok = matches!(b[0], b'a'..=b'z' | b'0'..=b'9')
            && matches!(b[b.len() - 1], b'a'..=b'z' | b'0'..=b'9');
        edge_ok
            && b.iter()
                .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    })
}

pub fn generate_signing_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

pub fn encode_public_key(vk: &VerifyingKey) -> String {
    format!("ed25519:{}", B64.encode(vk.as_bytes()))
}

pub fn decode_public_key(encoded: &str) -> Result<VerifyingKey, String> {
    let raw_b64 = encoded
        .strip_prefix("ed25519:")
        .ok_or_else(|| "public key missing ed25519: prefix".to_string())?;
    let bytes = B64
        .decode(raw_b64)
        .map_err(|e| format!("decode public key: {}", e))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "invalid ed25519 public key length".to_string())?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid ed25519 key: {}", e))
}

pub fn encode_signature(sig: &Signature) -> String {
    format!("ed25519:{}", B64.encode(sig.to_bytes()))
}

pub fn decode_signature(encoded: &str) -> Result<Signature, String> {
    let raw_b64 = encoded
        .strip_prefix("ed25519:")
        .ok_or_else(|| "signature missing ed25519: prefix".to_string())?;
    let bytes = B64
        .decode(raw_b64)
        .map_err(|e| format!("decode signature: {}", e))?;
    let arr: [u8; 64] = bytes
        .try_into()
        .map_err(|_| "invalid ed25519 signature length".to_string())?;
    Ok(Signature::from_bytes(&arr))
}

pub fn encode_seed(sk: &SigningKey) -> String {
    format!("ed25519-seed:{}", B64.encode(sk.to_bytes()))
}

pub fn decode_seed(encoded: &str) -> Result<SigningKey, String> {
    let raw_b64 = encoded
        .strip_prefix("ed25519-seed:")
        .ok_or_else(|| "seed missing ed25519-seed: prefix".to_string())?;
    let bytes = B64
        .decode(raw_b64)
        .map_err(|e| format!("decode seed: {}", e))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "invalid ed25519 seed length".to_string())?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn canonical_handle_binding(handle: &str, endpoint: &str, root_key: &str) -> String {
    format!(
        "myu-handle-v1\n{}\n{}\n{}",
        handle.trim().to_ascii_lowercase(),
        endpoint.trim(),
        root_key.trim()
    )
}

pub fn verify_handle_binding(m: &Manifest) -> Result<(), String> {
    let vk = decode_public_key(&m.root_key)?;
    let sig = decode_signature(&m.handle_sig)?;
    let msg = canonical_handle_binding(&m.handle, &m.endpoint, &m.root_key);
    vk.verify(msg.as_bytes(), &sig)
        .map_err(|_| "invalid handleSig".to_string())
}

pub fn normalize_scopes(scopes: &[String]) -> Vec<String> {
    let mut out: Vec<String> = scopes
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn device_has_scope(dk: &DeviceKey, required_scope: &str) -> bool {
    let norm = normalize_scopes(&dk.scopes);
    if norm.is_empty() {
        return true; // Unscoped certificates default to owner:admin
    }
    norm.iter()
        .any(|s| s == SCOPE_OWNER_ADMIN || s == required_scope)
}

pub fn canonical_device_cert(root_key: &str, dk: &DeviceKey) -> String {
    let mut base = format!(
        "myu-device-v1\n{}\n{}\n{}\n{}\n{}",
        root_key.trim(),
        dk.key_id.trim(),
        dk.public_key.trim(),
        dk.created_at.trim(),
        dk.expires_at.trim()
    );
    let norm = normalize_scopes(&dk.scopes);
    if !norm.is_empty() {
        base.push_str("\nscopes:");
        base.push_str(&norm.join(","));
    }
    base
}

pub fn verify_device_cert(root_key: &str, dk: &DeviceKey, now: DateTime<Utc>) -> Result<(), String> {
    let root_vk = decode_public_key(root_key)?;
    let _ = decode_public_key(&dk.public_key)?;
    let sig = decode_signature(&dk.root_sig)?;
    if !dk.expires_at.is_empty() {
        let exp: DateTime<Utc> = dk
            .expires_at
            .parse()
            .map_err(|e| format!("invalid expiresAt: {}", e))?;
        if now > exp {
            return Err("device certificate expired".into());
        }
    }
    let msg = canonical_device_cert(root_key, dk);
    root_vk
        .verify(msg.as_bytes(), &sig)
        .map_err(|_| "invalid device rootSig".to_string())
}

pub fn canonical_origin(u: &Url) -> String {
    let scheme = u.scheme().to_ascii_lowercase();
    let host = u.host_str().unwrap_or_default().to_ascii_lowercase();
    match u.port() {
        Some(p) if !((scheme == "https" && p == 443) || (scheme == "http" && p == 80)) => {
            format!("{}://{}:{}", scheme, host, p)
        }
        _ => format!("{}://{}", scheme, host),
    }
}

pub fn canonical_path_and_query(u: &Url) -> String {
    let path = if u.path().is_empty() { "/" } else { u.path() };
    let mut pairs: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if pairs.is_empty() {
        return path.to_string();
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let encoded: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", rfc3986_escape(k), rfc3986_escape(v)))
        .collect();
    format!("{}?{}", path, encoded.join("&"))
}

fn rfc3986_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

pub fn body_sha256_hex(body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body);
    hex::encode(hasher.finalize())
}

pub fn canonical_http_string(
    method: &str,
    origin: &str,
    path_and_query: &str,
    timestamp: &str,
    nonce: &str,
    body: &[u8],
) -> String {
    format!(
        "myu-http-v1\n{}\n{}\n{}\n{}\n{}\n{}",
        method.trim().to_ascii_uppercase(),
        origin.trim().to_ascii_lowercase(),
        path_and_query,
        timestamp.trim(),
        nonce.trim(),
        body_sha256_hex(body)
    )
}

pub fn random_nonce() -> String {
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

pub struct SignedHeaders {
    pub actor: String,
    pub key_id: String,
    pub timestamp: String,
    pub nonce: String,
    pub signature: String,
}

pub fn sign_http_request(
    method: &str,
    raw_url: &str,
    actor_handle: &str,
    key_id: &str,
    device_sk: &SigningKey,
    body: &[u8],
    timestamp_unix: i64,
    nonce_override: Option<String>,
) -> Result<SignedHeaders, String> {
    let u = Url::parse(raw_url).map_err(|e| format!("invalid url: {}", e))?;
    let upper_method = method.trim().to_ascii_uppercase();
    let nonce = match nonce_override {
        Some(n) => n,
        None if upper_method == "POST" => random_nonce(),
        None => String::new(),
    };
    let ts = timestamp_unix.to_string();
    let origin = canonical_origin(&u);
    let pq = canonical_path_and_query(&u);
    let canon = canonical_http_string(&upper_method, &origin, &pq, &ts, &nonce, body);
    let sig = device_sk.sign(canon.as_bytes());
    Ok(SignedHeaders {
        actor: actor_handle.trim().to_ascii_lowercase(),
        key_id: key_id.to_string(),
        timestamp: ts,
        nonce,
        signature: encode_signature(&sig),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn vectors_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("spec")
            .join("test-vectors")
    }

    #[test]
    fn test_handle_golden_vectors() {
        let raw = std::fs::read_to_string(vectors_dir().join("handles.json"))
            .expect("read handles.json");
        let doc: serde_json::Value = serde_json::from_str(&raw).expect("parse handles.json");
        for tc in doc["cases"].as_array().unwrap() {
            let input = tc["input"].as_str().unwrap();
            let allow_local = tc["allowLocalHTTP"].as_bool().unwrap();
            let valid = tc["valid"].as_bool().unwrap();
            let res = parse_handle(input, allow_local);
            if valid {
                let got = res.unwrap_or_else(|e| panic!("case {:?} failed: {}", tc["name"], e));
                assert_eq!(got.normalized, tc["normalized"].as_str().unwrap());
                assert_eq!(got.kind, tc["kind"].as_str().unwrap());
                assert_eq!(got.host, tc["host"].as_str().unwrap());
                assert_eq!(got.user, tc["user"].as_str().unwrap());
                assert_eq!(got.manifest_url, tc["manifestUrl"].as_str().unwrap());
            } else {
                assert!(
                    res.is_err(),
                    "case {:?} expected error, got {:?}",
                    tc["name"],
                    res
                );
            }
        }
    }

    #[test]
    fn test_crypto_golden_vectors() {
        let raw = std::fs::read_to_string(vectors_dir().join("crypto.json"))
            .expect("read crypto.json");
        let vec: serde_json::Value = serde_json::from_str(&raw).expect("parse crypto.json");

        let root_sk = decode_seed(vec["rootSeed"].as_str().unwrap()).unwrap();
        assert_eq!(
            encode_public_key(&root_sk.verifying_key()),
            vec["rootKey"].as_str().unwrap()
        );

        let dev_sk = decode_seed(vec["deviceSeed"].as_str().unwrap()).unwrap();
        assert_eq!(
            encode_public_key(&dev_sk.verifying_key()),
            vec["deviceKey"]["publicKey"].as_str().unwrap()
        );

        // Verify handle binding canonical + sig.
        let hb = &vec["handleBinding"];
        assert_eq!(
            canonical_handle_binding(
                hb["handle"].as_str().unwrap(),
                hb["endpoint"].as_str().unwrap(),
                vec["rootKey"].as_str().unwrap()
            ),
            hb["canonical"].as_str().unwrap()
        );
        verify_handle_binding(&Manifest {
            myu_version: "0.1".into(),
            handle: hb["handle"].as_str().unwrap().into(),
            kind: "human".into(),
            display_name: "Alice".into(),
            root_key: vec["rootKey"].as_str().unwrap().into(),
            handle_sig: hb["handleSig"].as_str().unwrap().into(),
            endpoint: hb["endpoint"].as_str().unwrap().into(),
            device_keys: vec![],
            capabilities: vec![],
        })
        .expect("handle binding verify");

        // Verify device delegation cert canonical + sig.
        let dk_val = &vec["deviceKey"];
        let dk = DeviceKey {
            key_id: dk_val["keyId"].as_str().unwrap().into(),
            public_key: dk_val["publicKey"].as_str().unwrap().into(),
            created_at: dk_val["createdAt"].as_str().unwrap().into(),
            expires_at: dk_val["expiresAt"].as_str().unwrap().into(),
            scopes: vec![],
            root_sig: dk_val["rootSig"].as_str().unwrap().into(),
        };
        assert_eq!(
            canonical_device_cert(vec["rootKey"].as_str().unwrap(), &dk),
            dk_val["canonical"].as_str().unwrap()
        );
        let now: DateTime<Utc> = "2026-12-02T00:00:00Z".parse().unwrap();
        verify_device_cert(vec["rootKey"].as_str().unwrap(), &dk, now).expect("device cert verify");
        assert!(device_has_scope(&dk, SCOPE_OWNER_ADMIN));

        // Verify scoped device delegation cert + tamper rejection against Go golden vector!
        let sdk_val = &vec["scopedDeviceKey"];
        let sdk = DeviceKey {
            key_id: sdk_val["keyId"].as_str().unwrap().into(),
            public_key: sdk_val["publicKey"].as_str().unwrap().into(),
            created_at: sdk_val["createdAt"].as_str().unwrap().into(),
            expires_at: sdk_val["expiresAt"].as_str().unwrap().into(),
            scopes: sdk_val["scopes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect(),
            root_sig: sdk_val["rootSig"].as_str().unwrap().into(),
        };
        assert_eq!(
            canonical_device_cert(vec["rootKey"].as_str().unwrap(), &sdk),
            sdk_val["canonical"].as_str().unwrap()
        );
        verify_device_cert(vec["rootKey"].as_str().unwrap(), &sdk, now)
            .expect("scoped device cert verify");
        assert!(!device_has_scope(&sdk, SCOPE_OWNER_ADMIN));
        assert!(device_has_scope(&sdk, SCOPE_PEER_VISIT));
        assert!(device_has_scope(&sdk, SCOPE_STEWARD_DRAFT));

        let mut tampered = sdk.clone();
        tampered.scopes.clear();
        assert!(
            verify_device_cert(vec["rootKey"].as_str().unwrap(), &tampered, now).is_err(),
            "stripping scopes must invalidate rootSig"
        );

        // Verify exact bit-for-bit HTTP request signatures match Go golden vectors!
        for tc in vec["httpRequests"].as_array().unwrap() {
            let method = tc["method"].as_str().unwrap();
            let raw_url = tc["url"].as_str().unwrap();
            let u = Url::parse(raw_url).unwrap();
            let pq = canonical_path_and_query(&u);
            assert_eq!(pq, tc["pathAndQuery"].as_str().unwrap());

            let body = tc["body"].as_str().unwrap().as_bytes();
            assert_eq!(body_sha256_hex(body), tc["bodySha256"].as_str().unwrap());

            let ts_str = tc["timestamp"].as_str().unwrap();
            let ts: i64 = ts_str.parse().unwrap();
            let nonce = tc["nonce"].as_str().unwrap().to_string();

            let canon =
                canonical_http_string(method, &canonical_origin(&u), &pq, ts_str, &nonce, body);
            assert_eq!(canon, tc["canonical"].as_str().unwrap());

            let signed = sign_http_request(
                method,
                raw_url,
                tc["actor"].as_str().unwrap(),
                tc["keyId"].as_str().unwrap(),
                &dev_sk,
                body,
                ts,
                Some(nonce),
            )
            .unwrap();
            assert_eq!(signed.signature, tc["signature"].as_str().unwrap());
        }
    }
}
