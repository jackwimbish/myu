pub mod keychain;
pub mod protocol;
pub mod sandbox;

use crate::keychain::{DeviceIdentity, DeviceKeyStore};
use crate::protocol::{
    parse_handle, sign_http_request, verify_handle_binding, Manifest, HEADER_ACTOR, HEADER_KEY_ID,
    HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use crate::sandbox::{SandboxRegistry, SandboxViewEntry};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};
use tauri::http::{Response, StatusCode};
use tauri::State;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HomeNodeSession {
    pub handle: String,
    pub base_url: String,
    pub owner_token: String,
    pub allow_local_http: bool,
}

pub struct AppState {
    pub device: Arc<DeviceKeyStore>,
    pub http: reqwest::Client,
    pub home: Arc<RwLock<HomeNodeSession>>,
    pub sandbox: Arc<SandboxRegistry>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VisitResult {
    pub manifest: Manifest,
    pub view: serde_json::Value,
    pub identified: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InteractResult {
    pub status: u16,
    pub content_type: String,
    pub body: String,
    pub sse_chunks: Vec<String>,
}

#[tauri::command]
fn get_device_identity(state: State<'_, AppState>) -> DeviceIdentity {
    state.device.public_identity()
}

#[tauri::command]
fn configure_home_node(state: State<'_, AppState>, session: HomeNodeSession) -> Result<(), String> {
    let mut guard = state.home.write().map_err(|_| "lock poisoned")?;
    *guard = session;
    Ok(())
}

#[tauri::command]
fn get_home_node_config(state: State<'_, AppState>) -> Result<HomeNodeSession, String> {
    let guard = state.home.read().map_err(|_| "lock poisoned")?;
    Ok(guard.clone())
}

#[tauri::command]
async fn enroll_device_with_home_node(
    state: State<'_, AppState>,
    scopes: Option<Vec<String>>,
) -> Result<serde_json::Value, String> {
    let home = state.home.read().map_err(|_| "lock poisoned")?.clone();
    if home.base_url.is_empty() || home.owner_token.is_empty() {
        return Err("Home node URL and owner token are required".into());
    }
    let id = state.device.public_identity();
    let effective_scopes = scopes.unwrap_or_else(|| vec![crate::protocol::SCOPE_OWNER_ADMIN.into()]);
    let payload = serde_json::json!({
        "keyId": id.key_id,
        "publicKey": id.public_key,
        "scopes": effective_scopes,
    });
    let url = format!("{}/owner/devices", home.base_url.trim_end_matches('/'));
    let resp = state
        .http
        .post(&url)
        .header("Authorization", format!("Bearer {}", home.owner_token))
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("enroll device failed: {}", e))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("home node returned {}: {}", status, text));
    }
    serde_json::from_str(&text).map_err(|e| format!("decode device cert: {}", e))
}

#[tauri::command]
async fn visit_node(
    state: State<'_, AppState>,
    raw_handle: String,
    view_path: Option<String>,
    identify: bool,
) -> Result<VisitResult, String> {
    let home = state.home.read().map_err(|_| "lock poisoned")?.clone();
    let parsed = parse_handle(&raw_handle, home.allow_local_http)?;

    let m_resp = state
        .http
        .get(&parsed.manifest_url)
        .send()
        .await
        .map_err(|e| format!("fetch manifest {}: {}", parsed.manifest_url, e))?;
    if !m_resp.status().is_success() {
        return Err(format!("manifest returned {}", m_resp.status()));
    }
    let manifest: Manifest = m_resp
        .json()
        .await
        .map_err(|e| format!("decode manifest: {}", e))?;
    verify_handle_binding(&manifest)?;

    let sub_path = view_path.unwrap_or_default();
    let clean_sub = sub_path.trim_start_matches('/');
    let view_url = if clean_sub.is_empty() {
        format!("{}/view", manifest.endpoint.trim_end_matches('/'))
    } else {
        format!("{}/view/{}", manifest.endpoint.trim_end_matches('/'), clean_sub)
    };

    let mut req = state.http.get(&view_url);
    let mut actually_identified = false;
    if identify && !home.handle.is_empty() {
        let signed = sign_http_request(
            "GET",
            &view_url,
            &home.handle,
            &state.device.key_id,
            &state.device.signing_key,
            b"",
            Utc::now().timestamp(),
            None,
        )?;
        req = req
            .header(HEADER_ACTOR, signed.actor)
            .header(HEADER_KEY_ID, signed.key_id)
            .header(HEADER_TIMESTAMP, signed.timestamp)
            .header(HEADER_SIGNATURE, signed.signature);
        actually_identified = true;
    }

    let v_resp = req
        .send()
        .await
        .map_err(|e| format!("fetch view {}: {}", view_url, e))?;
    if !v_resp.status().is_success() {
        let st = v_resp.status();
        let body = v_resp.text().await.unwrap_or_default();
        return Err(format!("GET /view failed ({}): {}", st, body));
    }
    let view: serde_json::Value = v_resp
        .json()
        .await
        .map_err(|e| format!("decode view: {}", e))?;

    Ok(VisitResult {
        manifest,
        view,
        identified: actually_identified,
    })
}

#[tauri::command]
async fn interact_node(
    state: State<'_, AppState>,
    endpoint: String,
    payload: serde_json::Value,
    identify: bool,
    stream_sse: bool,
) -> Result<InteractResult, String> {
    let home = state.home.read().map_err(|_| "lock poisoned")?.clone();
    let interact_url = format!("{}/interact", endpoint.trim_end_matches('/'));
    let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;

    let mut req = state
        .http
        .post(&interact_url)
        .header("Content-Type", "application/json")
        .body(body.clone());
    if stream_sse {
        req = req.header("Accept", "text/event-stream");
    }
    if identify && !home.handle.is_empty() {
        let signed = sign_http_request(
            "POST",
            &interact_url,
            &home.handle,
            &state.device.key_id,
            &state.device.signing_key,
            &body,
            Utc::now().timestamp(),
            None,
        )?;
        req = req
            .header(HEADER_ACTOR, signed.actor)
            .header(HEADER_KEY_ID, signed.key_id)
            .header(HEADER_TIMESTAMP, signed.timestamp)
            .header(HEADER_NONCE, signed.nonce)
            .header(HEADER_SIGNATURE, signed.signature);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("POST /interact failed: {}", e))?;
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let text = resp.text().await.unwrap_or_default();
    let sse_chunks = if content_type.contains("text/event-stream") {
        text.lines()
            .filter_map(|l| l.strip_prefix("data: ").map(|s| s.to_string()))
            .collect()
    } else {
        vec![]
    };

    Ok(InteractResult {
        status,
        content_type,
        body: text,
        sse_chunks,
    })
}

#[tauri::command]
async fn fetch_authenticated_asset(
    state: State<'_, AppState>,
    endpoint: String,
    asset_id: String,
    identify: bool,
) -> Result<String, String> {
    let home = state.home.read().map_err(|_| "lock poisoned")?.clone();
    let url = format!("{}/assets/{}", endpoint.trim_end_matches('/'), asset_id);
    let mut req = state.http.get(&url);
    if identify && !home.handle.is_empty() {
        let signed = sign_http_request(
            "GET",
            &url,
            &home.handle,
            &state.device.key_id,
            &state.device.signing_key,
            b"",
            Utc::now().timestamp(),
            None,
        )?;
        req = req
            .header(HEADER_ACTOR, signed.actor)
            .header(HEADER_KEY_ID, signed.key_id)
            .header(HEADER_TIMESTAMP, signed.timestamp)
            .header(HEADER_SIGNATURE, signed.signature);
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("asset returned {}", resp.status()));
    }
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    Ok(format!("data:{};base64,{}", ct, B64.encode(bytes)))
}

#[tauri::command]
fn register_sandbox_view(
    state: State<'_, AppState>,
    view_id: String,
    html: String,
    node_endpoint: String,
    identified: bool,
    allowed_external_origins: Vec<String>,
) -> String {
    state.sandbox.register(
        view_id.clone(),
        SandboxViewEntry {
            html,
            node_endpoint,
            identified,
            allowed_external_origins,
        },
    );
    format!("myu-sandbox://{}/index.html", view_id)
}

#[tauri::command]
async fn owner_request(
    state: State<'_, AppState>,
    method: String,
    path: String,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
    let home = state.home.read().map_err(|_| "lock poisoned")?.clone();
    if home.base_url.is_empty() || home.owner_token.is_empty() {
        return Err("Home node not configured".into());
    }
    let url = format!(
        "{}/{}",
        home.base_url.trim_end_matches('/'),
        path.trim_start_matches('/')
    );
    let parsed_method = reqwest::Method::from_bytes(method.to_ascii_uppercase().as_bytes())
        .map_err(|e| format!("invalid method: {}", e))?;
    let mut req = state
        .http
        .request(parsed_method, &url)
        .header("Authorization", format!("Bearer {}", home.owner_token));
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("owner API request failed: {}", e))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("owner API {} returned {}: {}", path, status, text));
    }
    if text.is_empty() {
        return Ok(serde_json::json!({ "ok": true }));
    }
    serde_json::from_str(&text).map_err(|e| format!("decode owner API JSON: {}", e))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let device = Arc::new(
        DeviceKeyStore::load_or_create(None).expect("failed to initialize desktop device key"),
    );
    let sandbox = Arc::new(SandboxRegistry::default());
    let home = Arc::new(RwLock::new(HomeNodeSession {
        handle: "localhost:8080".into(),
        base_url: "http://127.0.0.1:8080".into(),
        owner_token: String::new(),
        allow_local_http: true,
    }));
    let http_client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("build reqwest client");

    let proto_sandbox = sandbox.clone();
    let proto_device = device.clone();
    let proto_home = home.clone();
    let proto_http = http_client.clone();

    tauri::Builder::default()
        .manage(AppState {
            device,
            http: http_client,
            home,
            sandbox,
        })
        // Custom local protocol handler serving sandboxed iframes with real HTTP CSP headers
        // and authenticated `/assets/:id` media proxying (signed by desktop device key).
        .register_asynchronous_uri_scheme_protocol("myu-sandbox", move |_ctx, request, responder| {
            let sandbox = proto_sandbox.clone();
            let device = proto_device.clone();
            let home = proto_home.clone();
            let http = proto_http.clone();

            tauri::async_runtime::spawn(async move {
                let uri = request.uri();
                let view_id = uri.host().unwrap_or_default().to_string();
                let path = uri.path().to_string();

                let Some(entry) = sandbox.get(&view_id) else {
                    let resp = Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .header("Content-Type", "text/plain")
                        .body(b"sandbox view not found".to_vec())
                        .unwrap();
                    responder.respond(resp);
                    return;
                };

                // Authenticated private media proxy: myu-sandbox://<view-id>/assets/<id>
                if let Some(asset_id) = path.strip_prefix("/assets/") {
                    let target = format!(
                        "{}/assets/{}",
                        entry.node_endpoint.trim_end_matches('/'),
                        asset_id
                    );
                    let mut req = http.get(&target);
                    if entry.identified {
                        if let Ok(h) = home.read() {
                            if !h.handle.is_empty() {
                                if let Ok(signed) = sign_http_request(
                                    "GET",
                                    &target,
                                    &h.handle,
                                    &device.key_id,
                                    &device.signing_key,
                                    b"",
                                    Utc::now().timestamp(),
                                    None,
                                ) {
                                    req = req
                                        .header(HEADER_ACTOR, signed.actor)
                                        .header(HEADER_KEY_ID, signed.key_id)
                                        .header(HEADER_TIMESTAMP, signed.timestamp)
                                        .header(HEADER_SIGNATURE, signed.signature);
                                }
                            }
                        }
                    }
                    match req.send().await {
                        Ok(up) if up.status().is_success() => {
                            let ct = up
                                .headers()
                                .get("content-type")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("application/octet-stream")
                                .to_string();
                            let bytes = up.bytes().await.unwrap_or_default().to_vec();
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("Content-Type", ct)
                                .header("Cache-Control", "private, no-store")
                                .body(bytes)
                                .unwrap();
                            responder.respond(resp);
                        }
                        _ => {
                            let resp = Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(b"asset unavailable".to_vec())
                                .unwrap();
                            responder.respond(resp);
                        }
                    }
                    return;
                }

                // Serve sandbox HTML document with strict real HTTP Content-Security-Policy header.
                let csp = SandboxRegistry::build_csp(&entry.allowed_external_origins);
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .header("Content-Type", "text/html; charset=utf-8")
                    .header("Content-Security-Policy", csp)
                    .header("X-Content-Type-Options", "nosniff")
                    .body(entry.html.into_bytes())
                    .unwrap();
                responder.respond(resp);
            });
        })
        .invoke_handler(tauri::generate_handler![
            get_device_identity,
            configure_home_node,
            get_home_node_config,
            enroll_device_with_home_node,
            visit_node,
            interact_node,
            fetch_authenticated_asset,
            register_sandbox_view,
            owner_request,
        ])
        .run(tauri::generate_context!())
        .expect("error while running myu desktop browser");
}
