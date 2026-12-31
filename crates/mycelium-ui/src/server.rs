//! Sovereign Loopback Web Shell (`axum::Router`). Serves embedded frontend assets (`index.html`, `styles.css`, `app.js`), verified `XChaCha20-...
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use crate::cap_isolation::WindowLabel;
use crate::error::UiError;
use crate::lifecycle::NodeLifecycleManager;
use crate::mycblob::parse_bao_root_hex;
use crate::runtime::SovereignUiRuntime;
/// Embedded Layer 7 HTML shell (`assets/index.html`).
pub const INDEX_HTML: &str = include_str!("../assets/index.html");
/// Embedded Layer 7 stylesheet (`assets/styles.css`).
pub const STYLES_CSS: &str = include_str!("../assets/styles.css");
/// Embedded Layer 7 runtime script (`assets/app.js`).
pub const APP_JS: &str = include_str!("../assets/app.js");
/// Embedded Mycelium interwoven blue, porcelain-white, and slate-grey brand emblem (`assets/icon.svg`).
pub const ICON_SVG: &str = include_str!("../assets/icon.svg");
/// Embedded GNU Affero General Public License v3.0 text (`LICENSE`).
pub const LICENSE_TEXT: &str = include_str!("../../../LICENSE");
/// Embedded third-party & Corresponding Source notices (`THIRD_PARTY_NOTICES.md`).
pub const THIRD_PARTY_NOTICES_TEXT: &str = include_str!("../../../THIRD_PARTY_NOTICES.md");
/// JSON request envelope accepted by `POST /api/ipc`.
#[derive(Clone, Debug, Deserialize)] pub struct IpcHttpRequest {
    /// IPC command identifier.
    #[serde(alias = "command")]
    pub cmd: String,
    /// Optional command JSON payload (defaults to `{}`).
    #[serde(default)] pub payload: Value,
    /// Originating window label (`"main-shell"` or `"vault-admin"`).
    #[serde(default)] pub window: Option<String>,
}
/// Build the full Sovereign Loopback Web Shell [`Router`] backed by [`SovereignUiRuntime`].
pub fn build_router(runtime: Arc<SovereignUiRuntime>) -> Router {
    build_lifecycle_router(Arc::new(NodeLifecycleManager::from_active_runtime(runtime)))
}

/// Build the full Sovereign Loopback Web Shell [`Router`] backed by [`NodeLifecycleManager`]
/// (`NodeLifecycle::Unconfigured` -> `NodeLifecycle::Active`).
pub fn build_lifecycle_router(manager: Arc<NodeLifecycleManager>) -> Router {
    let csp_header = manager.manifests().loopback_http_csp();
    let csp_val = HeaderValue::from_str(&csp_header).unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'"));
    Router::new().route("/", get(serve_index_html)).route("/styles.css", get(serve_styles_css))
        .route("/app.js", get(serve_app_js)).route("/icon.svg", get(serve_icon_svg))
        .route("/favicon.ico", get(serve_icon_svg)).route("/license", get(serve_license))
        .route("/third-party-notices", get(serve_third_party_notices))
        .route("/mycblob/{bao_root}/{filename}", get(serve_mycblob_range))
        .route("/api/event-ics/{event_id}", get(serve_event_ics))
        .route("/api/ipc", post(handle_api_ipc).layer(DefaultBodyLimit::max(64 * 1024 * 1024))).route("/api/events", get(handle_api_events))
        .route("/api/media/upload", post(handle_api_media_upload).layer(DefaultBodyLimit::max(64 * 1024 * 1024)))
        .with_state(manager).layer(middleware::from_fn_with_state(csp_val, attach_security_headers))
}
async fn attach_security_headers(State(csp): State<HeaderValue>, req: Request, next: Next,) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(HeaderName::from_static("referrer-policy"), HeaderValue::from_static("no-referrer"));
    resp
}
async fn serve_index_html() -> impl IntoResponse { (StatusCode::OK, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], INDEX_HTML) }
async fn serve_styles_css() -> impl IntoResponse { (StatusCode::OK, [(header::CONTENT_TYPE, "text/css; charset=utf-8")], STYLES_CSS) }
async fn serve_app_js() -> impl IntoResponse { (StatusCode::OK, [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")], APP_JS) }
async fn serve_icon_svg() -> impl IntoResponse { (StatusCode::OK, [(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")], ICON_SVG) }
async fn serve_license() -> impl IntoResponse { (StatusCode::OK, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], LICENSE_TEXT) }
async fn serve_third_party_notices() -> impl IntoResponse { (StatusCode::OK, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], THIRD_PARTY_NOTICES_TEXT) }
async fn serve_event_ics(
    State(manager): State<Arc<NodeLifecycleManager>>,
    Path(event_id): Path<String>,
) -> Response {
    let Some(runtime) = manager.active_runtime().await else {
        return error_response(StatusCode::NOT_FOUND, &UiError::InvalidIpcRequest("account not configured".into()));
    };
    match runtime.export_event_ics(&event_id).await {
        Ok(ics_body) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/calendar; charset=utf-8"),
                (header::CONTENT_DISPOSITION, "attachment; filename=\"mycelium-event.ics\""),
            ],
            ics_body,
        )
            .into_response(),
        Err(e) => {
            let status = match &e {
                UiError::InvalidIpcRequest(msg) if msg.contains("not found") => StatusCode::NOT_FOUND,
                UiError::InvalidIpcRequest(_) => StatusCode::BAD_REQUEST,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            error_response(status, &e)
        }
    }
}
async fn serve_mycblob_range(
    State(manager): State<Arc<NodeLifecycleManager>>, Path((bao_root_hex, filename)): Path<(String, String)>, headers: HeaderMap,
) -> Response {
    let Some(runtime) = manager.active_runtime().await else {
        return error_response(StatusCode::NOT_FOUND, &UiError::InvalidIpcRequest("account not configured".into()));
    };
    let bao_root = match parse_bao_root_hex(&bao_root_hex) { Ok(r) => r, Err(e) => return error_response(StatusCode::BAD_REQUEST, &e), };
    let range_hdr = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    match runtime.mycblob().serve_range(&bao_root, &filename, range_hdr) {
        Ok(blob_resp) => {
            let mut builder = Response::builder().status(blob_resp.status)
                .header(header::CONTENT_TYPE, blob_resp.content_type).header(header::ACCEPT_RANGES, "bytes").header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
            if let Some(cr) = blob_resp.content_range { builder = builder.header(header::CONTENT_RANGE, cr); }
            builder.body(Body::from(blob_resp.body)).unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(e) => {
            let status = match &e {
                UiError::InvalidMycblobUri(_) => StatusCode::BAD_REQUEST, UiError::BlobNotFound(_) => StatusCode::NOT_FOUND,
                UiError::InvalidByteRange(_) => StatusCode::RANGE_NOT_SATISFIABLE, UiError::BaoVerificationFailed(_) => StatusCode::INTERNAL_SERVER_ERROR,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            error_response(status, &e)
        }
    }
}
async fn handle_api_ipc(State(manager): State<Arc<NodeLifecycleManager>>, Json(req): Json<IpcHttpRequest>,) -> Response {
    let window = match req.window.as_deref() {
        Some(raw) => match WindowLabel::parse(raw) { Ok(w) => w, Err(e) => return error_response(StatusCode::BAD_REQUEST, &e), },
        None => WindowLabel::MainShell,
    };
    let payload = if req.payload.is_null() { json!({}) } else { req.payload };
    match manager.dispatch_ipc(window, &req.cmd, payload).await {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(), Err(e) => {
            let status = match &e {
                UiError::CapabilityDenied { .. } => StatusCode::FORBIDDEN, UiError::CssAstRejected(_) => StatusCode::UNPROCESSABLE_ENTITY,
                UiError::InvalidIpcRequest(_) => StatusCode::BAD_REQUEST, UiError::Caps(_) | UiError::Data(_) | UiError::Vault(_) => { StatusCode::BAD_REQUEST }
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            error_response(status, &e)
        }
    }
}
struct SseEventStream(tokio::sync::mpsc::Receiver<String>);
impl tokio_stream::Stream for SseEventStream {
    type Item = Result<Event, Infallible>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx).map(|opt| opt.map(|s| Ok(Event::default().data(s))))
    }
}
async fn handle_api_events(State(manager): State<Arc<NodeLifecycleManager>>,) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let (m_tx, m_rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        let notify = manager.lifecycle_changed_notify();
        loop {
            let (rt_id, mut b_rx) = loop {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if let Some((id, rt)) = manager.active_runtime_with_id().await {
                    let rx = rt.subscribe_events();
                    drop(rt);
                    break (id, rx);
                }
                tokio::select! {
                    _ = m_tx.closed() => return,
                    _ = notified => {}
                }
            };
            loop {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if manager.active_runtime_id() != rt_id {
                    break;
                }
                tokio::select! {
                    _ = m_tx.closed() => return,
                    _ = notified => {
                        if manager.active_runtime_id() != rt_id {
                            break;
                        }
                    }
                    recv_res = b_rx.recv() => match recv_res {
                        Ok(data) => {
                            if m_tx.send(data).await.is_err() {
                                return;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });
    Sse::new(SseEventStream(m_rx)).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("keepalive"))
}
async fn handle_api_media_upload(State(manager): State<Arc<NodeLifecycleManager>>, Json(payload): Json<Value>,) -> Response {
    match manager.dispatch_ipc(WindowLabel::MainShell, "media_upload_scrub", payload).await
    {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(), Err(e) => {
            let status = match &e {
                UiError::CapabilityDenied { .. } => StatusCode::FORBIDDEN, UiError::InvalidIpcRequest(_) | UiError::Data(_) => StatusCode::BAD_REQUEST,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            error_response(status, &e)
        }
    }
}
fn error_response(status: StatusCode, err: &UiError) -> Response { (status, Json(json!({ "ok": false, "error": err.to_string(), }))).into_response() }
