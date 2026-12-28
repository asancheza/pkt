use crate::store::Shared;
use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use std::{
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinHandle};

const HTML: &str = include_str!("../web/index.html");

#[derive(Clone)]
struct WebState {
    store: Shared,
    filter: String,
    domain: Option<String>,
    trace_slot: Arc<tokio::sync::Semaphore>,
}

#[derive(Deserialize, Default)]
struct Cursor {
    #[serde(default)]
    after: u64,
}

async fn snapshot(
    State(state): State<WebState>,
    Query(cursor): Query<Cursor>,
) -> impl IntoResponse {
    Json(state.store.lock().unwrap().snapshot(cursor.after, 500))
}

async fn config(State(state): State<WebState>) -> impl IntoResponse {
    let diagnostics = state.store.lock().unwrap().status == "diagnostics";
    Json(
        serde_json::json!({ "filter": state.filter, "domain": state.domain, "diagnostics": diagnostics }),
    )
}

async fn flows(State(state): State<WebState>) -> impl IntoResponse {
    let store = state.store.lock().unwrap();
    Json(
        serde_json::json!({ "scope":"retained packets only", "flows":crate::flow::summarize(&store.packets) }),
    )
}

async fn investigate(
    State(state): State<WebState>,
    Json(request): Json<crate::trace::Request>,
) -> Response {
    if let Err(error) = crate::trace::domain(&request.domain) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":error.to_string()})),
        )
            .into_response();
    }
    let Ok(permit) = state.trace_slot.clone().try_acquire_owned() else {
        return (StatusCode::CONFLICT,Json(serde_json::json!({"error":"An investigation is already running. Wait for it to finish."}))).into_response();
    };
    // Keep the slot until probes finish, even if the requesting browser disconnects.
    let task = tokio::spawn(async move {
        let _permit = permit;
        crate::trace::investigate(&request.domain).await
    });
    match task.await {
        Ok(Ok(report)) => Json(report).into_response(),
        Ok(Err(error)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":format!("{error:#}")})),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error":format!("Investigation task failed: {error}")})),
        )
            .into_response(),
    }
}
async fn protection(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let headers = request.headers();
    let is_document_navigation = request.method() == axum::http::Method::GET
        && request.uri().path().ends_with('/')
        && headers
            .get("sec-fetch-mode")
            .is_some_and(|v| v == "navigate")
        && headers
            .get("sec-fetch-dest")
            .is_some_and(|v| v == "document");
    if headers
        .get("sec-fetch-site")
        .is_some_and(|value| value == "cross-site")
        && !is_document_navigation
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let origin_matches = |origin: &str| {
        headers
            .get("host")
            .and_then(|host| host.to_str().ok())
            .is_some_and(|host| origin == format!("http://{host}"))
    };
    if headers
        .get("origin")
        .is_some_and(|origin| !origin.to_str().is_ok_and(origin_matches))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(request).await;
    response.headers_mut().extend(security_headers());
    response
}

fn security_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers
}

fn router(store: Shared, token: &str, filter: String, domain: Option<String>) -> Router {
    let base = format!("/{token}");
    Router::new()
        .route(&format!("{base}/"), get(|| async { Html(HTML) }))
        .route(&format!("{base}/api/snapshot"), get(snapshot))
        .route(&format!("{base}/api/config"), get(config))
        .route(&format!("{base}/api/flows"), get(flows))
        .route(&format!("{base}/api/trace"), post(investigate))
        .layer(DefaultBodyLimit::max(4096))
        .layer(axum::middleware::from_fn(protection))
        .with_state(WebState {
            store,
            filter,
            domain,
            trace_slot: Arc::new(tokio::sync::Semaphore::new(1)),
        })
}

pub async fn start(
    state: Shared,
    stop: Arc<AtomicBool>,
    port: u16,
    filter: String,
    domain: Option<String>,
) -> Result<(String, u16, JoinHandle<Result<()>>)> {
    let mut bytes = [0u8; 24];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let token = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .context("Cannot bind local web port; choose another --port")?;
    let address = listener.local_addr()?;
    let url = format!("http://{address}/{token}/");
    let app = router(state.clone(), &token, filter, domain);
    let shutdown = stop.clone();
    let task = tokio::spawn(async move {
        let result = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                while !shutdown.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await;
        if let Err(error) = result {
            state.lock().unwrap().error = Some(format!("Web server failed: {error}"));
            stop.store(true, Ordering::Relaxed);
            return Err(error.into());
        }
        Ok(())
    });
    Ok((url, address.port(), task))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    async fn request(address: std::net::SocketAddr, path: &str, extra: &str) -> String {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(
                format!(
                    "GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n{extra}\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        String::from_utf8(bytes).unwrap()
    }

    #[tokio::test]
    async fn serves_real_state_only_at_secret_path_without_cross_site_access() {
        let state = crate::store::Store::shared("unit-test".into());
        state
            .lock()
            .unwrap()
            .push(crate::packet::decode(&[], 64, 42.0, 1));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = router(state, "secret", "dns".into(), None);
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let data = request(address, "/secret/api/snapshot?after=0", "").await;
        assert!(data.starts_with("HTTP/1.1 200"));
        assert!(data.contains("\"total\":1"));
        assert!(data.contains("\"length\":64"));
        assert!(data.contains("cache-control: no-store"));
        let flows = request(address, "/secret/api/flows", "").await;
        assert!(flows.starts_with("HTTP/1.1 200"));
        assert!(flows.contains("\"scope\":\"retained packets only\""));
        assert!(flows.contains("\"flows\":[]"));
        let mut stream = TcpStream::connect(address).await.unwrap();
        let body = r#"{"domain":"google.com"}"#;
        stream.write_all(format!("POST /secret/api/trace HTTP/1.1\r\nHost: {address}\r\nOrigin: https://untrusted.invalid\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 403"));
        assert!(request(address, "/", "").await.starts_with("HTTP/1.1 404"));
        assert!(
            request(address, "/secret/", "Sec-Fetch-Site: cross-site\r\n")
                .await
                .starts_with("HTTP/1.1 403")
        );
        let navigation = "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n";
        assert!(
            request(address, "/secret/", navigation)
                .await
                .starts_with("HTTP/1.1 200")
        );
        assert!(
            request(address, "/secret/api/snapshot", navigation)
                .await
                .starts_with("HTTP/1.1 403")
        );
        assert!(
            request(
                address,
                "/secret/api/snapshot",
                "Origin: https://untrusted.invalid\r\n"
            )
            .await
            .starts_with("HTTP/1.1 403")
        );
        assert!(
            request(address, "/secret/api/snapshot?after=no", "")
                .await
                .starts_with("HTTP/1.1 400")
        );
        task.abort();
    }

    #[tokio::test]
    async fn rejects_invalid_and_concurrent_investigations_without_sending_probes() {
        let state = WebState {
            store: crate::store::Store::shared("diagnostics".into()),
            filter: String::new(),
            domain: None,
            trace_slot: Arc::new(tokio::sync::Semaphore::new(1)),
        };
        let response = investigate(
            State(state.clone()),
            Json(crate::trace::Request {
                domain: "127.0.0.1".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let _busy = state.trace_slot.clone().acquire_owned().await.unwrap();
        let response = investigate(
            State(state),
            Json(crate::trace::Request {
                domain: "google.com".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }
}
