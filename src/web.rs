use crate::store::Shared;
use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinHandle};

const HTML: &str = include_str!("../web/index.html");

#[derive(Clone)]
pub struct Options {
    pub request: crate::trace::RequestOptions,
    pub policy: Arc<crate::trace::InvestigationPolicy>,
    pub archive: Option<Arc<Mutex<crate::archive::Archive>>>,
    pub policy_description: String,
    pub recording: bool,
}

#[derive(Clone)]
struct WebState {
    store: Shared,
    filter: String,
    domain: Option<String>,
    trace_slot: Arc<tokio::sync::Semaphore>,
    options: Options,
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
    Json(serde_json::json!({
        "filter": state.filter, "domain": state.domain, "diagnostics": diagnostics,
        "method":state.options.request.method, "archive_enabled":state.options.archive.is_some(),
        "redirects":state.options.request.max_redirects,"body_limit":state.options.request.max_body_bytes,
        "recording":state.options.recording,
        "policy":state.options.policy_description
    }))
}

async fn flows(State(state): State<WebState>) -> impl IntoResponse {
    let store = state.store.lock().unwrap();
    Json(
        serde_json::json!({ "scope":"independently bounded session table; packet IDs refer only to retained capture evidence", "sessions_evicted":store.snapshot(0,0).sessions_evicted, "flows":store.sessions() }),
    )
}

async fn investigate(State(state): State<WebState>, Json(request): Json<TraceRequest>) -> Response {
    let mut options = state.options.request.clone();
    if let Some(method) = request.method {
        options.method = method;
    }
    if let Some(redirects) = request.max_redirects {
        options.max_redirects = redirects;
    }
    let request = match crate::trace::InvestigationRequest::new(&request.domain, options) {
        Ok(request) => request,
        Err(error) => return failure(StatusCode::BAD_REQUEST, error),
    };
    let Ok(permit) = state.trace_slot.clone().try_acquire_owned() else {
        return (StatusCode::CONFLICT,Json(serde_json::json!({"error":"An investigation is already running. Wait for it to finish."}))).into_response();
    };
    // Keep the slot until probes finish, even if the requesting browser disconnects.
    let task = tokio::spawn(async move {
        let _permit = permit;
        let report = crate::trace::investigate_request(&request, &state.options.policy).await?;
        correlated_report(&report, &state.store)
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TraceRequest {
    domain: String,
    #[serde(default)]
    method: Option<crate::trace::RequestMethod>,
    #[serde(default)]
    max_redirects: Option<usize>,
}

fn failure(status: StatusCode, error: impl std::fmt::Display) -> Response {
    (status, Json(serde_json::json!({"error":error.to_string()}))).into_response()
}

pub fn correlated_report(
    report: &crate::trace::Report,
    store: &Shared,
) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(report)?;
    let store = store.lock().unwrap();
    let mut packets = std::collections::BTreeSet::new();
    let mut sessions = std::collections::BTreeSet::new();
    let mut attempts = Vec::new();
    let mut incomplete = false;
    for attempt in &report.connection_attempts {
        let Some(local) = attempt.local_addr else {
            incomplete = true;
            continue;
        };
        let evidence = store
            .correlate(
                local,
                attempt.remote_addr,
                attempt.transport,
                attempt.started_at,
                attempt.finished_at,
            )
            .map_err(anyhow::Error::msg)?;
        packets.extend(evidence.packet_ids.iter().copied());
        sessions.extend(evidence.candidate_session_ids.iter().cloned());
        incomplete |= evidence.evidence_incomplete;
        attempts.push(serde_json::json!({
            "local":local,"remote":attempt.remote_addr,
            "started_at":attempt.started_at,"finished_at":attempt.finished_at,
            "evidence":evidence
        }));
    }
    value["correlation"] = serde_json::json!({
        "packet_ids":packets, "candidate_session_ids":sessions, "attempts":attempts,
        "evidence_incomplete":incomplete || report.connection_attempts.is_empty() || packets.is_empty(),
        "kernel_dropped":store.kernel_dropped,
        "capture_source":store.source,
        "scope":"Retained packets matching actual HTTPS socket pairs and inclusive capture-time intervals only.",
        "note":"Capture interface and probe system route may differ; empty evidence does not prove no traffic. DNS system lookup is not exact wire attribution. Packet IDs belong only to this capture process."
    });
    Ok(value)
}

async fn export_capture(State(state): State<WebState>) -> Response {
    let result = (|| -> Result<Vec<u8>> {
        let packets = state.store.lock().unwrap().packets.clone();
        let linktype = packets.front().map_or(1, |packet| packet.linktype);
        let snaplen = packets
            .front()
            .and_then(|packet| packet.capture_metadata.as_ref())
            .map_or(65535, |metadata| metadata.snaplen);
        let mut writer = crate::pcap::PcapWriter::new(Vec::new(), linktype, snaplen)?;
        for packet in &packets {
            anyhow::ensure!(
                writer.get_ref().len() + 16 + packet.raw.len() <= 128 * 1024 * 1024,
                "Retained capture export exceeds the 128 MiB bound"
            );
            writer.write_record(&crate::capture_file::record(packet))?;
        }
        writer.flush()?;
        Ok(writer.into_inner())
    })();
    match result {
        Ok(bytes) => (
            [
                ("content-type", "application/vnd.tcpdump.pcap"),
                (
                    "content-disposition",
                    "attachment; filename=pkt-retained-window.pcap",
                ),
                ("x-pkt-export-scope", "server-retained-window"),
            ],
            bytes,
        )
            .into_response(),
        Err(error) => failure(StatusCode::UNPROCESSABLE_ENTITY, error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PacketSelection {
    ids: Vec<u64>,
}

async fn selected_packets(
    State(state): State<WebState>,
    Json(selection): Json<PacketSelection>,
) -> Response {
    if selection.ids.len() > crate::store::CAPACITY {
        return failure(
            StatusCode::BAD_REQUEST,
            "Packet selection exceeds retained-window capacity",
        );
    }
    let ids: std::collections::BTreeSet<_> = selection.ids.into_iter().collect();
    let store = state.store.lock().unwrap();
    let mut packets = Vec::new();
    for packet in store
        .packets
        .iter()
        .filter(|packet| ids.contains(&packet.id))
    {
        let value = match serde_json::to_value(packet) {
            Ok(value) => value,
            Err(error) => return failure(StatusCode::INTERNAL_SERVER_ERROR, error),
        };
        packets.push(value);
    }
    Json(serde_json::json!({"missing":ids.len()-packets.len(),"packets":packets})).into_response()
}

fn with_archive<T: Serialize>(
    state: &WebState,
    operation: impl FnOnce(&mut crate::archive::Archive) -> Result<T>,
) -> Response {
    let Some(archive) = &state.options.archive else {
        return failure(
            StatusCode::CONFLICT,
            "Report archive is disabled; enable --archive-dir at startup",
        );
    };
    match operation(&mut archive.lock().unwrap()) {
        Ok(value) => Json(value).into_response(),
        Err(error) => failure(StatusCode::BAD_REQUEST, error),
    }
}

async fn list_reports(State(state): State<WebState>) -> Response {
    with_archive(&state, |archive| {
        Ok(serde_json::json!({"reports":archive.list()?}))
    })
}

async fn save_report(
    State(state): State<WebState>,
    Json(value): Json<serde_json::Value>,
) -> Response {
    with_archive(&state, |archive| {
        if value.get("schema_version").is_some() {
            let id = value["id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("Archive envelope has no id"))?;
            return archive.import(id, serde_json::to_vec(&value)?.as_slice());
        }
        let id = value["investigation_id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("Report has no investigation_id"))?;
        archive.save(id, &value)
    })
}

async fn export_report(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let Some(archive) = &state.options.archive else {
        return failure(StatusCode::CONFLICT, "Report archive is disabled");
    };
    match archive.lock().unwrap().export(&id) {
        Ok(bytes) => (
            [
                ("content-type", "application/json"),
                (
                    "content-disposition",
                    "attachment; filename=pkt-saved-report.json",
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(error) => failure(StatusCode::BAD_REQUEST, error),
    }
}

async fn reopen_report(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    with_archive(&state, |archive| {
        let mut report = archive.reopen(&id)?.report;
        if let Some(value) = report.as_object_mut() {
            value.remove("correlation");
        }
        Ok(report)
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompareRequest {
    left: String,
    right: String,
}

async fn compare_reports(
    State(state): State<WebState>,
    Json(ids): Json<CompareRequest>,
) -> Response {
    with_archive(&state, |archive| archive.compare(&ids.left, &ids.right))
}

async fn validate_report(Json(report): Json<serde_json::Value>) -> Response {
    let validated = if report.get("schema_version").is_some() {
        serde_json::to_vec(&report)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| crate::archive::parse_import(bytes.as_slice(), 2 * 1024 * 1024))
            .map(|stored| stored.report)
    } else {
        crate::archive::validate_report(&report, 2 * 1024 * 1024)
    };
    match validated {
        Ok(mut value) => {
            if let Some(report) = value.as_object_mut() {
                report.remove("correlation");
            }
            Json(value).into_response()
        }
        Err(error) => failure(StatusCode::BAD_REQUEST, error),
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

fn router(
    store: Shared,
    token: &str,
    filter: String,
    domain: Option<String>,
    options: Options,
) -> Router {
    let base = format!("/{token}");
    Router::new()
        .route(&format!("{base}/"), get(|| async { Html(HTML) }))
        .route(&format!("{base}/api/snapshot"), get(snapshot))
        .route(&format!("{base}/api/config"), get(config))
        .route(&format!("{base}/api/flows"), get(flows))
        .route(&format!("{base}/api/trace"), post(investigate))
        .route(&format!("{base}/api/capture.pcap"), get(export_capture))
        .route(
            &format!("{base}/api/packets/select"),
            post(selected_packets),
        )
        .route(
            &format!("{base}/api/reports"),
            get(list_reports).post(save_report),
        )
        .route(
            &format!("{base}/api/reports/compare"),
            post(compare_reports),
        )
        .route(
            &format!("{base}/api/reports/validate"),
            post(validate_report),
        )
        .route(&format!("{base}/api/reports/{{id}}"), get(reopen_report))
        .route(
            &format!("{base}/api/reports/{{id}}/export"),
            get(export_report),
        )
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(axum::middleware::from_fn(protection))
        .with_state(WebState {
            store,
            filter,
            domain,
            trace_slot: Arc::new(tokio::sync::Semaphore::new(1)),
            options,
        })
}

pub async fn start(
    state: Shared,
    stop: Arc<AtomicBool>,
    port: u16,
    filter: String,
    domain: Option<String>,
    options: Options,
) -> Result<(String, u16, JoinHandle<Result<()>>)> {
    let mut bytes = [0u8; 24];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let token = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .context("Cannot bind local web port; choose another --port")?;
    let address = listener.local_addr()?;
    let url = format!("http://{address}/{token}/");
    let app = router(state.clone(), &token, filter, domain, options);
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

    fn options() -> Options {
        Options {
            request: crate::trace::RequestOptions::default(),
            policy: Arc::new(
                crate::trace::InvestigationPolicy::from_cidrs(Vec::<String>::new()).unwrap(),
            ),
            archive: None,
            policy_description: "Public-only destination policy".into(),
            recording: false,
        }
    }

    fn state() -> WebState {
        WebState {
            store: crate::store::Store::shared("unit-test".into()),
            filter: String::new(),
            domain: None,
            trace_slot: Arc::new(tokio::sync::Semaphore::new(1)),
            options: options(),
        }
    }

    #[test]
    fn browser_cannot_supply_policy_paths_or_unbounded_engine_options() {
        for field in [
            "allow_private",
            "archive_dir",
            "record_dir",
            "max_body_bytes",
            "total_timeout_ms",
        ] {
            let value = serde_json::json!({"domain":"example.com",field:"anything"});
            assert!(serde_json::from_value::<TraceRequest>(value).is_err());
        }
    }

    #[tokio::test]
    async fn pcap_export_preserves_server_bytes_and_rejects_missing_time() {
        let state = state();
        let raw = [0x12, 0x34, 0x56, 0x78];
        let mut packet = crate::packet::decode(&raw, 100, 42.0, 1);
        packet.timestamp_ns = Some(42_123_456_789);
        state.store.lock().unwrap().push(packet);
        let response = export_capture(State(state.clone())).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()["x-pkt-export-scope"],
            "server-retained-window"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let mut reader =
            crate::pcap::CaptureReader::new(bytes.as_ref(), crate::pcap::ReadLimits::default())
                .unwrap();
        let record = reader.next_record().unwrap().unwrap();
        assert_eq!(record.bytes, raw);
        assert_eq!(record.wire_len, 100);
        assert_eq!(
            record.timestamp.unwrap().unix_nanos().unwrap(),
            42_123_456_789
        );
        state.store.lock().unwrap().packets[0].timestamp_ns = None;
        assert_eq!(
            export_capture(State(state)).await.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[tokio::test]
    async fn nanoseconds_are_lossless_strings_and_archives_are_opt_in() {
        let state = state();
        let mut packet = crate::packet::decode(&[], 64, 42.0, 1);
        packet.timestamp_ns = Some(1_799_999_999_123_456_789);
        state.store.lock().unwrap().push(packet);
        let response = snapshot(State(state.clone()), Query(Cursor::default()))
            .await
            .into_response();
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["packets"][0]["timestamp_ns"], "1799999999123456789");
        assert!(value["packets"][0].get("raw").is_none());
        assert_eq!(
            list_reports(State(state.clone())).await.status(),
            StatusCode::CONFLICT
        );
        let response =
            selected_packets(State(state), Json(PacketSelection { ids: vec![1, 999] })).await;
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["missing"], 1);
        assert_eq!(value["packets"][0]["timestamp_ns"], "1799999999123456789");
    }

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
        let app = router(state, "secret", "dns".into(), None, options());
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
        assert!(flows.contains("independently bounded session table"));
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
            options: options(),
        };
        let response = investigate(
            State(state.clone()),
            Json(TraceRequest {
                domain: "http://example.com".into(),
                method: None,
                max_redirects: None,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let _busy = state.trace_slot.clone().acquire_owned().await.unwrap();
        let response = investigate(
            State(state),
            Json(TraceRequest {
                domain: "google.com".into(),
                method: None,
                max_redirects: None,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }
}
