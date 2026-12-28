//! Opt-in local investigation history. Configure this once at startup, never
//! from client-supplied paths. Every read/import is treated as untrusted.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const SCHEMA_VERSION: u32 = 1;
const REDACTED: &str = "[REDACTED]";

#[derive(Clone, Debug)]
pub struct ArchiveConfig {
    pub enabled: bool,
    pub directory: PathBuf,
    pub max_reports: usize,
    pub max_report_bytes: usize,
    pub max_total_bytes: u64,
}

impl ArchiveConfig {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.enabled,
            "Investigation history is disabled; enable it explicitly at startup"
        );
        ensure!(
            (1..=10_000).contains(&self.max_reports),
            "Invalid archive report count limit"
        );
        ensure!(
            (256..=4 * 1024 * 1024).contains(&self.max_report_bytes),
            "Invalid archive report size limit"
        );
        ensure!(
            self.max_total_bytes >= self.max_report_bytes as u64 && self.max_total_bytes <= 1 << 40,
            "Invalid archive total byte limit"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredReport {
    pub schema_version: u32,
    pub id: String,
    pub saved_at_unix_ms: u64,
    pub report: Value,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReportSummary {
    pub id: String,
    pub saved_at_unix_ms: u64,
    pub domain: String,
    pub target: Option<String>,
    pub elapsed_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct PhaseComparison {
    pub name: String,
    /// One-based occurrence of this name; indexes refer to the original arrays.
    pub occurrence: usize,
    pub before_index: Option<usize>,
    pub after_index: Option<usize>,
    pub before_ms: Option<f64>,
    pub after_ms: Option<f64>,
    pub delta_ms: Option<f64>,
    pub before_ok: Option<bool>,
    pub after_ok: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct ReportComparison {
    pub before_id: String,
    pub after_id: String,
    pub domain_changed: bool,
    pub before_domain: String,
    pub after_domain: String,
    pub target_changed: bool,
    pub before_target: Option<String>,
    pub after_target: Option<String>,
    pub elapsed_delta_ms: f64,
    pub request_error_changed: bool,
    pub route_error_changed: bool,
    pub request_changed: bool,
    pub before_request: Option<Value>,
    pub after_request: Option<Value>,
    pub timings_comparable: bool,
    pub phase_layout_changed: bool,
    pub phase_layout_comparable: bool,
    pub comparison_note: String,
    pub phases: Vec<PhaseComparison>,
}

pub struct Archive {
    directory: Directory,
    config: ArchiveConfig,
}

struct Inventory {
    reports: Vec<String>,
    count: usize,
    bytes: u64,
}

impl Archive {
    pub fn open(config: ArchiveConfig) -> Result<Self> {
        config.validate()?;
        let directory = Directory::open(&config.directory)?;
        let mut archive = Self { directory, config };
        archive.list()?;
        Ok(archive)
    }

    /// Existing IDs are immutable; collisions and full archives are errors.
    pub fn save(&mut self, id: &str, report: &Value) -> Result<StoredReport> {
        valid_id(id)?;
        let report = validate_report(report, self.config.max_report_bytes)?;
        let stored = StoredReport {
            schema_version: SCHEMA_VERSION,
            id: id.into(),
            saved_at_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_millis()
                .try_into()?,
            report,
        };
        let bytes = bounded_json(&stored, self.config.max_report_bytes)?;
        let _lock = self.directory.lock()?;
        let entries = self.entries()?;
        ensure!(
            entries.count < self.config.max_reports,
            "Investigation archive is full"
        );
        ensure!(
            bytes.len() as u64 <= self.config.max_total_bytes.saturating_sub(entries.bytes),
            "Investigation archive byte limit exceeded"
        );
        self.directory
            .publish(&format!("report-{id}.json"), &bytes)?;
        Ok(stored)
    }

    /// Accepts only the versioned export envelope, not arbitrary JSON files.
    pub fn import(&mut self, id: &str, input: impl Read) -> Result<StoredReport> {
        valid_id(id)?;
        let stored = parse_import(input, self.config.max_report_bytes)?;
        self.save(id, &stored.report)
    }

    pub fn reopen(&mut self, id: &str) -> Result<StoredReport> {
        valid_id(id)?;
        let _lock = self.directory.lock()?;
        self.load(id)
    }

    /// Exports redacted, validated JSON even if a stored file was modified.
    pub fn export(&mut self, id: &str) -> Result<Vec<u8>> {
        let stored = self.reopen(id)?;
        bounded_json(&stored, self.config.max_report_bytes)
    }

    pub fn list(&mut self) -> Result<Vec<ReportSummary>> {
        let _lock = self.directory.lock()?;
        let entries = self.entries()?;
        let mut reports = Vec::with_capacity(entries.reports.len());
        for id in entries.reports {
            let stored = self.load(&id)?;
            reports.push(ReportSummary {
                id: stored.id,
                saved_at_unix_ms: stored.saved_at_unix_ms,
                domain: stored.report["domain"].as_str().unwrap().into(),
                target: target(&stored.report),
                elapsed_ms: stored.report["elapsed_ms"].as_f64().unwrap(),
            });
        }
        reports.sort_by(|a, b| {
            b.saved_at_unix_ms
                .cmp(&a.saved_at_unix_ms)
                .then(a.id.cmp(&b.id))
        });
        Ok(reports)
    }

    pub fn compare(&mut self, before: &str, after: &str) -> Result<ReportComparison> {
        valid_id(before)?;
        valid_id(after)?;
        let _lock = self.directory.lock()?;
        let a = self.load(before)?;
        let b = self.load(after)?;
        let before_request = request_identity(&a.report);
        let after_request = request_identity(&b.report);
        let request_changed = before_request != after_request;
        let identity_redacted = [&before_request, &after_request]
            .iter()
            .filter_map(|r| r.as_ref())
            .map(serde_json::to_string)
            .collect::<std::result::Result<Vec<_>, _>>()?
            .iter()
            .any(|text| text.contains(REDACTED));
        let before_layout = phase_layout(&a.report);
        let after_layout = phase_layout(&b.report);
        let before_phases = phase_occurrences(&a.report);
        let after_phases = phase_occurrences(&b.report);
        let phase_layout_changed = before_layout != after_layout
            || before_phases
                .iter()
                .map(|s| &s.2["name"])
                .ne(after_phases.iter().map(|s| &s.2["name"]));
        let phase_layout_comparable = !phase_layout_changed
            && before_layout.is_some()
            && !serde_json::to_string(&before_layout)?.contains(REDACTED);
        let timings_comparable = before_request.is_some()
            && after_request.is_some()
            && !request_changed
            && !identity_redacted
            && phase_layout_comparable
            && a.report["target"] == b.report["target"]
            && a.report["domain"] == b.report["domain"];
        let comparison_note = if timings_comparable {
            "Same saved URL, method, options, selected target and ordered phase/redirect/attempt layout; network conditions may still differ."
        } else {
            "Timing deltas are observational, not like-for-like: request metadata is missing, redacted, or differs, the domain/selected target changed, or phase/redirect/attempt layouts differ or are ambiguous. Unaligned phases are shown separately without phase deltas."
        }.into();
        let row = |x: Option<&(usize, usize, &Value)>, y: Option<&(usize, usize, &Value)>| {
            let (_, occurrence, stage) = x.or(y).unwrap();
            let before_ms = x.and_then(|s| s.2["ms"].as_f64());
            let after_ms = y.and_then(|s| s.2["ms"].as_f64());
            PhaseComparison {
                name: stage["name"].as_str().unwrap().into(),
                occurrence: *occurrence,
                before_index: x.map(|s| s.0),
                after_index: y.map(|s| s.0),
                before_ms,
                after_ms,
                delta_ms: before_ms.zip(after_ms).map(|(x, y)| y - x),
                before_ok: x.and_then(|s| s.2["ok"].as_bool()),
                after_ok: y.and_then(|s| s.2["ok"].as_bool()),
            }
        };
        let phases = if phase_layout_comparable {
            before_phases
                .iter()
                .zip(&after_phases)
                .map(|(x, y)| row(Some(x), Some(y)))
                .collect()
        } else {
            before_phases
                .iter()
                .map(|x| row(Some(x), None))
                .chain(after_phases.iter().map(|y| row(None, Some(y))))
                .collect()
        };
        Ok(ReportComparison {
            before_id: before.into(),
            after_id: after.into(),
            domain_changed: a.report["domain"] != b.report["domain"],
            before_domain: a.report["domain"].as_str().unwrap().into(),
            after_domain: b.report["domain"].as_str().unwrap().into(),
            target_changed: a.report["target"] != b.report["target"],
            before_target: target(&a.report),
            after_target: target(&b.report),
            elapsed_delta_ms: b.report["elapsed_ms"].as_f64().unwrap()
                - a.report["elapsed_ms"].as_f64().unwrap(),
            request_error_changed: a.report["request_error"] != b.report["request_error"],
            route_error_changed: a.report["route_error"] != b.report["route_error"],
            request_changed,
            before_request,
            after_request,
            timings_comparable,
            phase_layout_changed,
            phase_layout_comparable,
            comparison_note,
            phases,
        })
    }

    fn entries(&self) -> Result<Inventory> {
        let mut inventory = Inventory {
            reports: Vec::new(),
            count: 0,
            bytes: 0,
        };
        for name in self.directory.names()? {
            let id = name
                .strip_prefix("report-")
                .and_then(|s| s.strip_suffix(".json"));
            if let Some(id) = id {
                valid_id(id)?;
                inventory.reports.push(id.into());
            }
            // Interrupted writes consume quota but are never automatically
            // deleted or adopted by a later process.
            if id.is_some() || name.starts_with(".pending-") {
                let file = self.directory.read(&name)?;
                let length = file.metadata()?.len();
                ensure!(
                    length <= self.config.max_report_bytes as u64,
                    "Oversized stored report"
                );
                inventory.bytes = inventory
                    .bytes
                    .checked_add(length)
                    .context("Archive size overflow")?;
                ensure!(
                    inventory.bytes <= self.config.max_total_bytes,
                    "Investigation archive byte limit exceeded"
                );
                ensure!(
                    inventory.count < self.config.max_reports,
                    "Investigation archive count limit exceeded"
                );
                inventory.count += 1;
            }
        }
        Ok(inventory)
    }

    fn load(&self, id: &str) -> Result<StoredReport> {
        let file = self.directory.read(&format!("report-{id}.json"))?;
        let stored = parse_import(file, self.config.max_report_bytes)?;
        ensure!(stored.id == id, "Stored investigation ID mismatch");
        Ok(stored)
    }
}

fn target(report: &Value) -> Option<String> {
    report["target"].as_str().map(str::to_owned)
}

fn request_identity(report: &Value) -> Option<Value> {
    report.get("request").map(|request| {
        serde_json::json!({
            "url": request["url"], "method": request["method"], "options": request["options"],
        })
    })
}

fn phase_occurrences(report: &Value) -> Vec<(usize, usize, &Value)> {
    let mut counts = std::collections::BTreeMap::new();
    report["stages"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(index, stage)| {
            let count = counts.entry(stage["name"].as_str().unwrap()).or_insert(0);
            *count += 1;
            (index, *count, stage)
        })
        .collect()
}

/// Ignore volatile socket source ports, clocks and timings, but never align
/// repeated phases by name alone or across different redirect/fallback paths.
fn phase_layout(report: &Value) -> Option<Value> {
    let stages = phase_occurrences(report);
    let repeated = stages.iter().any(|(_, occurrence, _)| *occurrence > 1);
    let redirects = match report.get("redirects") {
        Some(legs) => Some(
            legs.as_array()?
                .iter()
                .map(|leg| {
                    Some(serde_json::json!({
                        "index": leg["index"].as_u64()?,
                        "url": leg["url"].as_str()?,
                        "method": leg["method"].as_str()?,
                    }))
                })
                .collect::<Option<Vec<_>>>()?,
        ),
        None => None,
    };
    let attempts = match report.get("connection_attempts") {
        Some(attempts) => Some(
            attempts
                .as_array()?
                .iter()
                .map(|attempt| {
                    Some(serde_json::json!({
                        "leg": attempt["leg"].as_u64()?,
                        "transport": attempt["transport"].as_str()?,
                        "remote_addr": attempt["remote_addr"].as_str()?,
                        "connected": attempt["connected"].as_bool()?,
                        "phase": attempt["phase"].as_str()?,
                    }))
                })
                .collect::<Option<Vec<_>>>()?,
        ),
        None => None,
    };
    if repeated
        && (redirects.as_ref().is_none_or(Vec::is_empty)
            || attempts.as_ref().is_none_or(Vec::is_empty))
    {
        return None;
    }
    Some(serde_json::json!({
        "names": stages.iter().map(|(_, _, stage)| &stage["name"]).collect::<Vec<_>>(),
        "redirects": redirects, "attempts": attempts,
    }))
}

fn valid_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 64
            && id
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_'),
        "Invalid investigation ID"
    );
    Ok(())
}

fn validate_envelope(stored: &StoredReport) -> Result<()> {
    ensure!(
        stored.schema_version == SCHEMA_VERSION,
        "Unsupported investigation archive schema"
    );
    valid_id(&stored.id)
}

fn finite_time(value: &Value) -> bool {
    value
        .as_f64()
        .is_some_and(|v| v.is_finite() && (0.0..=1e12).contains(&v))
}

/// In-memory validation/redaction for callers with history disabled.
pub fn validate_report(report: &Value, max_bytes: usize) -> Result<Value> {
    ensure!(
        (256..=4 * 1024 * 1024).contains(&max_bytes),
        "Invalid report size limit"
    );
    let mut nodes = 0;
    validate_tree(report, 0, &mut nodes)?;
    bounded_json(report, max_bytes)?;
    let report = sanitized_report(report.clone())?;
    bounded_json(&report, max_bytes)?;
    Ok(report)
}

/// Validates the versioned export envelope without enabling disk persistence.
pub fn parse_import(input: impl Read, max_bytes: usize) -> Result<StoredReport> {
    ensure!(
        (256..=4 * 1024 * 1024).contains(&max_bytes),
        "Invalid report size limit"
    );
    let bytes = read_bounded(input, max_bytes)?;
    let mut stored: StoredReport =
        serde_json::from_slice(&bytes).context("Invalid investigation archive JSON")?;
    validate_envelope(&stored)?;
    stored.report = sanitized_report(stored.report)?;
    bounded_json(&stored, max_bytes)?;
    Ok(stored)
}

fn sanitized_report(mut report: Value) -> Result<Value> {
    let mut nodes = 0;
    validate_tree(&report, 0, &mut nodes)?;
    ensure!(report.is_object(), "Investigation report must be an object");
    if let Some(request) = report.get("request") {
        ensure!(request.is_object(), "Invalid request metadata");
        ensure!(
            request["url"].as_str().is_some_and(|url| url.len() <= 8192
                && (url.starts_with("https://") || url.starts_with("http://"))
                && !url.chars().any(|c| c.is_whitespace() || c.is_control())),
            "Invalid request URL"
        );
        ensure!(
            matches!(request["method"].as_str(), Some("HEAD" | "GET")),
            "Invalid request method"
        );
        ensure!(
            request["options"].is_object() && request["note"].is_string(),
            "Invalid request options/note"
        );
    }
    ensure!(
        report["domain"]
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= 2048),
        "Invalid report domain"
    );
    ensure!(
        finite_time(&report["elapsed_ms"]),
        "Invalid report elapsed time"
    );
    if !report["target"].is_null() {
        ensure!(
            report["target"]
                .as_str()
                .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok()),
            "Invalid report target"
        );
    }
    let addresses = report["addresses"]
        .as_array()
        .context("Invalid report addresses")?;
    ensure!(
        addresses.len() <= 1024
            && addresses.iter().all(|v| v
                .as_str()
                .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())),
        "Invalid report addresses"
    );
    let stages = report["stages"]
        .as_array()
        .context("Invalid report phases")?;
    ensure!(stages.len() <= 128, "Too many report phases");
    for stage in stages {
        let name = stage["name"].as_str().context("Invalid phase name")?;
        ensure!(
            !name.is_empty()
                && name.len() <= 128
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b" _/().-".contains(&c)),
            "Invalid phase name"
        );
        ensure!(
            finite_time(&stage["ms"]) && stage["ok"].is_boolean(),
            "Invalid phase timing/status"
        );
        validate_fields(&stage["fields"])?;
        ensure!(stage["detail"].is_string(), "Invalid phase detail");
    }
    validate_fields(&report["route_fields"])?;
    ensure!(report["route_note"].is_string(), "Invalid route note");
    let hops = report["hops"].as_array().context("Invalid route hops")?;
    ensure!(hops.len() <= 255, "Too many route hops");
    for hop in hops {
        ensure!(
            hop["ttl"]
                .as_u64()
                .is_some_and(|ttl| (1..=255).contains(&ttl)),
            "Invalid route hop TTL"
        );
        ensure!(
            hop["address"].is_null()
                || hop["address"]
                    .as_str()
                    .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok()),
            "Invalid route hop address"
        );
        ensure!(
            hop["ms"].is_null() || finite_time(&hop["ms"]),
            "Invalid route hop time"
        );
        ensure!(hop["status"].is_string(), "Invalid route hop status");
        for key in ["icmp_type", "icmp_code"] {
            ensure!(
                hop[key].is_null() || hop[key].as_u64().is_some_and(|n| n <= 255),
                "Invalid route ICMP metadata"
            );
        }
    }
    for key in ["request_error", "route_error"] {
        ensure!(
            report[key].is_null() || report[key].is_string(),
            "Invalid report error"
        );
    }
    redact(&mut report, None);
    Ok(report)
}

fn validate_fields(fields: &Value) -> Result<()> {
    let fields = fields.as_array().context("Invalid report fields")?;
    ensure!(fields.len() <= 256, "Too many report fields");
    for pair in fields {
        let pair = pair.as_array().context("Invalid report field pair")?;
        ensure!(
            pair.len() == 2 && pair.iter().all(Value::is_string),
            "Invalid report field pair"
        );
    }
    Ok(())
}

fn validate_tree(value: &Value, depth: usize, nodes: &mut usize) -> Result<()> {
    *nodes += 1;
    ensure!(
        depth <= 32 && *nodes <= 16_384,
        "Investigation report complexity limit exceeded"
    );
    match value {
        Value::String(s) => ensure!(s.len() <= 64 * 1024, "Investigation string limit exceeded"),
        Value::Array(a) => {
            for v in a {
                validate_tree(v, depth + 1, nodes)?;
            }
        }
        Value::Object(o) => {
            for (k, v) in o {
                ensure!(k.len() <= 1024, "Investigation key limit exceeded");
                validate_tree(v, depth + 1, nodes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn sensitive(name: &str) -> bool {
    let normalized: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .flat_map(char::to_lowercase)
        .collect();
    [
        "authorization",
        "cookie",
        "token",
        "secret",
        "password",
        "apikey",
        "credential",
        "signature",
        "privatekey",
        "session",
        "csrf",
        "nonce",
        "headers",
        "contentsecuritypolicy",
        "authenticationinfo",
        "authenticate",
    ]
    .iter()
    .any(|needle| normalized.contains(needle))
}

fn redact(value: &mut Value, key: Option<&str>) {
    if key.is_some_and(sensitive) {
        *value = Value::String(REDACTED.into());
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                redact(value, Some(key));
            }
        }
        Value::Array(values) => {
            if values.len() == 2 && values[0].is_string() && values[1].is_string() {
                if sensitive(values[0].as_str().unwrap()) {
                    values[1] = Value::String(REDACTED.into());
                } else {
                    let name = values[0].as_str().unwrap().to_owned();
                    redact(&mut values[1], Some(&name));
                }
            } else {
                for value in values {
                    redact(value, None);
                }
            }
        }
        Value::String(text) => {
            // Unstructured header text cannot be safely classified by callers.
            if text.lines().any(|line| {
                line.split_once(':')
                    .is_some_and(|(key, _)| sensitive(key.trim()))
            }) {
                *text = REDACTED.into();
            } else {
                *text = redact_queries(&redact_urls(text));
            }
        }
        _ => {}
    }
}

fn redact_urls(text: &str) -> String {
    let mut output = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("//") {
        let authority_start = start + 2;
        output.push_str(&rest[..authority_start]);
        let end = rest[authority_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
            .map_or(rest.len(), |n| authority_start + n);
        let url = &rest[authority_start..end];
        let authority_end = url.find(['/', '?', '#']).unwrap_or(url.len());
        let authority = &url[..authority_end];
        if let Some((_, host)) = authority.rsplit_once('@') {
            output.push_str("[REDACTED]@");
            output.push_str(host);
        } else {
            output.push_str(authority);
        }
        let suffix = &url[authority_end..];
        let cut = suffix.find(['?', '#']).unwrap_or(suffix.len());
        output.push_str(&suffix[..cut]);
        if cut < suffix.len() {
            output.push_str("?[REDACTED]");
        }
        rest = &rest[end..];
    }
    output.push_str(rest);
    output
}

fn redact_queries(text: &str) -> String {
    let mut result = String::new();
    for token in text.split_inclusive(char::is_whitespace) {
        let body = token.trim_end_matches(char::is_whitespace);
        if let Some(cut) = body.find(['?', '#']) {
            result.push_str(&body[..cut]);
            result.push_str("?[REDACTED]");
            result.push_str(&token[body.len()..]);
        } else {
            result.push_str(token);
        }
    }
    result
}

fn read_bounded(input: impl Read, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= max,
        "Investigation report size limit exceeded"
    );
    Ok(bytes)
}

fn bounded_json(value: &impl Serialize, max: usize) -> Result<Vec<u8>> {
    struct Bounded {
        bytes: Vec<u8>,
        max: usize,
    }
    impl Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.max.saturating_sub(self.bytes.len()) {
                return Err(std::io::Error::other(
                    "Investigation report size limit exceeded",
                ));
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut output = Bounded {
        bytes: Vec::new(),
        max,
    };
    serde_json::to_writer(&mut output, value)?;
    Ok(output.bytes)
}

/// Anchored, no-follow directory operations shared with raw recording. No path
/// is resolved again after opening the directory, including during rotation.
#[cfg(unix)]
pub(crate) struct Directory {
    file: File,
}

#[cfg(unix)]
pub(crate) struct DirectoryLock<'a>(&'a File);

#[cfg(unix)]
impl Drop for DirectoryLock<'_> {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // Closing the descriptor also releases the lock on process exit.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(unix)]
impl Directory {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        use std::os::{
            fd::{AsRawFd, FromRawFd},
            unix::{
                ffi::OsStrExt,
                fs::{MetadataExt, OpenOptionsExt},
            },
        };
        ensure!(!path.as_os_str().is_empty(), "Empty persistence directory");
        let mut dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(if path.is_absolute() {
                Path::new("/")
            } else {
                Path::new(".")
            })?;
        let components: Vec<_> = path.components().collect();
        for (index, component) in components.iter().enumerate() {
            let Component::Normal(name) = component else {
                ensure!(
                    matches!(component, Component::RootDir | Component::CurDir),
                    "Parent traversal is not allowed"
                );
                continue;
            };
            let name = CString::new(name.as_bytes())?;
            let mut fd = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound
                && index + 1 == components.len()
            {
                let made = unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) };
                if made < 0
                    && std::io::Error::last_os_error().kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(std::io::Error::last_os_error())
                        .context("Cannot create persistence directory");
                }
                dir.sync_all()?;
                fd = unsafe {
                    libc::openat(
                        dir.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
            }
            if fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("Cannot open no-follow persistence directory");
            }
            dir = unsafe { File::from_raw_fd(fd) };
        }
        let meta = dir.metadata()?;
        ensure!(
            meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
            "Persistence directory must be owned by this user with mode 0700"
        );
        Ok(Self { file: dir })
    }

    pub(crate) fn lock(&self) -> Result<DirectoryLock<'_>> {
        use std::os::fd::AsRawFd;
        if unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(std::io::Error::last_os_error()).context("Persistence directory is busy");
        }
        Ok(DirectoryLock(&self.file))
    }

    fn name(name: &str) -> Result<CString> {
        ensure!(
            !name.is_empty() && name != "." && name != ".." && !name.contains('/'),
            "Invalid persistence filename"
        );
        Ok(CString::new(name)?)
    }

    pub(crate) fn create(&self, name: &str) -> Result<File> {
        use std::os::fd::{AsRawFd, FromRawFd};
        let name = Self::name(name)?;
        let fd = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("Cannot create private evidence file");
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    pub(crate) fn read(&self, name: &str) -> Result<File> {
        use std::os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::MetadataExt,
        };
        let name = Self::name(name)?;
        let fd = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("Cannot read evidence file");
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        ensure!(
            meta.is_file()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o077 == 0
                && meta.nlink() == 1,
            "Evidence file must be a private, owned regular file without hard links"
        );
        Ok(file)
    }

    pub(crate) fn remove_owned(&self, name: &str, owned: &File) -> Result<()> {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
        let current = self.read(name)?;
        let a = current.metadata()?;
        let b = owned.metadata()?;
        ensure!(
            a.dev() == b.dev() && a.ino() == b.ino(),
            "Evidence file was replaced; refusing removal"
        );
        let name = Self::name(name)?;
        if unsafe { libc::unlinkat(self.file.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("Cannot remove owned evidence file");
        }
        self.sync()
    }

    pub(crate) fn sync(&self) -> Result<()> {
        self.file
            .sync_all()
            .context("Cannot sync evidence directory")
    }

    fn publish(&self, name: &str, bytes: &[u8]) -> Result<()> {
        use std::os::fd::AsRawFd;
        let temporary = format!(".pending-{}", unique_id()?);
        let mut file = self.create(&temporary)?;
        let write = file.write_all(bytes).and_then(|()| file.sync_all());
        if let Err(error) = write {
            self.remove_owned(&temporary, &file)
                .context(format!("Cannot write report: {error}"))?;
            return Err(error).context("Cannot write report");
        }
        let from = Self::name(&temporary)?;
        let to = Self::name(name)?;
        if unsafe {
            libc::linkat(
                self.file.as_raw_fd(),
                from.as_ptr(),
                self.file.as_raw_fd(),
                to.as_ptr(),
                0,
            )
        } != 0
        {
            let error = std::io::Error::last_os_error();
            self.remove_owned(&temporary, &file)
                .context(format!("Cannot publish report: {error}"))?;
            return Err(error).context("Cannot publish report (IDs cannot be overwritten)");
        }
        // The temporary and final names intentionally share this inode here.
        if unsafe { libc::unlinkat(self.file.as_raw_fd(), from.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("Report published but temporary cleanup failed");
        }
        self.sync()
    }

    fn names(&self) -> Result<Vec<String>> {
        use std::{ffi::CStr, os::fd::AsRawFd};
        // A separate open description avoids sharing readdir's directory offset.
        let dot = CString::new(".")?;
        let fd = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                dot.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("Cannot enumerate evidence directory");
        }
        let dir = unsafe { libc::fdopendir(fd) };
        if dir.is_null() {
            let error = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(error.into());
        }
        struct Close(*mut libc::DIR);
        impl Drop for Close {
            fn drop(&mut self) {
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }
        let _close = Close(dir);
        let mut names = Vec::new();
        loop {
            #[cfg(target_os = "linux")]
            unsafe {
                *libc::__errno_location() = 0;
            }
            #[cfg(not(target_os = "linux"))]
            unsafe {
                *libc::__error() = 0;
            }
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(0) {
                    return Err(error).context("Cannot enumerate evidence directory");
                }
                break;
            }
            let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let name = bytes
                .to_str()
                .context("Non-UTF8 evidence directory entry")?;
            if name != "." && name != ".." {
                ensure!(
                    names.len() < 20_000,
                    "Persistence directory entry limit exceeded"
                );
                names.push(name.into());
            }
        }
        Ok(names)
    }
}

pub(crate) fn unique_id() -> Result<String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    Ok(format!(
        "{:x}-{:x}-{:x}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}
