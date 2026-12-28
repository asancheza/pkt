use super::{InvestigationPolicy, Report, Stage, certificate_fields, dns, response_headers, stage};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant as Clock, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpSocket,
    time::{Instant, timeout_at},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};
use url::{Host, Url};

const MAX_URL_BYTES: usize = 4096;
const MAX_RESOLVED: usize = 32;
const MAX_ATTEMPTS: usize = 32;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum RequestMethod {
    #[default]
    Head,
    Get,
}

impl RequestMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::Head => "HEAD",
            Self::Get => "GET",
        }
    }
}

/// Caller-selected limits are validated once and cannot be changed in flight.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RequestOptions {
    pub method: RequestMethod,
    pub max_redirects: usize,
    pub max_addresses: usize,
    pub max_body_bytes: usize,
    pub total_timeout_ms: u64,
    pub attempt_timeout_ms: u64,
    pub trace_route: bool,
}

impl Default for RequestOptions {
    fn default() -> Self {
        Self {
            method: RequestMethod::Head,
            max_redirects: 5,
            max_addresses: 8,
            max_body_bytes: 65_536,
            total_timeout_ms: 25_000,
            attempt_timeout_ms: 5_000,
            trace_route: true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct InvestigationRequest {
    url: Url,
    options: RequestOptions,
}

impl InvestigationRequest {
    pub fn new(input: &str, options: RequestOptions) -> Result<Self> {
        if options.max_redirects > 5
            || !(1..=8).contains(&options.max_addresses)
            || !(1..=65_536).contains(&options.max_body_bytes)
            || !(100..=30_000).contains(&options.total_timeout_ms)
            || !(100..=5_000).contains(&options.attempt_timeout_ms)
        {
            bail!(
                "Limits: redirects 0..5, addresses 1..8 per leg (32 attempts total), body 1..65536 bytes, total 100..30000 ms, attempt 100..5000 ms"
            );
        }
        Ok(Self {
            url: parse_url(input)?,
            options,
        })
    }

    pub fn hostname(&self) -> &str {
        match self.url.host().expect("validated HTTPS host") {
            Host::Domain(host) => host,
            _ => self
                .url
                .host_str()
                .expect("validated HTTPS host")
                .trim_matches(['[', ']']),
        }
    }

    pub fn url(&self) -> &str {
        self.url.as_str()
    }

    pub fn options(&self) -> &RequestOptions {
        &self.options
    }
}

fn parse_url(input: &str) -> Result<Url> {
    if input.len() > MAX_URL_BYTES
        || input
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
    {
        bail!("URL exceeds 4096 bytes or contains whitespace, controls or backslashes");
    }
    let url = if input.contains("://") {
        Url::parse(input)
    } else {
        Url::parse(&format!("https://{input}"))
    }?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || input
            .split("://")
            .last()
            .unwrap_or(input)
            .split('/')
            .next()
            .unwrap_or("")
            .contains('@')
        || url.fragment().is_some()
        || url.port_or_known_default() == Some(0)
        || url.as_str().len() > MAX_URL_BYTES
    {
        bail!("Only HTTPS URLs without credentials, fragments or port zero are supported");
    }
    match url.host().context("URL has no host")? {
        Host::Domain(host) => {
            if host.len() > 253
                || !host.contains('.')
                || !host.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                bail!("Enter a fully qualified hostname or an explicitly permitted IP literal");
            }
        }
        Host::Ipv4(_) | Host::Ipv6(_) => (),
    }
    Ok(url)
}

fn hostname(url: &Url) -> String {
    match url.host().expect("validated URL host") {
        Host::Domain(host) => host.into(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    }
}

fn literal(url: &Url) -> Option<IpAddr> {
    match url.host()? {
        Host::Ipv4(ip) => Some(ip.into()),
        Host::Ipv6(ip) => Some(ip.into()),
        Host::Domain(_) => None,
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RequestMetadata {
    pub url: String,
    pub method: RequestMethod,
    pub options: RequestOptions,
    pub note: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RedirectLeg {
    pub index: usize,
    pub url: String,
    pub method: RequestMethod,
    pub addresses: Vec<IpAddr>,
    pub status: Option<u16>,
    pub location: Option<String>,
    pub body_bytes: usize,
    pub body_limit_reached: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConnectionAttempt {
    pub leg: usize,
    pub transport: &'static str,
    /// Attempted, pinned TCP destination; `connected` distinguishes a peer
    /// endpoint from a destination that never completed the TCP handshake.
    pub remote_addr: SocketAddr,
    pub local_addr: Option<SocketAddr>,
    pub connected: bool,
    /// Unix seconds (fractional), encompassing connect/TLS/HTTP through closure.
    pub started_at: f64,
    pub finished_at: f64,
    pub phase: String,
    pub error: Option<String>,
}

fn unix_now() -> f64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs_f64(),
        Err(error) => -error.duration().as_secs_f64(),
    }
}

#[allow(dead_code)] // Preserve the original shorthand API.
pub async fn investigate(input: &str) -> Result<Report> {
    investigate_with_policy(input, &InvestigationPolicy::default()).await
}

#[allow(dead_code)] // Compatibility shorthand for validated request construction.
pub async fn investigate_with_policy(input: &str, policy: &InvestigationPolicy) -> Result<Report> {
    let request = InvestigationRequest::new(input, RequestOptions::default())?;
    investigate_request(&request, policy).await
}

/// The web/API caller should keep its existing one-active-investigation permit
/// around this entire future, including the bounded router-probe task.
pub async fn investigate_request(
    request: &InvestigationRequest,
    policy: &InvestigationPolicy,
) -> Result<Report> {
    investigate_config(request, policy, tls_config()?).await
}

async fn investigate_config(
    request: &InvestigationRequest,
    policy: &InvestigationPolicy,
    config: Arc<ClientConfig>,
) -> Result<Report> {
    let started = Clock::now();
    let deadline = Instant::now() + Duration::from_millis(request.options.total_timeout_ms);
    let mut report = Report {
        investigation_id: format!("{:032x}", rand::random::<u128>()),
        request: RequestMetadata {
            url: request.url().to_owned(),
            method: request.options.method,
            options: request.options().clone(),
            note: "Fresh HTTP/1.1 connections with verified TLS, no cookie jar, custom headers, Referer, proxy or browser subresources. GET caps application-read body bytes (including transfer framing), not decoded content or TLS/kernel buffering; the server may send more. URLs/query strings and ordinary headers may contain sensitive data; review before sharing.".into(),
        },
        domain: request.hostname().into(),
        addresses: Vec::new(), target: None, stages: Vec::new(), hops: Vec::new(),
        redirects: Vec::new(), dns_observations: Vec::new(), connection_attempts: Vec::new(),
        route_note: "Linux UDP IPv4/IPv6 router probes: at most 24 hops, one probe per hop, 500 ms per hop, within the total investigation budget. Uses the kernel route, NOT the selected capture interface. UDP and HTTPS routes can differ; absent ICMP is not proof of network failure.".into(),
        route_fields: vec![
            ("Platform".into(), std::env::consts::OS.into()),
            ("Transport".into(), "UDP IPv4 or IPv6, Linux error queue; ICMP/ICMPv6 evidence only".into()),
            ("Destination port".into(), super::ROUTE_PORT.to_string()),
            ("Maximum hops".into(), super::ROUTE_HOPS.to_string()),
            ("Maximum wait per hop (ms)".into(), super::ROUTE_WAIT.as_millis().to_string()),
        ],
        request_error: None, route_error: None, elapsed_ms: 0.0,
    };
    let mut route_task = None;
    let result = run(
        request,
        policy,
        deadline,
        config,
        &mut report,
        &mut route_task,
    )
    .await;
    if let Err(error) = result {
        let error = format!("{error:#}");
        if let Some(leg) = report.redirects.last_mut() {
            leg.error = Some(error.clone());
        }
        report.stages.push(Stage {
            name: "Request".into(),
            ms: started.elapsed().as_secs_f64() * 1000.0,
            detail: error.clone(),
            ok: false,
            fields: Vec::new(),
        });
        report.request_error = Some(error);
    }
    if let Some(task) = route_task {
        match task.await {
            Ok(Ok((hops, note))) => {
                report.hops = hops;
                if let Some(note) = note {
                    report.route_note.push_str(&format!(" {note}"));
                }
            }
            Ok(Err(error)) => report.route_error = Some(format!("{error:#}")),
            Err(error) => report.route_error = Some(format!("Router-probe task: {error}")),
        }
    } else {
        report.route_error = Some(
            if request.options.trace_route {
                "No permitted resolved target available"
            } else {
                "Router probes disabled by request options"
            }
            .into(),
        );
    }
    report.elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    Ok(report)
}

type RouteTask = tokio::task::JoinHandle<Result<(Vec<super::Hop>, Option<String>)>>;

async fn run(
    request: &InvestigationRequest,
    policy: &InvestigationPolicy,
    deadline: Instant,
    config: Arc<ClientConfig>,
    report: &mut Report,
    route_task: &mut Option<RouteTask>,
) -> Result<()> {
    let mut url = request.url.clone();
    let mut method = request.options.method;
    for index in 0..=request.options.max_redirects {
        report.redirects.push(RedirectLeg {
            index,
            url: url.to_string(),
            method,
            addresses: Vec::new(),
            status: None,
            location: None,
            body_bytes: 0,
            body_limit_reached: false,
            error: None,
        });
        if Instant::now() >= deadline {
            bail!("Total investigation time budget exhausted");
        }
        let dns_start = Clock::now();
        let addresses = match resolve(&url, deadline, &mut report.dns_observations).await {
            Ok(addresses) => addresses,
            Err(error) => {
                report.stages.push(Stage {
                    name: "DNS".into(),
                    ms: dns_start.elapsed().as_secs_f64() * 1000.0,
                    detail: format!("{error:#}"),
                    ok: false,
                    fields: vec![("Hostname".into(), hostname(&url))],
                });
                return Err(error).context("DNS resolution failed");
            }
        };
        report.redirects[index].addresses = addresses.clone();
        if index == 0 {
            report.addresses = addresses.clone();
        }
        let candidates = permitted_candidates(&addresses, policy, request.options.max_addresses);
        stage(&mut report.stages, "DNS", dns_start, format!("{} system address(es); {} permitted candidate(s)", addresses.len(), candidates.len()), vec![
            ("Hostname".into(), hostname(&url)),
            ("Address policy".into(), "Every candidate is checked, then pinned; separate diagnostic DNS replies do not select connections".into()),
            ("Resolver".into(), "System getaddrinfo (or literal); hosts/cache and exact wire correlation are unknown".into()),
        ]);
        if candidates.is_empty() {
            bail!(
                "No permitted destination: public-only unless startup policy explicitly allows an RFC1918/RFC4193 CIDR"
            );
        }
        let port = url.port_or_known_default().context("Missing HTTPS port")?;
        if route_task.is_none() && request.options.trace_route {
            let target = candidates[0];
            // Same initial candidate, not an assertion that the eventual HTTPS
            // peer or its route is identical.
            report
                .route_fields
                .push(("Probe destination".into(), target.to_string()));
            *route_task = Some(tokio::task::spawn_blocking(move || {
                super::route_until(target, deadline.into_std())
            }));
        }
        let mut response = None;
        let mut last_error = None;
        for target in candidates {
            if report.connection_attempts.len() >= MAX_ATTEMPTS {
                bail!("32-connection investigation limit reached");
            }
            if Instant::now() >= deadline {
                bail!("Total investigation time budget exhausted");
            }
            // Policy is immutable, but recheck immediately before constructing
            // each actual connection, including redirect/fallback attempts.
            if !policy.permits(target) {
                bail!("Pinned address is not permitted");
            }
            let until = deadline
                .min(Instant::now() + Duration::from_millis(request.options.attempt_timeout_ms));
            report.target = Some(target);
            let (attempt, result) = connect(
                &url,
                method,
                SocketAddr::new(target, port),
                &mut report.redirects[index],
                &request.options,
                until,
                config.clone(),
                &mut report.stages,
            )
            .await;
            let retry = matches!(attempt.phase.as_str(), "TCP" | "TLS");
            report.connection_attempts.push(attempt);
            match result {
                Ok(value) => {
                    report.target = Some(target);
                    response = Some(value);
                    break;
                }
                Err(error) if !retry => return Err(error),
                Err(error) => {
                    if Instant::now() >= deadline {
                        return Err(error).context("Total investigation time budget exhausted");
                    }
                    last_error = Some(error);
                }
            }
        }
        let response = match response {
            Some(response) => response,
            None => {
                return Err(
                    last_error.unwrap_or_else(|| anyhow::anyhow!("No address attempts available"))
                )
                .context("All permitted address attempts failed; see connection_attempts");
            }
        };
        let leg = &mut report.redirects[index];
        leg.status = Some(response.status);
        leg.location = response.location.clone();
        leg.body_bytes = response.body_bytes;
        leg.body_limit_reached = response.body_limit_reached;
        if !is_redirect(response.status) || response.location.is_none() {
            return Ok(());
        }
        if index == request.options.max_redirects {
            bail!("Redirect limit reached");
        }
        let next = next_redirect(
            &url,
            response.location.as_deref().expect("checked location"),
        )?;
        if report.redirects.iter().any(|leg| leg.url == next.as_str()) {
            bail!("Redirect loop detected");
        }
        if response.status == 303 && method != RequestMethod::Head {
            method = RequestMethod::Get;
        }
        url = next;
    }
    unreachable!("redirect limit returns before next iteration")
}

fn permitted_candidates(
    addresses: &[IpAddr],
    policy: &InvestigationPolicy,
    cap: usize,
) -> Vec<IpAddr> {
    let mut result = Vec::new();
    for &address in addresses {
        if policy.permits(address) && !result.contains(&address) {
            result.push(address);
        }
    }
    // Interleave families so many unavailable addresses of one family do not
    // consume the whole budget before trying the other.
    let mut v4 = result.iter().copied().filter(IpAddr::is_ipv4);
    let mut v6 = result.iter().copied().filter(IpAddr::is_ipv6);
    let mut ordered = Vec::new();
    loop {
        let pair = [v4.next(), v6.next()];
        if pair == [None, None] {
            break;
        }
        ordered.extend(pair.into_iter().flatten());
    }
    ordered.truncate(cap);
    ordered
}

async fn resolve(
    url: &Url,
    deadline: Instant,
    observations: &mut Vec<dns::DnsObservation>,
) -> Result<Vec<IpAddr>> {
    if let Some(ip) = literal(url) {
        return Ok(vec![ip]);
    }
    let host = hostname(url);
    let until = deadline.min(Instant::now() + Duration::from_secs(3));
    let (result, mut diagnostic) = tokio::join!(
        bounded(
            until,
            tokio::net::lookup_host((host.as_str(), url.port_or_known_default().unwrap_or(443))),
            "System DNS"
        ),
        dns::observe(&host, until),
    );
    let result = result.and_then(|addresses| {
        let addresses: Vec<_> = addresses
            .take(MAX_RESOLVED + 1)
            .map(|address| address.ip())
            .collect();
        if addresses.len() > MAX_RESOLVED {
            bail!("System resolver returned more than 32 addresses");
        }
        Ok(addresses)
    });
    match &result {
        Ok(addresses) => observations.push(dns::system(&host, addresses, None)),
        Err(error) => observations.push(dns::system(&host, &[], Some(format!("{error:#}")))),
    }
    observations.append(&mut diagnostic);
    result
}

fn next_redirect(current: &Url, location: &str) -> Result<Url> {
    if location.len() > MAX_URL_BYTES
        || location
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
    {
        bail!("Invalid or oversized redirect Location");
    }
    let next = current
        .join(location)
        .context("Invalid redirect Location")?;
    parse_url(next.as_str()).context("Redirect rejected")
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn tls_config() -> Result<Arc<ClientConfig>> {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

async fn bounded<T>(
    deadline: Instant,
    future: impl Future<Output = Result<T, std::io::Error>>,
    phase: &str,
) -> Result<T> {
    if Instant::now() >= deadline {
        bail!("{phase} time budget exhausted before operation");
    }
    timeout_at(deadline, future)
        .await
        .with_context(|| format!("{phase} time budget exhausted"))?
        .with_context(|| phase.to_owned())
}

struct Response {
    status: u16,
    location: Option<String>,
    body_bytes: usize,
    body_limit_reached: bool,
}

#[allow(clippy::too_many_arguments)]
async fn connect(
    url: &Url,
    method: RequestMethod,
    remote: SocketAddr,
    leg: &mut RedirectLeg,
    options: &RequestOptions,
    deadline: Instant,
    config: Arc<ClientConfig>,
    stages: &mut Vec<Stage>,
) -> (ConnectionAttempt, Result<Response>) {
    let mut attempt = ConnectionAttempt {
        leg: leg.index,
        transport: "TCP",
        remote_addr: remote,
        local_addr: None,
        connected: false,
        started_at: unix_now(),
        finished_at: 0.0,
        phase: "TCP".into(),
        error: None,
    };
    let mut monitor = None;
    let mut phase_started = Clock::now();
    let result = async {
        let tcp_start = Clock::now();
        let socket = if remote.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        // A duplicate handle permits querying the actual kernel local endpoint
        // even after a failed/timed-out connect consumed the Tokio socket.
        monitor = Some(socket2::SockRef::from(&socket).try_clone()?);
        let tcp = bounded(deadline, socket.connect(remote), "TCP").await?;
        attempt.connected = true;
        attempt.local_addr = Some(tcp.local_addr()?);
        attempt.remote_addr = tcp.peer_addr()?;
        stage(stages, "TCP", tcp_start, format!("Connected to {remote}"), vec![
            ("Local endpoint".into(), tcp.local_addr()?.to_string()),
            ("Remote endpoint".into(), tcp.peer_addr()?.to_string()),
            ("Route policy".into(), "Kernel-selected, not bound to capture interface".into()),
        ]);
        attempt.phase = "TLS".into();
        let tls_start = Clock::now();
        phase_started = tls_start;
        let host = hostname(url);
        let mut stream = bounded(deadline, TlsConnector::from(config).connect(ServerName::try_from(host.clone())?, tcp), "TLS").await?;
        let session = stream.get_ref().1;
        let mut fields = vec![
            ("Hostname / IP".into(), host),
            ("Verification".into(), "rustls verifies certificate chain, validity and DNS name/IP SAN against embedded public roots; no insecure override".into()),
            ("Protocol".into(), session.protocol_version().map_or_else(
                || "Unavailable (not reported by TLS session)".into(),
                |version| format!("{version:?}"))),
            ("Cipher suite".into(), session.negotiated_cipher_suite().map_or_else(
                || "Unavailable (not reported by TLS session)".into(),
                |suite| format!("{:?}", suite.suite()))),
        ];
        if let Some(certificate) = session.peer_certificates().and_then(|chain| chain.first()) {
            match certificate_fields(certificate.as_ref()) {
                Ok(metadata) => fields.extend(metadata),
                Err(error) => fields.push(("Certificate metadata".into(), format!("Unavailable: {error:#}; TLS verification succeeded"))),
            }
        }
        stage(stages, "TLS", tls_start, "Certificate and hostname/IP verified".into(), fields);
        attempt.phase = "HTTP".into();
        let http_start = Clock::now();
        phase_started = http_start;
        let request = request_bytes(url, method);
        bounded(deadline, stream.write_all(request.as_bytes()), "HTTP write").await?;
        let mut first = [0; 1];
        if bounded(deadline, stream.read(&mut first), "First byte").await? == 0 { bail!("Connection closed before HTTP response"); }
        stage(stages, "First byte", http_start, "From request write to first response byte; not pure server processing time".into(), Vec::new());
        let headers = timeout_at(deadline, response_headers(&mut stream, first.to_vec())).await.context("HTTP header time budget exhausted")??;
        leg.status = Some(headers.status);
        leg.location = headers.location.clone();
        let mut response = Response { status: headers.status, location: headers.location, body_bytes: 0, body_limit_reached: false };
        stage(stages, "HTTP", http_start, headers.summary, vec![
            ("Request".into(), request),
            ("Response headers".into(), headers.headers),
            ("Header bytes".into(), headers.header_bytes.to_string()),
            ("Informational responses".into(), headers.interim.to_string()),
            ("Redaction".into(), "Cookies, authorization, token/api-key/secret names and CSP nonces redacted; URLs and other headers require review".into()),
        ]);
        if method == RequestMethod::Get && !is_redirect(response.status) && !matches!(response.status, 204 | 304) {
            let cap = headers.content_length.map_or(options.max_body_bytes, |length| {
                length.min(options.max_body_bytes as u64) as usize
            });
            let (count, capped) = read_body_prefix(&mut stream, &headers.body_prefix, cap, deadline, &mut leg.body_bytes).await?;
            if let Some(length) = headers.content_length
                && (count as u64) < length.min(options.max_body_bytes as u64)
            {
                bail!("GET body closed before Content-Length was received");
            }
            response.body_bytes = count;
            response.body_limit_reached = capped && headers.content_length != Some(count as u64);
        }
        attempt.phase = "complete".into();
        Ok(response)
    }.await;
    // The TLS stream is dropped above; this final handle is dropped before the
    // finish timestamp, so capture correlation brackets socket lifetime.
    if let Some(socket) = monitor {
        if let Ok(local) = socket.local_addr()
            && let Some(local) = local.as_socket()
            && !local.ip().is_unspecified()
            && local.port() != 0
        {
            attempt.local_addr = Some(local);
        }
        drop(socket);
    }
    attempt.finished_at = unix_now();
    if let Err(error) = &result {
        attempt.error = Some(format!("{error:#}"));
        stages.push(Stage {
            name: attempt.phase.clone(),
            ms: phase_started.elapsed().as_secs_f64() * 1000.0,
            detail: format!("{error:#}"),
            ok: false,
            fields: vec![("Pinned remote endpoint".into(), remote.to_string())],
        });
    }
    (attempt, result)
}

fn request_bytes(url: &Url, method: RequestMethod) -> String {
    let mut target = url.path().to_string();
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    let host = match url.host().expect("validated host") {
        Host::Ipv6(ip) => format!("[{ip}]"),
        host => host.to_string(),
    };
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    };
    format!(
        "{} {target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: pkt/{}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        method.as_str(),
        env!("CARGO_PKG_VERSION")
    )
}

async fn read_body_prefix(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    prefix: &[u8],
    cap: usize,
    deadline: Instant,
    progress: &mut usize,
) -> Result<(usize, bool)> {
    let mut count = prefix.len().min(cap);
    *progress = count;
    let mut bytes = [0; 4096];
    while count < cap {
        let limit = bytes.len().min(cap - count);
        let n = bounded(deadline, stream.read(&mut bytes[..limit]), "GET body").await?;
        if n == 0 {
            return Ok((count, false));
        }
        count += n;
        *progress = count;
    }
    Ok((count, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{net::TcpListener, sync::mpsc};
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
    };

    fn options() -> RequestOptions {
        RequestOptions {
            trace_route: false,
            ..RequestOptions::default()
        }
    }

    #[test]
    fn urls_preserve_path_query_and_reject_hazardous_input() {
        let request =
            InvestigationRequest::new("HTTPS://Example.COM:8443/a%20b?x=1&x=2", options()).unwrap();
        assert_eq!(request.hostname(), "example.com");
        assert_eq!(request.url(), "https://example.com:8443/a%20b?x=1&x=2");
        let bytes = request_bytes(&request.url, RequestMethod::Get);
        assert!(bytes.starts_with("GET /a%20b?x=1&x=2 HTTP/1.1\r\nHost: example.com:8443\r\n"));
        assert_eq!(
            InvestigationRequest::new("example.com", options())
                .unwrap()
                .url(),
            "https://example.com/"
        );
        assert!(
            request_bytes(
                &parse_url("https://[2606:4700::1111]:8443/x").unwrap(),
                RequestMethod::Head
            )
            .contains("Host: [2606:4700::1111]:8443")
        );
        for value in [
            "http://example.com/x",
            "ftp://example.com",
            "https://user:pass@example.com/",
            "https://@example.com/",
            "https://example.com/#fragment",
            "https://example.com:0/",
            "https://example.com/\r\nX-Test: injected",
            "https://example.com/a b",
            "https://example.com\\@evil.com/",
            "https://a..com/",
            "localhost",
        ] {
            assert!(
                InvestigationRequest::new(value, options()).is_err(),
                "{value}"
            );
        }
        assert!(
            InvestigationRequest::new(
                &format!("https://example.com/{}", "a".repeat(4096)),
                options()
            )
            .is_err()
        );
        let encoded = format!("https://example.com/{}", "é".repeat(1000));
        assert!(InvestigationRequest::new(&encoded, options()).is_err());
        assert!(
            InvestigationRequest::new(
                "example.com",
                RequestOptions {
                    max_redirects: 6,
                    ..options()
                }
            )
            .is_err()
        );
        assert!(
            InvestigationRequest::new(
                "example.com",
                RequestOptions {
                    total_timeout_ms: 30_001,
                    ..options()
                }
            )
            .is_err()
        );
        assert!(
            InvestigationRequest::new(
                "example.com",
                RequestOptions {
                    max_addresses: 0,
                    ..options()
                }
            )
            .is_err()
        );
        assert!(
            InvestigationRequest::new(
                "example.com",
                RequestOptions {
                    max_body_bytes: 65_537,
                    ..options()
                }
            )
            .is_err()
        );
        assert!(
            InvestigationRequest::new(
                "example.com",
                RequestOptions {
                    attempt_timeout_ms: 5_001,
                    ..options()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn redirects_and_family_fallback_are_revalidated() {
        let current = parse_url("https://example.com/a/b?old=1").unwrap();
        assert_eq!(
            next_redirect(&current, "../new?x=2").unwrap().as_str(),
            "https://example.com/new?x=2"
        );
        for location in [
            "http://example.com",
            "https://user:pass@other.com",
            "/x\r\nBad: yes",
            "#fragment",
        ] {
            assert!(next_redirect(&current, location).is_err(), "{location}");
        }
        let mut addresses: Vec<IpAddr> = (1..=12)
            .map(|i| format!("8.8.8.{i}").parse().unwrap())
            .collect();
        addresses.push("2606:4700::1111".parse().unwrap());
        addresses.push("127.0.0.1".parse().unwrap());
        let candidates = permitted_candidates(&addresses, &InvestigationPolicy::default(), 8);
        assert_eq!(candidates.len(), 8);
        assert!(candidates[1].is_ipv6());
        assert!(!candidates.iter().any(IpAddr::is_loopback));
        let private = next_redirect(&current, "https://10.2.3.4/private").unwrap();
        let ip = literal(&private).unwrap();
        assert!(permitted_candidates(&[ip], &InvestigationPolicy::default(), 8).is_empty());
        assert_eq!(
            permitted_candidates(
                &[ip, ip],
                &InvestigationPolicy::from_cidrs(["10.2.0.0/16"]).unwrap(),
                8
            ),
            [ip]
        );
    }

    #[tokio::test]
    async fn body_and_time_budgets_are_effective() {
        let mut input = &b"0123456789"[..];
        let mut count = 0;
        let (bytes, capped) = read_body_prefix(
            &mut input,
            &[],
            1,
            Instant::now() + Duration::from_secs(1),
            &mut count,
        )
        .await
        .unwrap();
        assert_eq!((bytes, capped, count), (1, true, 1));
        assert_eq!(input, b"123456789");
        let (_writer, mut reader) = tokio::io::duplex(16);
        let started = Clock::now();
        assert!(
            read_body_prefix(
                &mut reader,
                &[],
                16,
                Instant::now() + Duration::from_millis(20),
                &mut count
            )
            .await
            .is_err()
        );
        assert!(started.elapsed() < Duration::from_millis(250));
        let mut input = &b"not consumed"[..];
        assert!(
            read_body_prefix(
                &mut input,
                &[],
                1,
                Instant::now() - Duration::from_millis(1),
                &mut count
            )
            .await
            .is_err()
        );
        assert_eq!(input, b"not consumed");
    }

    #[tokio::test]
    async fn blocked_targets_preserve_report_without_sockets() {
        for url in [
            "https://127.0.0.1/x",
            "https://10.0.0.1/x",
            "https://[::1]/x",
            "https://168.63.129.16/",
        ] {
            let request = InvestigationRequest::new(url, options()).unwrap();
            let report = investigate_request(&request, &InvestigationPolicy::default())
                .await
                .unwrap();
            assert!(
                report
                    .request_error
                    .as_deref()
                    .unwrap()
                    .contains("No permitted")
            );
            assert!(report.connection_attempts.is_empty());
            assert_eq!(report.redirects.len(), 1);
            assert!(report.redirects[0].error.is_some());
            assert_eq!(report.investigation_id.len(), 32);
        }
    }

    struct Server {
        endpoint: SocketAddr,
        config: Arc<ClientConfig>,
        requests: mpsc::Receiver<(String, SocketAddr)>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn server(ip: IpAddr) -> Server {
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let certified = rcgen::generate_simple_self_signed(vec![
            ip.to_string(),
            "pkt-engine-fallback.test".into(),
        ])
        .unwrap();
        let certificate = certified.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let server_config = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key.into())
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let config = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let (sender, requests) = mpsc::channel(64);
        let task = tokio::spawn(async move {
            while let Ok((tcp, peer)) = listener.accept().await {
                // Sequential and bounded: every test client completes/closes
                // before the next request, including rejected TLS handshakes.
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut bytes = Vec::new();
                let mut byte = [0; 1];
                while !bytes.ends_with(b"\r\n\r\n") && bytes.len() < 8192 {
                    match stream.read(&mut byte).await {
                        Ok(1) => bytes.push(byte[0]),
                        _ => break,
                    }
                }
                let request = String::from_utf8(bytes).unwrap();
                let path = request.split_whitespace().nth(1).unwrap_or("/");
                let response = match path {
                    "/start?x=1" => format!("HTTP/1.1 302 Found\r\nLocation: https://{endpoint}/finish\r\nSet-Cookie: forbidden=cookie-secret\r\nX-Access-Token: token-secret\r\nContent-Length: 0\r\n\r\n"),
                    "/blocked" => "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/private\r\nContent-Length: 0\r\n\r\n".into(),
                    "/downgrade" => "HTTP/1.1 301 Moved\r\nLocation: http://example.com/\r\nContent-Length: 0\r\n\r\n".into(),
                    "/loop" => "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n".into(),
                    "/one" => "HTTP/1.1 302 Found\r\nLocation: /two\r\nContent-Length: 0\r\n\r\n".into(),
                    "/two" => "HTTP/1.1 302 Found\r\nLocation: /three\r\nContent-Length: 0\r\n\r\n".into(),
                    "/body" => format!("HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n{}", "x".repeat(4096)),
                    "/short" => "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nshort".into(),
                    "/slow" => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into()
                    },
                    _ => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into(),
                };
                sender.send((request, peer)).await.unwrap();
                if let Err(error) = stream.write_all(response.as_bytes()).await {
                    assert!(
                        matches!(
                            error.kind(),
                            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                        ),
                        "{error}"
                    );
                }
                // A TLS close-notify is required to distinguish a complete
                // short body from a transport truncation.
                let _ = stream.shutdown().await;
            }
        });
        Server {
            endpoint,
            config,
            requests,
            task,
        }
    }

    fn leg() -> RedirectLeg {
        RedirectLeg {
            index: 0,
            url: String::new(),
            method: RequestMethod::Head,
            addresses: Vec::new(),
            status: None,
            location: None,
            body_bytes: 0,
            body_limit_reached: false,
            error: None,
        }
    }

    #[tokio::test]
    async fn real_sockets_keep_endpoints_and_reject_untrusted_or_wrong_name_tls() {
        let server = server("127.0.0.1".parse().unwrap()).await;
        let url = parse_url(&format!("https://{}/", server.endpoint)).unwrap();
        let (attempt, result) = connect(
            &url,
            RequestMethod::Head,
            server.endpoint,
            &mut leg(),
            &options(),
            Instant::now() + Duration::from_secs(2),
            tls_config().unwrap(),
            &mut Vec::new(),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(attempt.phase, "TLS");
        assert!(attempt.connected);
        assert_eq!(attempt.remote_addr, server.endpoint);
        let local = attempt.local_addr.unwrap();
        assert_eq!(local.ip(), server.endpoint.ip());
        assert!(local.port() > 0);
        assert!(attempt.finished_at >= attempt.started_at);
        let wrong_name =
            parse_url(&format!("https://example.com:{}/", server.endpoint.port())).unwrap();
        let (attempt, result) = connect(
            &wrong_name,
            RequestMethod::Head,
            server.endpoint,
            &mut leg(),
            &options(),
            Instant::now() + Duration::from_secs(2),
            server.config.clone(),
            &mut Vec::new(),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(attempt.phase, "TLS");
        let mut stages = Vec::new();
        let (attempt, result) = connect(
            &url,
            RequestMethod::Head,
            server.endpoint,
            &mut leg(),
            &options(),
            Instant::now() + Duration::from_secs(2),
            server.config.clone(),
            &mut stages,
        )
        .await;
        assert!(result.is_ok(), "{:?}", attempt.error);
        assert_eq!(attempt.phase, "complete");
        let tls = stages.iter().find(|stage| stage.name == "TLS").unwrap();
        for label in ["Protocol", "Cipher suite"] {
            let value = &tls.fields.iter().find(|(name, _)| name == label).unwrap().1;
            assert!(value.starts_with("TLS"), "{label}: {value}");
            assert!(!value.contains("Some(") && !value.contains("None"));
        }
    }

    #[tokio::test]
    async fn refused_connection_retains_attempt_evidence() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        drop(listener);
        let url = parse_url(&format!("https://{endpoint}/")).unwrap();
        let (attempt, result) = connect(
            &url,
            RequestMethod::Head,
            endpoint,
            &mut leg(),
            &options(),
            Instant::now() + Duration::from_secs(1),
            tls_config().unwrap(),
            &mut Vec::new(),
        )
        .await;
        assert!(result.is_err());
        assert!(!attempt.connected);
        assert_eq!(attempt.remote_addr, endpoint);
        assert_eq!(attempt.phase, "TCP");
        assert!(attempt.error.is_some());
        assert!(attempt.finished_at >= attempt.started_at);
        if let Some(local) = attempt.local_addr {
            assert!(local.port() > 0);
        }
    }

    #[tokio::test]
    #[ignore = "isolated Linux container: set PKT_TEST_IP to a locally assigned RFC1918 address"]
    async fn native_private_https_redirects_budgets_and_terminal_evidence() {
        let ip: IpAddr = std::env::var("PKT_TEST_IP")
            .expect("PKT_TEST_IP")
            .parse()
            .unwrap();
        let mut server = server(ip).await;
        let policy = InvestigationPolicy::from_cidrs([format!("{ip}/32")]).unwrap();
        let endpoint = server.endpoint;
        let request =
            InvestigationRequest::new(&format!("https://{endpoint}/start?x=1"), options()).unwrap();
        let report = investigate_config(&request, &policy, server.config.clone())
            .await
            .unwrap();
        assert!(report.request_error.is_none(), "{:?}", report.request_error);
        assert_eq!(
            report
                .redirects
                .iter()
                .map(|leg| leg.status)
                .collect::<Vec<_>>(),
            [Some(302), Some(200)]
        );
        assert_eq!(report.connection_attempts.len(), 2);
        for attempt in &report.connection_attempts {
            let (request, peer) = server.requests.recv().await.unwrap();
            assert!(request.starts_with("HEAD "));
            assert_eq!(attempt.local_addr, Some(peer));
            assert_eq!(attempt.remote_addr, endpoint);
            assert!(!request.to_ascii_lowercase().contains("cookie:"));
            assert!(!request.to_ascii_lowercase().contains("authorization:"));
        }
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("cookie-secret") && !json.contains("token-secret"));
        for (path, expected, legs) in [
            ("/blocked", "No permitted", 2),
            ("/downgrade", "Redirect rejected", 1),
            ("/loop", "Redirect loop", 1),
            ("/one", "Redirect limit", 2),
        ] {
            let request = InvestigationRequest::new(
                &format!("https://{endpoint}{path}"),
                RequestOptions {
                    max_redirects: 1,
                    ..options()
                },
            )
            .unwrap();
            let report = investigate_config(&request, &policy, server.config.clone())
                .await
                .unwrap();
            assert!(
                report.request_error.as_deref().unwrap().contains(expected),
                "{:?}",
                report.request_error
            );
            assert_eq!(report.redirects.len(), legs);
            assert!(report.redirects.last().unwrap().error.is_some());
            assert!(
                report
                    .connection_attempts
                    .iter()
                    .all(|attempt| attempt.remote_addr == endpoint)
            );
            assert!(report.redirects[0].status.is_some());
        }
        let request = InvestigationRequest::new(
            &format!("https://{endpoint}/body"),
            RequestOptions {
                method: RequestMethod::Get,
                max_body_bytes: 1,
                ..options()
            },
        )
        .unwrap();
        let report = investigate_config(&request, &policy, server.config.clone())
            .await
            .unwrap();
        assert!(report.request_error.is_none(), "{:?}", report.request_error);
        assert_eq!(report.redirects[0].body_bytes, 1);
        assert!(report.redirects[0].body_limit_reached);
        let request = InvestigationRequest::new(
            &format!("https://{endpoint}/short"),
            RequestOptions {
                method: RequestMethod::Get,
                ..options()
            },
        )
        .unwrap();
        let report = investigate_config(&request, &policy, server.config.clone())
            .await
            .unwrap();
        assert!(report.request_error.is_some());
        assert_eq!(report.redirects[0].status, Some(200));
        assert_eq!(report.redirects[0].body_bytes, 5);
        let request = InvestigationRequest::new(
            &format!("https://{endpoint}/slow"),
            RequestOptions {
                total_timeout_ms: 100,
                ..options()
            },
        )
        .unwrap();
        let started = Clock::now();
        let report = investigate_config(&request, &policy, server.config.clone())
            .await
            .unwrap();
        assert!(report.request_error.is_some());
        assert!(started.elapsed() < Duration::from_millis(400));
        assert_eq!(report.connection_attempts.len(), 1);
        assert!(
            report.connection_attempts[0].finished_at >= report.connection_attempts[0].started_at
        );
    }

    #[tokio::test]
    #[ignore = "isolated Linux container: configure PKT_TEST_IP, PKT_TEST_IPV6 and both /etc/hosts addresses for pkt-engine-fallback.test"]
    async fn native_ipv4_failure_falls_back_to_pinned_verified_ipv6() {
        let ipv4: IpAddr = std::env::var("PKT_TEST_IP").unwrap().parse().unwrap();
        let ipv6: IpAddr = std::env::var("PKT_TEST_IPV6").unwrap().parse().unwrap();
        let server = server(ipv6).await;
        let request = InvestigationRequest::new(
            &format!(
                "https://pkt-engine-fallback.test:{}/finish",
                server.endpoint.port()
            ),
            options(),
        )
        .unwrap();
        let policy =
            InvestigationPolicy::from_cidrs([format!("{ipv4}/32"), format!("{ipv6}/128")]).unwrap();
        let report = investigate_config(&request, &policy, server.config.clone())
            .await
            .unwrap();
        assert!(report.request_error.is_none(), "{:?}", report.request_error);
        assert_eq!(report.connection_attempts.len(), 2);
        let first = &report.connection_attempts[0];
        assert_eq!(first.remote_addr.ip(), ipv4);
        assert!(!first.connected);
        assert_eq!(first.phase, "TCP");
        assert!(first.error.is_some());
        let second = &report.connection_attempts[1];
        assert_eq!(second.remote_addr, server.endpoint);
        assert!(second.local_addr.unwrap().is_ipv6());
        assert!(second.connected);
        assert_eq!(second.phase, "complete");
        assert_eq!(report.redirects[0].status, Some(200));
        assert!(
            report
                .dns_observations
                .iter()
                .any(|observation| observation.source == "system_getaddrinfo")
        );
        assert!(
            report
                .dns_observations
                .iter()
                .any(|observation| observation.source == "explicit_dns_udp")
        );
    }
}
