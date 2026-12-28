use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

const WAIT: Duration = Duration::from_secs(5);
const ROUTE_PORT: u16 = 33434;
const ROUTE_HOPS: u32 = 24;
const ROUTE_WAIT: Duration = Duration::from_millis(500);

#[derive(Clone, Debug, Serialize)]
pub struct Stage {
    pub name: String,
    pub ms: f64,
    pub detail: String,
    pub ok: bool,
    pub fields: Vec<(String, String)>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Hop {
    pub ttl: u32,
    pub address: Option<String>,
    pub ms: Option<f64>,
    pub status: String,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub domain: String,
    pub addresses: Vec<IpAddr>,
    pub target: Option<IpAddr>,
    pub stages: Vec<Stage>,
    pub hops: Vec<Hop>,
    pub route_note: String,
    pub route_fields: Vec<(String, String)>,
    pub request_error: Option<String>,
    pub route_error: Option<String>,
    pub elapsed_ms: f64,
}

#[derive(Deserialize)]
pub struct Request {
    pub domain: String,
}

pub fn domain(input: &str) -> Result<String> {
    let value = input
        .trim()
        .strip_prefix("https://")
        .unwrap_or(input.trim());
    let value = value
        .strip_suffix('/')
        .unwrap_or(value)
        .to_ascii_lowercase();
    if value.len() > 253
        || !value.contains('.')
        || value.parse::<IpAddr>().is_ok()
        || !value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        bail!("Enter a public hostname such as google.com, without a path, port or credentials");
    }
    Ok(value)
}

pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 192 && b == 88 && c == 99)
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return public_ip(v4.into());
            }
            let s = ip.segments();
            s[0] & 0xe000 == 0x2000
                && !(s[0] == 0x2001 && (s[1] < 0x0200 || s[1] == 0x0db8))
                && s[0] != 0x2002
                && s[0] != 0x3ffe
                && !(s[0] == 0x3fff && s[1] & 0xf000 == 0)
        }
    }
}

fn stage(
    stages: &mut Vec<Stage>,
    name: &str,
    start: Instant,
    detail: String,
    fields: Vec<(String, String)>,
) {
    stages.push(Stage {
        name: name.into(),
        ms: start.elapsed().as_secs_f64() * 1000.0,
        detail,
        ok: true,
        fields,
    });
}

pub async fn investigate(input: &str) -> Result<Report> {
    let domain = domain(input)?;
    let start = Instant::now();
    let mut report = Report {
        domain, addresses: Vec::new(), target: None, stages: Vec::new(), hops: Vec::new(),
        route_note: "UDP probes, one per TTL, max 24 hops / 500 ms each. Routers may not answer. Uses the system route, not a selected capture interface.".into(),
        route_fields: vec![
            ("Platform".into(), std::env::consts::OS.into()),
            ("Transport".into(), "UDP over IPv4; no external traceroute process".into()),
            ("Destination port".into(), ROUTE_PORT.to_string()),
            ("Maximum TTL".into(), ROUTE_HOPS.to_string()),
            ("Wait per hop".into(), format!("{} ms", ROUTE_WAIT.as_millis())),
            ("Payload".into(), "8 bytes; one probe per TTL".into()),
            ("Route policy".into(), "System route, not bound to the capture interface".into()),
            ("Availability".into(), "Linux IPv4 only. Configuration does not imply probes were sent or answered.".into()),
        ],
        request_error: None, route_error: None, elapsed_ms: 0.0,
    };
    let dns_start = Instant::now();
    let result = timeout(WAIT, tokio::net::lookup_host((report.domain.clone(), 443))).await;
    let addresses = match result {
        Ok(Ok(addresses)) => addresses
            .map(|a| a.ip())
            .collect::<std::collections::BTreeSet<_>>(),
        other => {
            report.request_error = Some(match other {
                Ok(Err(e)) => format!("DNS: {e}"),
                _ => "DNS timed out".into(),
            });
            report.stages.push(Stage {
                name: "DNS".into(),
                ms: dns_start.elapsed().as_secs_f64() * 1000.0,
                detail: report.request_error.clone().unwrap(),
                ok: false,
                fields: vec![
                    ("Hostname".into(), report.domain.clone()),
                    (
                        "Resolver".into(),
                        "System getaddrinfo; may use caches or hosts configuration".into(),
                    ),
                    ("Timeout".into(), format!("{} seconds", WAIT.as_secs())),
                ],
            });
            report.elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            report.route_error = Some("No resolved target available".into());
            return Ok(report);
        }
    };
    report.addresses = addresses.into_iter().collect();
    // Pin the chosen, validated address for both TCP and routing; never re-resolve for TLS.
    let target = report
        .addresses
        .iter()
        .copied()
        .find(|ip| ip.is_ipv4() && public_ip(*ip))
        .or_else(|| report.addresses.iter().copied().find(|ip| public_ip(*ip)));
    let Some(target) = target else {
        bail!(
            "The hostname did not resolve to a permitted public address; private and special-use networks are not probed"
        );
    };
    report.target = Some(target);
    stage(
        &mut report.stages,
        "DNS",
        dns_start,
        format!(
            "System resolver: {} address(es); selected {target}",
            report.addresses.len()
        ),
        vec![
            ("Hostname".into(), report.domain.clone()),
            ("Resolver".into(), "System getaddrinfo; may use caches or hosts configuration".into()),
            ("Resolved IPv4".into(), report.addresses.iter().filter(|ip|ip.is_ipv4()).map(ToString::to_string).collect::<Vec<_>>().join("\n")),
            ("Resolved IPv6".into(), report.addresses.iter().filter(|ip|ip.is_ipv6()).map(ToString::to_string).collect::<Vec<_>>().join("\n")),
            ("Selected target".into(), target.to_string()),
            ("Selection policy".into(), "One permitted public IPv4 preferred, otherwise public IPv6; target pinned for the connection".into()),
            ("Not exposed".into(), "DNS TTLs, nameservers, CNAME chain and cache-hit status are not provided by this resolver API".into()),
        ],
    );
    let host = report.domain.clone();
    let (https, route) = tokio::join!(
        https(&host, target),
        tokio::task::spawn_blocking(move || route(target))
    );
    let (mut stages, error) = https;
    report.stages.append(&mut stages);
    report.request_error = error;
    match route {
        Ok(Ok((hops, note))) => {
            report.hops = hops;
            if let Some(note) = note {
                report.route_note = note;
            }
        }
        Ok(Err(e)) => report.route_error = Some(format!("{e:#}")),
        Err(e) => report.route_error = Some(format!("Route task failed: {e}")),
    }
    report.elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    Ok(report)
}

async fn https(host: &str, target: IpAddr) -> (Vec<Stage>, Option<String>) {
    let mut stages = Vec::new();
    let mut current = "TCP";
    let mut started = Instant::now();
    let result: Result<()> = async {
        let tcp = timeout(WAIT, TcpStream::connect(SocketAddr::new(target, 443)))
            .await
            .context("TCP timed out")??;
        stage(
            &mut stages,
            "TCP",
            started,
            format!(
                "Connected to {}; local port {}",
                tcp.peer_addr()?,
                tcp.local_addr()?.port()
            ),
            vec![
                ("Remote endpoint".into(), tcp.peer_addr()?.to_string()),
                ("Local port".into(), tcp.local_addr()?.port().to_string()),
                ("Address family".into(), if target.is_ipv4() {"IPv4"} else {"IPv6"}.into()),
                ("Connection policy".into(), "One pinned address, port 443; no fallback or connection retry".into()),
                ("Timing".into(), "Socket connect duration; not an inferred packet-level SYN/SYN-ACK breakdown".into()),
            ],
        );
        current = "TLS";
        started = Instant::now();
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = ServerName::try_from(host.to_string())?;
        let mut stream = timeout(
            WAIT,
            TlsConnector::from(Arc::new(config)).connect(name, tcp),
        )
        .await
        .context("TLS timed out")??;
        let session = stream.get_ref().1;
        let version = session.protocol_version().context("TLS protocol was not reported")?;
        let cipher = session.negotiated_cipher_suite().context("TLS cipher suite was not reported")?;
        let certificates = session.peer_certificates().context("TLS peer certificate chain was not reported")?;
        let mut tls_fields = vec![
            ("Server name / SNI".into(), host.into()),
            ("Negotiated protocol".into(), format!("{version:?}")),
            ("Cipher suite".into(), format!("{:?}", cipher.suite())),
            ("ALPN".into(), match session.alpn_protocol() {
                Some(value) => std::str::from_utf8(value).context("Non-UTF8 ALPN protocol")?.into(),
                None => "Not negotiated; client requested HTTP/1.1".into(),
            }),
            ("Verification".into(), "Certificate chain and hostname accepted by rustls using embedded public roots".into()),
            ("Peer chain".into(), format!("{} certificate(s) sent by the server; a root need not be included", certificates.len())),
        ];
        match certificates.first() {
            Some(certificate) => match certificate_fields(certificate.as_ref()) {
                Ok(mut fields) => tls_fields.append(&mut fields),
                Err(error) => tls_fields.push(("Certificate metadata".into(), format!("Unavailable: {error:#}. TLS verification succeeded."))),
            },
            None => tls_fields.push(("Certificate metadata".into(), "No leaf certificate was reported".into())),
        }
        stage(
            &mut stages,
            "TLS",
            started,
            format!("{version:?}; certificate and hostname verified"),
            tls_fields,
        );
        current = "HTTP";
        started = Instant::now();
        let request = format!(
            "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: pkt/{}\r\nConnection: close\r\n\r\n",
            env!("CARGO_PKG_VERSION")
        );
        timeout(WAIT, stream.write_all(request.as_bytes()))
            .await
            .context("HTTP write timed out")??;
        let mut first = [0; 1];
        if timeout(WAIT, stream.read(&mut first))
            .await
            .context("First byte timed out")??
            == 0
        {
            bail!("Connection closed before the HTTP response");
        }
        stage(
            &mut stages,
            "First byte",
            started,
            "Time from HEAD request write to the first response byte".into(),
            vec![
                ("Clock origin".into(), "Immediately before writing the HEAD request".into()),
                ("Bytes observed".into(), "1 response byte from this client's HTTPS connection".into()),
                ("Includes".into(), "Request write, network travel and server wait; not pure server processing time".into()),
                ("Does not measure".into(), "A full response body, redirects or browser resources".into()),
            ],
        );
        let response = timeout(WAIT, response_headers(&mut stream, vec![first[0]]))
            .await
            .context("HTTP headers timed out")??;
        stage(&mut stages, "HTTP", started, response.summary, vec![
            ("Request".into(), request),
            ("Response headers".into(), response.headers),
            ("Header bytes".into(), response.header_bytes.to_string()),
            ("Informational responses".into(), response.interim.to_string()),
            ("Timing".into(), "From request write through final response headers; includes First byte".into()),
            ("Body / redirects".into(), "HEAD / only; no response body requested and no redirects followed".into()),
            ("Redaction".into(), "Cookie/authorization headers, CSP nonces and header names containing token, api-key or secret are redacted. Review other fields before sharing.".into()),
        ]);
        Ok(())
    }
    .await;
    let error = result.err().map(|e| format!("{current}: {e:#}"));
    if let Some(error) = &error {
        stages.push(Stage {
            name: current.into(),
            ms: started.elapsed().as_secs_f64() * 1000.0,
            detail: error.clone(),
            ok: false,
            fields: vec![
                ("Attempted phase".into(), current.into()),
                ("Hostname".into(), host.into()),
                (
                    "Pinned destination".into(),
                    SocketAddr::new(target, 443).to_string(),
                ),
                (
                    "Timeout per operation".into(),
                    format!("{} seconds", WAIT.as_secs()),
                ),
            ],
        });
    }
    (stages, error)
}

fn certificate_fields(der: &[u8]) -> Result<Vec<(String, String)>> {
    let (_, certificate) = x509_parser::parse_x509_certificate(der)
        .map_err(|error| anyhow::anyhow!("X.509 metadata could not be parsed: {error}"))?;
    let names = certificate
        .subject_alternative_name()
        .context("Cannot read certificate alternative names")?
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .map(|name| match name {
                    x509_parser::extensions::GeneralName::DNSName(name) => (*name).to_string(),
                    other => format!("{other:?}"),
                })
                .collect::<Vec<_>>()
                .join("\n")
        });
    Ok(vec![
        ("Leaf subject".into(), certificate.subject().to_string()),
        ("Leaf issuer".into(), certificate.issuer().to_string()),
        (
            "Valid from".into(),
            certificate.validity().not_before.to_string(),
        ),
        (
            "Valid until".into(),
            certificate.validity().not_after.to_string(),
        ),
        (
            "Subject alternative names".into(),
            names.unwrap_or_else(|| "No SAN extension reported".into()),
        ),
        ("Leaf serial".into(), certificate.raw_serial_as_string()),
    ])
}

struct HttpResponse {
    summary: String,
    headers: String,
    header_bytes: usize,
    interim: usize,
}

async fn response_headers(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    mut bytes: Vec<u8>,
) -> Result<HttpResponse> {
    let mut consumed = 0;
    let mut interim = 0;
    loop {
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = end + 4;
            consumed += end;
            if consumed > 16384 {
                bail!("HTTP response headers exceed 16 KiB");
            }
            let code = status_code(&bytes[..end])?;
            if (100..200).contains(&code) && code != 101 {
                interim += 1;
                bytes.drain(..end);
                continue;
            }
            return Ok(HttpResponse {
                summary: response_summary(&bytes[..end])?,
                headers: inspected_headers(&bytes[..end])?,
                header_bytes: consumed,
                interim,
            });
        }
        if consumed + bytes.len() > 16384 {
            bail!("HTTP response headers exceed 16 KiB");
        }
        let mut chunk = [0u8; 1024];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            bail!("Incomplete HTTP headers");
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
}

fn inspected_headers(bytes: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(bytes).context("Non-UTF8 HTTP headers")?;
    let mut lines = vec![
        text.lines()
            .next()
            .context("Missing HTTP status")?
            .to_string(),
    ];
    for line in text
        .split("\r\n")
        .skip(1)
        .take_while(|line| !line.is_empty())
    {
        let (key, value) = line.split_once(':').context("Malformed HTTP header")?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            bail!("Invalid or obsolete folded HTTP header");
        }
        if value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            bail!("Control character in HTTP header");
        }
        let lower = key.to_ascii_lowercase();
        let sensitive = matches!(
            lower.as_str(),
            "set-cookie" | "set-cookie2" | "cookie" | "authorization" | "proxy-authorization"
        ) || lower.contains("token")
            || lower.contains("api-key")
            || lower.contains("secret");
        let value = if sensitive {
            "[redacted]".into()
        } else if matches!(
            lower.as_str(),
            "content-security-policy" | "content-security-policy-report-only"
        ) {
            value
                .split_whitespace()
                .map(|source| {
                    if source.to_ascii_lowercase().starts_with("'nonce-") {
                        let rest = &source[7..];
                        let suffix = rest.find('\'').map_or("", |end| &rest[end..]);
                        format!("'nonce-[redacted]{suffix}")
                    } else {
                        source.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            value.trim().to_string()
        };
        lines.push(format!("{key}: {value}"));
    }
    Ok(lines.join("\n"))
}

fn status_code(bytes: &[u8]) -> Result<u16> {
    let status = bytes
        .split(|b| *b == b'\n')
        .next()
        .context("Missing HTTP status")?;
    let status = std::str::from_utf8(status)?;
    let parts: Vec<_> = status.split_whitespace().collect();
    if parts.len() < 2 || !matches!(parts[0], "HTTP/1.1" | "HTTP/1.0") {
        bail!("Invalid HTTP status line");
    }
    let code = parts[1]
        .parse::<u16>()
        .context("Invalid HTTP status code")?;
    if !(100..600).contains(&code) {
        bail!("Invalid HTTP status code: {code}");
    }
    Ok(code)
}

fn response_summary(bytes: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(bytes).context("Non-UTF8 HTTP headers")?;
    let status = text.lines().next().context("Missing HTTP status")?;
    let code = status_code(bytes)?;
    if !(200..600).contains(&code) {
        bail!("Interim or unsupported HTTP response: {code}");
    }
    let location = text.lines().find_map(|line| {
        line.split_once(':')
            .filter(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.trim())
    });
    Ok(match location.filter(|_| (300..400).contains(&code)) {
        Some(location) => format!("{status}; redirect to {location} (not followed)"),
        None => format!("{status}; HEAD / only, not a browser page load"),
    })
}

#[cfg(not(target_os = "linux"))]
fn route(_: IpAddr) -> Result<(Vec<Hop>, Option<String>)> {
    Ok((
        Vec::new(),
        Some("Router-hop tracing requires Linux. HTTPS diagnostics work on this platform.".into()),
    ))
}

#[cfg(target_os = "linux")]
fn route(target: IpAddr) -> Result<(Vec<Hop>, Option<String>)> {
    use std::{
        net::{Ipv4Addr, UdpSocket},
        os::fd::AsRawFd,
    };
    let IpAddr::V4(target) = target else {
        return Ok((
            Vec::new(),
            Some("IPv6 router-hop tracing is not implemented; HTTPS can still use IPv6.".into()),
        ));
    };
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect((target, ROUTE_PORT))?;
    let fd = socket.as_raw_fd();
    let enabled: libc::c_int = 1;
    if unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_RECVERR,
            (&enabled as *const libc::c_int).cast(),
            std::mem::size_of_val(&enabled) as _,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("Cannot enable Linux IP_RECVERR");
    }
    let mut hops = Vec::new();
    for ttl in 1u32..=ROUTE_HOPS {
        socket.set_ttl(ttl)?;
        let payload = [b'p', b'k', b't', b'!', 0, 0, 0, ttl as u8];
        let start = Instant::now();
        socket.send(&payload).context("UDP route probe failed")?;
        let mut hop = Hop {
            ttl,
            address: None,
            ms: None,
            status: "timeout (no ICMP reply)".into(),
            icmp_type: None,
            icmp_code: None,
        };
        while start.elapsed() < ROUTE_WAIT {
            let mut data = [0u8; 512];
            let mut control = [0usize; 64];
            let mut iov = libc::iovec {
                iov_base: data.as_mut_ptr().cast(),
                iov_len: data.len(),
            };
            let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
            message.msg_iov = &mut iov;
            message.msg_iovlen = 1;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = std::mem::size_of_val(&control) as _;
            let n =
                unsafe { libc::recvmsg(fd, &mut message, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
            if n < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::WouldBlock
                    && error.kind() != std::io::ErrorKind::Interrupted
                {
                    return Err(error.into());
                }
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            if n < 8 || data[..8] != payload {
                continue;
            }
            let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&message) };
            while !cmsg.is_null() {
                let header = unsafe { &*cmsg };
                let needed = unsafe {
                    libc::CMSG_LEN(
                        (std::mem::size_of::<libc::sock_extended_err>()
                            + std::mem::size_of::<libc::sockaddr_in>())
                            as _,
                    )
                } as usize;
                if header.cmsg_level == libc::IPPROTO_IP
                    && header.cmsg_type == libc::IP_RECVERR
                    && header.cmsg_len as usize >= needed
                {
                    let ptr = unsafe { libc::CMSG_DATA(cmsg) };
                    let error =
                        unsafe { std::ptr::read_unaligned(ptr.cast::<libc::sock_extended_err>()) };
                    let offender = unsafe {
                        std::ptr::read_unaligned(
                            ptr.add(std::mem::size_of::<libc::sock_extended_err>())
                                .cast::<libc::sockaddr_in>(),
                        )
                    };
                    if error.ee_origin == 2 && offender.sin_family == libc::AF_INET as u16 {
                        let address = Ipv4Addr::from(offender.sin_addr.s_addr.to_ne_bytes());
                        hop.address = Some(address.to_string());
                        hop.icmp_type = Some(error.ee_type);
                        hop.icmp_code = Some(error.ee_code);
                        hop.ms = Some(start.elapsed().as_secs_f64() * 1000.0);
                        hop.status = match (error.ee_type, error.ee_code) {
                            (11, 0) => "time exceeded".into(),
                            (3, 3) if address == target => "destination reached".into(),
                            (3, code) => format!("unreachable (ICMP code {code})"),
                            (kind, code) => format!("ICMP type {kind}, code {code}"),
                        };
                    } else {
                        hop.status = format!(
                            "Local route error: {}",
                            std::io::Error::from_raw_os_error(error.ee_errno as i32)
                        );
                    }
                }
                cmsg = unsafe { libc::CMSG_NXTHDR(&message, cmsg) };
            }
            if hop.address.is_some() || hop.status.starts_with("Local") {
                break;
            }
        }
        let stop = hop.status != "time exceeded" && hop.status != "timeout (no ICMP reply)";
        hops.push(hop);
        if stop {
            break;
        }
    }
    Ok((hops, None))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_domains_and_blocks_special_destinations() {
        assert_eq!(domain("https://Google.com/").unwrap(), "google.com");
        for value in [
            "localhost",
            "127.0.0.1",
            "google.com/x",
            "google.com:443",
            "a..com",
            "-a.com",
            "x.com\r\nHost: bad",
        ] {
            assert!(domain(value).is_err(), "{value}");
        }
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.1.1",
            "192.0.2.1",
            "::1",
            "fc00::1",
            "::ffff:192.168.1.1",
            "2001:db8::1",
            "3fff::1",
            "2002:7f00:1::",
            "192.88.99.1",
        ] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "142.250.1.1", "2607:f8b0:4005:805::200e"] {
            assert!(public_ip(ip.parse().unwrap()), "{ip}");
        }
    }
    #[test]
    fn describes_redirect_without_claiming_to_follow_it() {
        assert!(
            response_summary(b"HTTP/1.1 301 Moved\r\nLocation: https://www.google.com/\r\n\r\n")
                .unwrap()
                .contains("not followed")
        );
        assert!(response_summary(b"garbage\r\n\r\n").is_err());
        assert!(response_summary(b"HTTP/1.1 103 Early Hints\r\n\r\n").is_err());
        assert!(
            !response_summary(b"HTTP/1.1 200 OK\r\nLocation: /not-a-redirect\r\n\r\n")
                .unwrap()
                .contains("redirect to")
        );
    }

    #[test]
    fn redacts_sensitive_headers_without_losing_normal_or_duplicate_fields() {
        let response = inspected_headers(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: session=private-value\r\nset-cookie: second=secret-value\r\nAuthorization: Bearer credential\r\nX-Api-Key: api-credential\r\nX-Access-Token: token-value\r\nX-Trace: first\r\nX-Trace: second\r\n\r\n").unwrap();
        assert!(response.contains("Content-Type: text/html"));
        assert!(response.contains("X-Trace: first\nX-Trace: second"));
        assert_eq!(response.matches("[redacted]").count(), 5);
        for secret in ["private-value", "secret-value", "credential", "token-value"] {
            assert!(!response.contains(secret));
        }
        let csp=inspected_headers(b"HTTP/1.1 200 OK\r\nContent-Security-Policy: script-src 'nonce-private-nonce'; object-src 'none'\r\n\r\n").unwrap();
        assert!(csp.contains("script-src 'nonce-[redacted]'; object-src 'none'"));
        assert!(!csp.contains("private-nonce"));
        assert!(inspected_headers(b"HTTP/1.1 200 OK\r\n folded: value\r\n\r\n").is_err());
        assert!(inspected_headers(b"HTTP/1.1 200 OK\r\nX-Test: value\0\r\n\r\n").is_err());
    }

    #[tokio::test]
    async fn accepts_early_hints_and_ignores_bytes_after_final_headers() {
        let mut response =
            &b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\n\r\n\xff"[..];
        let headers = response_headers(&mut response, vec![]).await.unwrap();
        assert!(headers.summary.starts_with("HTTP/1.1 200"));
        assert_eq!(headers.interim, 1);
        assert_eq!(headers.headers, "HTTP/1.1 200 OK");
        assert_eq!(headers.header_bytes, 59);
        let mut incomplete = &b"HTTP/1.1 200 OK\r\n"[..];
        assert!(response_headers(&mut incomplete, vec![]).await.is_err());
        let mut oversized = &b""[..];
        assert!(
            response_headers(&mut oversized, vec![b'a'; 16385])
                .await
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "run in an isolated Linux network namespace with UDP port 33434 unused"]
    fn route_receives_real_destination_icmp_errors() {
        let (hops, note) = route("127.0.0.1".parse().unwrap()).unwrap();
        assert!(note.is_none());
        assert_eq!(hops.len(), 1);
        assert_eq!(hops[0].address.as_deref(), Some("127.0.0.1"));
        assert_eq!(hops[0].status, "destination reached");
        assert_eq!(hops[0].icmp_type, Some(3));
        assert_eq!(hops[0].icmp_code, Some(3));
    }
}
