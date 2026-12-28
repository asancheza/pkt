use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};
use tokio::io::AsyncReadExt;

#[path = "trace/dns.rs"]
mod dns;
#[path = "trace/engine.rs"]
mod engine;
#[path = "trace/policy.rs"]
mod policy;
pub use dns::DnsObservation;
#[allow(unused_imports)]
// Public integration API; main/web are wired in a separate workstream.
pub use engine::{
    ConnectionAttempt, InvestigationRequest, RedirectLeg, RequestMetadata, RequestMethod,
    RequestOptions, investigate, investigate_request, investigate_with_policy,
};
pub use policy::InvestigationPolicy;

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
    pub investigation_id: String,
    pub request: RequestMetadata,
    pub redirects: Vec<RedirectLeg>,
    pub dns_observations: Vec<DnsObservation>,
    pub connection_attempts: Vec<ConnectionAttempt>,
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
#[allow(dead_code)] // Preserve the original domain-only integration DTO.
pub struct Request {
    pub domain: String,
}

#[allow(dead_code)] // Compatibility validation wrapper.
pub fn domain(input: &str) -> Result<String> {
    let request = InvestigationRequest::new(input, RequestOptions::default())?;
    if let Ok(ip) = request.hostname().parse()
        && !InvestigationPolicy::default().permits(ip)
    {
        bail!("Private/special IP literals require an eligible startup CIDR policy");
    }
    Ok(request.hostname().to_owned())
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
    status: u16,
    location: Option<String>,
    summary: String,
    headers: String,
    header_bytes: usize,
    interim: usize,
    body_prefix: Vec<u8>,
    content_length: Option<u64>,
}

async fn response_headers(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    mut bytes: Vec<u8>,
) -> Result<HttpResponse> {
    let mut consumed = 0;
    let mut interim = 0;
    let mut search_from = 0;
    loop {
        if let Some(end) = bytes[search_from..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            let end = search_from + end + 4;
            consumed += end;
            if consumed > 16384 {
                bail!("HTTP response headers exceed 16 KiB");
            }
            let code = status_code(&bytes[..end])?;
            if (100..200).contains(&code) && code != 101 {
                inspected_headers(&bytes[..end])?;
                interim += 1;
                bytes.drain(..end);
                search_from = 0;
                continue;
            }
            let headers = inspected_headers(&bytes[..end])?;
            let mut locations = std::str::from_utf8(&bytes[..end])?
                .split("\r\n")
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
                .map(|(_, value)| value.trim().to_owned());
            let location = locations.next();
            if locations.next().is_some() {
                bail!("Ambiguous duplicate Location headers");
            }
            let mut lengths = std::str::from_utf8(&bytes[..end])?
                .split("\r\n")
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .map(|(_, value)| value.trim());
            let content_length = lengths
                .next()
                .map(|value| {
                    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                        bail!("Invalid Content-Length");
                    }
                    value.parse::<u64>().context("Invalid Content-Length")
                })
                .transpose()?;
            if lengths.next().is_some() {
                bail!("Ambiguous duplicate Content-Length headers");
            }
            if content_length.is_some()
                && std::str::from_utf8(&bytes[..end])?
                    .split("\r\n")
                    .filter_map(|line| line.split_once(':'))
                    .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
            {
                bail!("Ambiguous Content-Length with Transfer-Encoding");
            }
            return Ok(HttpResponse {
                status: code,
                location,
                summary: response_summary(&bytes[..end])?,
                headers,
                header_bytes: consumed,
                interim,
                body_prefix: bytes[end..].to_vec(),
                content_length,
            });
        }
        if consumed + bytes.len() >= 16384 {
            bail!("HTTP response headers exceed 16 KiB");
        }
        search_from = bytes.len().saturating_sub(3);
        // Do not consume a body prefix while looking for the final header
        // delimiter: even a one-byte GET body budget remains effective.
        let mut chunk = [0u8; 1];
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
    if status
        .trim_end_matches('\r')
        .bytes()
        .any(|b| b.is_ascii_control())
    {
        bail!("Control character in HTTP status");
    }
    let parts: Vec<_> = status.split_whitespace().collect();
    if parts.len() < 2
        || !matches!(parts[0], "HTTP/1.1" | "HTTP/1.0")
        || parts[1].len() != 3
        || !parts[1].bytes().all(|b| b.is_ascii_digit())
    {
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
        Some(location) => format!("{status}; redirect to {location}"),
        None => format!("{status}; not a browser page load"),
    })
}

#[cfg(not(target_os = "linux"))]
fn route_until(_: IpAddr, _: Instant) -> Result<(Vec<Hop>, Option<String>)> {
    Ok((
        Vec::new(),
        Some("Router-hop tracing requires Linux. HTTPS diagnostics work on this platform.".into()),
    ))
}

#[cfg(target_os = "linux")]
fn route_until(target: IpAddr, deadline: Instant) -> Result<(Vec<Hop>, Option<String>)> {
    use std::{
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
        os::fd::AsRawFd,
    };
    let v6 = target.is_ipv6();
    let socket = UdpSocket::bind(if v6 { "[::]:0" } else { "0.0.0.0:0" })?;
    socket.connect(SocketAddr::new(target, ROUTE_PORT))?;
    let fd = socket.as_raw_fd();
    let enabled: libc::c_int = 1;
    if unsafe {
        libc::setsockopt(
            fd,
            if v6 {
                libc::IPPROTO_IPV6
            } else {
                libc::IPPROTO_IP
            },
            if v6 {
                libc::IPV6_RECVERR
            } else {
                libc::IP_RECVERR
            },
            (&enabled as *const libc::c_int).cast(),
            std::mem::size_of_val(&enabled) as _,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error())
            .context("Cannot enable Linux IP_RECVERR/IPV6_RECVERR");
    }
    let mut hops = Vec::new();
    for ttl in 1u32..=ROUTE_HOPS {
        if Instant::now() >= deadline {
            return Ok((hops, Some("Router probes stopped at the total investigation deadline; partial hops retained.".into())));
        }
        let set_hop_limit = if v6 {
            let limit = ttl as libc::c_int;
            if unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_UNICAST_HOPS,
                    (&limit as *const libc::c_int).cast(),
                    std::mem::size_of_val(&limit) as _,
                )
            } == 0
            {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        } else {
            socket.set_ttl(ttl)
        };
        if let Err(error) = set_hop_limit {
            return Ok((
                hops,
                Some(format!(
                    "Cannot set UDP hop limit: {error}; partial hops retained."
                )),
            ));
        }
        let payload = [b'p', b'k', b't', b'!', 0, 0, 0, ttl as u8];
        let start = Instant::now();
        if let Err(error) = socket.send(&payload) {
            return Ok((
                hops,
                Some(format!(
                    "UDP route probe failed: {error}; partial hops retained."
                )),
            ));
        }
        let mut hop = Hop {
            ttl,
            address: None,
            ms: None,
            status: "timeout (no ICMP reply)".into(),
            icmp_type: None,
            icmp_code: None,
        };
        while start.elapsed() < ROUTE_WAIT && Instant::now() < deadline {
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
                    return Ok((
                        hops,
                        Some(format!(
                            "Router error queue failed: {error}; partial hops retained."
                        )),
                    ));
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
                            + std::mem::size_of::<libc::sa_family_t>())
                            as _,
                    )
                } as usize;
                if header.cmsg_level
                    == if v6 {
                        libc::IPPROTO_IPV6
                    } else {
                        libc::IPPROTO_IP
                    }
                    && header.cmsg_type
                        == if v6 {
                            libc::IPV6_RECVERR
                        } else {
                            libc::IP_RECVERR
                        }
                    && header.cmsg_len as usize >= needed
                {
                    let ptr = unsafe { libc::CMSG_DATA(cmsg) };
                    let error =
                        unsafe { std::ptr::read_unaligned(ptr.cast::<libc::sock_extended_err>()) };
                    let offender_ptr =
                        unsafe { ptr.add(std::mem::size_of::<libc::sock_extended_err>()) };
                    let family = unsafe {
                        std::ptr::read_unaligned(offender_ptr.cast::<libc::sa_family_t>())
                    };
                    let available = (header.cmsg_len as usize)
                        .saturating_sub(unsafe {
                            libc::CMSG_LEN(std::mem::size_of::<libc::sock_extended_err>() as _)
                        } as usize);
                    let address = if !v6
                        && family == libc::AF_INET as libc::sa_family_t
                        && available >= std::mem::size_of::<libc::sockaddr_in>()
                    {
                        let offender = unsafe {
                            std::ptr::read_unaligned(offender_ptr.cast::<libc::sockaddr_in>())
                        };
                        Some(IpAddr::V4(Ipv4Addr::from(
                            offender.sin_addr.s_addr.to_ne_bytes(),
                        )))
                    } else if v6
                        && family == libc::AF_INET6 as libc::sa_family_t
                        && available >= std::mem::size_of::<libc::sockaddr_in6>()
                    {
                        let offender = unsafe {
                            std::ptr::read_unaligned(offender_ptr.cast::<libc::sockaddr_in6>())
                        };
                        Some(IpAddr::V6(Ipv6Addr::from(offender.sin6_addr.s6_addr)))
                    } else {
                        None
                    };
                    if error.ee_origin == if v6 { 3 } else { 2 } {
                        hop.icmp_type = Some(error.ee_type);
                        hop.icmp_code = Some(error.ee_code);
                        hop.ms = Some(start.elapsed().as_secs_f64() * 1000.0);
                        hop.address = address.map(|address| address.to_string());
                        hop.status = match (v6, error.ee_type, error.ee_code) {
                            (false, 11, 0) | (true, 3, 0) => "time exceeded".into(),
                            (false, 3, 3) | (true, 1, 4) if address == Some(target) => {
                                "destination reached".into()
                            }
                            (false, 3, code) | (true, 1, code) => format!(
                                "unreachable (ICMP{} code {code})",
                                if v6 { "v6" } else { "" }
                            ),
                            (_, kind, code) => format!(
                                "ICMP{} type {kind}, code {code}",
                                if v6 { "v6" } else { "" }
                            ),
                        };
                    } else if error.ee_origin == 1 {
                        hop.status = format!(
                            "Local route error: {}",
                            std::io::Error::from_raw_os_error(error.ee_errno as i32)
                        );
                    } else {
                        hop.status = format!(
                            "Error-queue origin {}: {}",
                            error.ee_origin,
                            std::io::Error::from_raw_os_error(error.ee_errno as i32)
                        );
                    }
                }
                cmsg = unsafe { libc::CMSG_NXTHDR(&message, cmsg) };
            }
            if hop.icmp_type.is_some()
                || hop.status.starts_with("Local")
                || hop.status.starts_with("Error-queue")
            {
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
        for value in ["localhost", "a..com", "-a.com", "x.com\r\nHost: bad"] {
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
    fn describes_redirect_without_claiming_it_was_followed() {
        assert!(
            response_summary(b"HTTP/1.1 301 Moved\r\nLocation: https://www.google.com/\r\n\r\n")
                .unwrap()
                .contains("redirect to https://www.google.com/")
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

    #[tokio::test]
    async fn rejects_ambiguous_headers_and_enforces_aggregate_header_cap() {
        for data in [
            "HTTP/1.1 302 Found\r\nLocation: /a\r\nlocation: /b\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n",
            "HTTP/1.1 2000 Invalid\r\n\r\n",
            "HTTP/1.1 200 Invalid\0\r\n\r\n",
        ] {
            assert!(
                response_headers(&mut data.as_bytes(), Vec::new())
                    .await
                    .is_err(),
                "{data}"
            );
        }
        let valid = format!("HTTP/1.1 200 OK\r\nX-Long: {}\r\n\r\n", "a".repeat(16355));
        assert_eq!(valid.len(), 16384);
        assert_eq!(
            response_headers(&mut valid.as_bytes(), Vec::new())
                .await
                .unwrap()
                .header_bytes,
            16384
        );
        let oversized = format!(
            "HTTP/1.1 103 Early\r\nX-Long: {}\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
            "a".repeat(16355)
        );
        assert!(
            response_headers(&mut oversized.as_bytes(), Vec::new())
                .await
                .is_err()
        );
        let mut bytes = &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"[..];
        let headers = response_headers(&mut bytes, Vec::new()).await.unwrap();
        assert_eq!(bytes, b"abc");
        assert!(headers.body_prefix.is_empty());
        assert_eq!(headers.content_length, Some(3));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "run in an isolated Linux network namespace with UDP port 33434 unused"]
    fn route_receives_real_destination_icmp_errors() {
        let (hops, note) = route_until(
            "127.0.0.1".parse().unwrap(),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        assert!(note.is_none());
        assert_eq!(hops.len(), 1);
        assert_eq!(hops[0].address.as_deref(), Some("127.0.0.1"));
        assert_eq!(hops[0].status, "destination reached");
        assert_eq!(hops[0].icmp_type, Some(3));
        assert_eq!(hops[0].icmp_code, Some(3));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "run in an isolated Linux network namespace with IPv6 loopback and UDP port 33434 unused"]
    fn route_receives_real_ipv6_destination_icmp_errors() {
        let (hops, note) = route_until(
            "::1".parse().unwrap(),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        assert!(note.is_none(), "{note:?}");
        assert_eq!(hops.len(), 1);
        assert_eq!(hops[0].address.as_deref(), Some("::1"));
        assert_eq!(hops[0].status, "destination reached");
        assert_eq!((hops[0].icmp_type, hops[0].icmp_code), (Some(1), Some(4)));
        let started = Instant::now();
        let (hops, note) = route_until("::1".parse().unwrap(), Instant::now()).unwrap();
        assert!(hops.is_empty());
        assert!(note.unwrap().contains("deadline"));
        assert!(started.elapsed() < Duration::from_millis(100));
    }
}
