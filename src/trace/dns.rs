use anyhow::{Context, Result, bail};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{Name, RData, RecordType},
};
use serde::Serialize;
use std::{
    fs::File,
    io::Read,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

#[derive(Clone, Debug, Serialize)]
pub struct DnsRecord {
    pub name: String,
    pub record_type: String,
    pub value: String,
    pub ttl: Option<u32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DnsObservation {
    pub hostname: String,
    pub source: String,
    pub resolver: Option<String>,
    pub query_type: String,
    pub rcode: Option<String>,
    pub records: Vec<DnsRecord>,
    pub truncated: bool,
    pub error: Option<String>,
    pub note: String,
}

pub(super) fn system(host: &str, addresses: &[IpAddr], error: Option<String>) -> DnsObservation {
    DnsObservation {
        hostname: host.into(),
        source: "system_getaddrinfo".into(),
        resolver: None,
        query_type: "address lookup".into(),
        rcode: None,
        records: addresses.iter().map(|ip| DnsRecord {
            name: host.into(),
            record_type: if ip.is_ipv4() { "A" } else { "AAAA" }.into(),
            value: ip.to_string(),
            ttl: None,
        }).collect(),
        truncated: false,
        error,
        note: "Connection addresses from system getaddrinfo. Hosts files, caches, split DNS and resolver selection are opaque; no TTL, CNAME, RCODE or exact DNS-packet correlation is inferred. The engine deadline bounds waiting; an OS resolver worker may finish later and cannot be cancelled by Tokio.".into(),
    }
}

fn configured_resolver() -> Result<SocketAddr> {
    let mut text = String::new();
    File::open("/etc/resolv.conf")?
        .take(16_385)
        .read_to_string(&mut text)?;
    if text.len() > 16_384 {
        bail!("Resolver configuration exceeds 16 KiB");
    }
    for line in text.lines() {
        let mut words = line.split('#').next().unwrap_or("").split_whitespace();
        if words.next() == Some("nameserver") {
            let ip: IpAddr = words
                .next()
                .context("Missing nameserver address")?
                .parse()
                .context("Unsupported nameserver address in /etc/resolv.conf")?;
            return Ok(SocketAddr::new(ip, 53));
        }
    }
    bail!("No nameserver in /etc/resolv.conf")
}

pub(super) async fn observe(host: &str, deadline: Instant) -> Vec<DnsObservation> {
    let resolver = configured_resolver();
    let mut observations = Vec::new();
    for kind in [RecordType::A, RecordType::AAAA] {
        let mut observation = DnsObservation {
            hostname: host.into(),
            source: "explicit_dns_udp".into(),
            resolver: resolver.as_ref().ok().map(ToString::to_string),
            query_type: kind.to_string(),
            rcode: None,
            records: Vec::new(),
            truncated: false,
            error: None,
            note: "Separate diagnostic UDP query to the first /etc/resolv.conf nameserver, not the system lookup or proof of its DNS traffic. Reported TTLs are remaining values in this reply, not original TTLs or evidence of a cache hit. No DNSSEC validation; truncated replies are not retried over TCP. OS split-DNS selection may differ.".into(),
        };
        let result = match &resolver {
            Ok(resolver) => {
                let until = deadline.min(Instant::now() + Duration::from_millis(750));
                if Instant::now() >= until {
                    observation.error =
                        Some("Diagnostic DNS time budget exhausted before query".into());
                    observations.push(observation);
                    continue;
                }
                match timeout_at(until, query(host, kind, *resolver)).await {
                    Ok(result) => result,
                    Err(_) => Err(anyhow::anyhow!("Diagnostic DNS query timed out")),
                }
            }
            Err(error) => Err(anyhow::anyhow!("{error:#}")),
        };
        match result {
            Ok(message) => {
                observation.rcode = Some(message.response_code().to_string());
                observation.truncated = message.truncated();
                for record in message.answers() {
                    let value = match record.data() {
                        RData::A(value) => value.to_string(),
                        RData::AAAA(value) => value.to_string(),
                        RData::CNAME(value) => value.to_string(),
                        _ => continue,
                    };
                    observation.records.push(DnsRecord {
                        name: record.name().to_string(),
                        record_type: record.record_type().to_string(),
                        value,
                        ttl: Some(record.ttl()),
                    });
                }
            }
            Err(error) => observation.error = Some(format!("{error:#}")),
        }
        observations.push(observation);
    }
    observations
}

async fn query(host: &str, kind: RecordType, resolver: SocketAddr) -> Result<Message> {
    let mut request = Message::new();
    request.set_id(rand::random());
    request.set_recursion_desired(true);
    request.add_query(Query::query(Name::from_ascii(format!("{host}."))?, kind));
    let socket = UdpSocket::bind(if resolver.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(resolver).await?;
    socket.send(&request.to_vec()?).await?;
    let mut buffer = [0; 4097];
    let count = socket.recv(&mut buffer).await?;
    parse_reply(&buffer[..count], &request)
}

fn parse_reply(bytes: &[u8], request: &Message) -> Result<Message> {
    if bytes.len() < 12 || bytes.len() > 4096 {
        bail!("Diagnostic DNS reply must be 12..4096 bytes");
    }
    let count = |offset| u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
    if count(4) != 1 || count(6) + count(8) + count(10) > 64 {
        bail!("Diagnostic DNS reply exceeds question/record limits");
    }
    let message = Message::from_vec(bytes)?;
    if message.id() != request.id()
        || message.message_type() != MessageType::Response
        || message.op_code() != OpCode::Query
        || message.queries() != request.queries()
    {
        bail!("Unmatched diagnostic DNS reply");
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::ResponseCode,
        rr::{
            Record,
            rdata::{A, CNAME},
        },
    };

    #[test]
    fn genuine_reply_retains_cname_ttl_and_rcode() {
        let mut request = Message::new();
        request.set_id(73).add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        let mut reply = request.clone();
        reply
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NoError);
        reply.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            42,
            RData::CNAME(CNAME(Name::from_ascii("www.example.com.").unwrap())),
        ));
        reply.add_answer(Record::from_rdata(
            Name::from_ascii("www.example.com.").unwrap(),
            21,
            RData::A(A("8.8.8.8".parse().unwrap())),
        ));
        let parsed = parse_reply(&reply.to_vec().unwrap(), &request).unwrap();
        assert_eq!(parsed.answers()[0].ttl(), 42);
        assert_eq!(parsed.answers()[1].ttl(), 21);
        reply.set_response_code(ResponseCode::NXDomain);
        assert_eq!(
            parse_reply(&reply.to_vec().unwrap(), &request)
                .unwrap()
                .response_code(),
            ResponseCode::NXDomain
        );
        reply.set_id(74);
        assert!(parse_reply(&reply.to_vec().unwrap(), &request).is_err());
        assert!(parse_reply(&[0; 4097], &request).is_err());
        let mut too_many = reply.to_vec().unwrap();
        too_many[6..8].copy_from_slice(&65u16.to_be_bytes());
        assert!(parse_reply(&too_many, &request).is_err());
        assert!(parse_reply(&[0; 11], &request).is_err());
        let cyclic_name = [
            0, 73, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1,
        ];
        assert!(parse_reply(&cyclic_name, &request).is_err());
    }

    #[tokio::test]
    async fn queries_real_udp_resolver_and_preserves_rcode() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buffer = [0; 512];
            let (n, client) = socket.recv_from(&mut buffer).await.unwrap();
            let mut response = Message::from_vec(&buffer[..n]).unwrap();
            assert_eq!(response.queries()[0].query_type(), RecordType::AAAA);
            response
                .set_message_type(MessageType::Response)
                .set_response_code(ResponseCode::NXDomain);
            socket
                .send_to(&response.to_vec().unwrap(), client)
                .await
                .unwrap();
        });
        let reply = timeout_at(
            Instant::now() + Duration::from_secs(1),
            query("missing.example", RecordType::AAAA, resolver),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(reply.response_code(), ResponseCode::NXDomain);
        server.await.unwrap();
    }
}
