use anyhow::{Result, bail};
use ipnet::IpNet;
use std::net::IpAddr;

/// Startup-only policy. Only RFC1918 IPv4 and RFC4193 IPv6 destinations can be
/// opted into; loopback, link-local, metadata and other special ranges stay denied.
#[derive(Clone, Debug, Default)]
pub struct InvestigationPolicy {
    private_cidrs: Vec<IpNet>,
}

impl InvestigationPolicy {
    #[allow(dead_code)] // Startup integration API, not a per-request protection override.
    pub fn from_cidrs<I, S>(cidrs: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut private_cidrs = Vec::new();
        let private_roots: [IpNet; 4] = [
            "10.0.0.0/8".parse()?,
            "172.16.0.0/12".parse()?,
            "192.168.0.0/16".parse()?,
            "fc00::/7".parse()?,
        ];
        for value in cidrs {
            if private_cidrs.len() >= 64 {
                bail!("At most 64 private-target CIDRs are allowed");
            }
            if value.as_ref().len() > 64 {
                bail!("CIDR is too long");
            }
            let cidr: IpNet = value.as_ref().parse()?;
            if !private_roots.iter().any(|root| {
                root.contains(&cidr.network()) && cidr.prefix_len() >= root.prefix_len()
            }) {
                bail!("CIDR must be contained in RFC1918 IPv4 or RFC4193 IPv6 space");
            }
            private_cidrs.push(cidr.trunc());
        }
        Ok(Self { private_cidrs })
    }

    pub fn permits(&self, address: IpAddr) -> bool {
        // IPv4-mapped IPv6 sockets can bypass family-specific checks; do not
        // admit mapped private addresses even when their IPv4 spelling is allowed.
        if let IpAddr::V6(v6) = address
            && v6.to_ipv4_mapped().is_some()
        {
            return false;
        }
        if let IpAddr::V6(v6) = address {
            let segments = v6.segments();
            if (segments[0] == 0xfd00 && segments[1] == 0x0ec2)
                || v6
                    == "fd20:ce::254"
                        .parse::<std::net::Ipv6Addr>()
                        .expect("metadata IP")
            {
                return false;
            }
        }
        // Azure platform virtual IP and Alibaba metadata are special endpoints
        // inside otherwise ordinary public/private ranges, not investigation targets.
        if matches!(address, IpAddr::V4(v4) if matches!(v4.octets(), [168, 63, 129, 16] | [100, 100, 100, 200]))
        {
            return false;
        }
        super::public_ip(address) || self.private_cidrs.iter().any(|net| net.contains(&address))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_never_opens_special_ranges() {
        let policy = InvestigationPolicy::from_cidrs(["10.2.0.0/16", "fc12::/32"]).unwrap();
        for ip in ["10.2.1.5", "fc12::5", "8.8.8.8"] {
            assert!(policy.permits(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "10.3.1.5",
            "fd00::5",
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "::ffff:10.2.1.5",
            "2001:db8::1",
            "fd00:ec2::254",
            "fd20:ce::254",
        ] {
            assert!(!policy.permits(ip.parse().unwrap()), "{ip}");
        }
        for cidr in [
            "0.0.0.0/0",
            "10.0.0.0/7",
            "::/0",
            "127.0.0.0/8",
            "169.254.0.0/16",
        ] {
            assert!(InvestigationPolicy::from_cidrs([cidr]).is_err(), "{cidr}");
        }
        assert!(InvestigationPolicy::from_cidrs(std::iter::repeat_n("10.0.0.0/8", 65)).is_err());
        let all_private_v6 = InvestigationPolicy::from_cidrs(["fc00::/7"]).unwrap();
        assert!(!all_private_v6.permits("fd00:ec2::254".parse().unwrap()));
        assert!(!all_private_v6.permits("fd20:ce::254".parse().unwrap()));
    }
}
