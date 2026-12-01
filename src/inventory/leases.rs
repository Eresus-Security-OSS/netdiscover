use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader},
    net::IpAddr,
    path::Path,
};

use serde::Serialize;

use super::{Observations, ethernet_mac};

#[derive(Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct Lease {
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub expires_at_unix: Option<u64>,
}

pub(super) fn import(
    path: &Path,
    interface: &str,
    hosts: &mut BTreeMap<(String, IpAddr), Observations>,
) -> Result<(), String> {
    let mut reader = BufReader::new(
        File::open(path)
            .map_err(|error| format!("cannot open DHCP lease file {path:?}: {error}"))?,
    );
    let mut line = String::new();
    for number in 1.. {
        line.clear();
        let context = |error: &dyn std::fmt::Display| {
            format!("DHCP lease file {path:?}, line {number}: {error}")
        };
        if reader
            .read_line(&mut line)
            .map_err(|error| context(&error))?
            == 0
        {
            break;
        }
        if let Some((ip, lease)) = parse(&line).map_err(|error| context(&error))? {
            hosts
                .entry((interface.to_owned(), ip))
                .or_default()
                .dhcp_leases
                .insert(lease);
        }
    }
    Ok(())
}

fn parse(line: &str) -> Result<Option<(IpAddr, Lease)>, &'static str> {
    let mut fields = line.split_ascii_whitespace();
    let Some(expiry) = fields.next() else {
        return Ok(None);
    };
    // These are dnsmasq metadata records, not address assignments.
    if expiry.starts_with('#') || matches!(expiry, "duid" | "agent-info" | "vendorclass") {
        return Ok(None);
    }
    let (Some(identity), Some(ip), Some(hostname), Some(_), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return Err("expected five columns in a dnsmasq lease row");
    };
    let expiry: u64 = expiry.parse().map_err(|_| "invalid lease expiration")?;
    let ip: IpAddr = ip.parse().map_err(|_| "invalid lease IP address")?;
    if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
        return Err("expected a unicast lease IP address");
    }
    let mac = match ip {
        IpAddr::V4(_) => lease_mac(identity)?,
        IpAddr::V6(_) => {
            // DHCPv6 stores an IAID (possibly temporary), not an Ethernet MAC.
            identity
                .strip_prefix('T')
                .unwrap_or(identity)
                .parse::<u32>()
                .map_err(|_| "invalid DHCPv6 IAID")?;
            None
        }
    };
    Ok(Some((
        ip,
        Lease {
            mac,
            hostname: (hostname != "*").then(|| hostname.to_owned()),
            expires_at_unix: (expiry != 0).then_some(expiry),
        },
    )))
}

fn lease_mac(identity: &str) -> Result<Option<String>, &'static str> {
    let hex_byte = |field: &str| field.len() == 2 && field.bytes().all(|b| b.is_ascii_hexdigit());
    match identity.split_once('-') {
        Some(("01", address)) => ethernet_mac(address.to_owned())
            .map(Some)
            .ok_or("invalid Ethernet MAC"),
        Some((kind, address))
            if hex_byte(kind) && (address.is_empty() || address.split(':').all(hex_byte)) =>
        {
            Ok(None)
        }
        Some(_) => Err("invalid DHCP hardware address"),
        None => ethernet_mac(identity.to_owned())
            .map(Some)
            .ok_or("invalid Ethernet MAC"),
    }
}
