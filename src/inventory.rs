mod leases;

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    net::IpAddr,
    path::PathBuf,
    process::Command,
};

use serde::{Deserialize, Deserializer, Serialize, de::IgnoredAny};
use serde_json::Value;

use crate::discovery::{self, Discovery};
use crate::port_scan::{self, DiscoveredPortScans, PortScan, TargetScan};

pub(crate) use leases::Lease;

type Result<T, E = Box<dyn Error>> = std::result::Result<T, E>;

#[derive(Serialize)]
pub(crate) struct Inventory {
    pub interfaces: BTreeMap<String, Interface>,
    pub hosts: Vec<Host>,
    pub local_sockets: BTreeSet<Socket>,
    pub mdns_cache_requested: bool,
    pub active_discovery: Option<Discovery>,
    pub port_scan: Option<PortScan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovered_port_scans: Option<DiscoveredPortScans>,
}

#[derive(Serialize)]
pub(crate) struct Interface {
    pub index: u32,
    pub mac: Option<String>,
    pub master: Option<String>,
    pub kind: Option<String>,
    pub vlan_id: Option<u16>,
}

#[derive(Serialize)]
pub(crate) struct Host {
    pub interface: String,
    pub ip: IpAddr,
    #[serde(flatten)]
    pub observations: Observations,
}

#[derive(Default, Serialize)]
pub(crate) struct Observations {
    pub configured_address: Option<ConfiguredAddress>,
    pub icmp_echo_reply: bool,
    pub tcp_connect_succeeded: bool,
    pub neighbor_cache: BTreeSet<Neighbor>,
    pub mdns_services: BTreeSet<Service>,
    pub fingerprints: BTreeSet<Fingerprint>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub dhcp_leases: BTreeSet<Lease>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct ConfiguredAddress {
    #[serde(rename(deserialize = "prefixlen"))]
    pub prefix_len: u8,
    pub scope: String,
}

pub(crate) fn agreed_mac<'a>(
    mut evidence: impl Iterator<Item = &'a str>,
) -> Result<Option<&'a str>, ()> {
    let first = evidence.next();
    if evidence.all(|mac| Some(mac) == first) {
        Ok(first)
    } else {
        Err(())
    }
}

#[derive(Ord, PartialOrd, Eq, PartialEq, Serialize)]
pub(crate) struct Neighbor {
    pub mac: String,
    pub states: Vec<String>,
}

#[derive(Ord, PartialOrd, Eq, PartialEq, Serialize)]
pub(crate) struct Socket {
    pub family: &'static str,
    pub transport: &'static str,
    pub state: &'static str,
    pub bind_address: String,
    pub port: u16,
}

#[derive(Ord, PartialOrd, Eq, PartialEq, Serialize)]
pub(crate) struct Service {
    pub service_type: String,
    pub instance: String,
    pub hostname: String,
    pub transport: &'static str,
    pub port: Option<u16>,
}

#[derive(Ord, PartialOrd, Eq, PartialEq, Serialize)]
pub(crate) struct Fingerprint {
    pub kind: &'static str,
    pub label: &'static str,
    pub evidence: &'static str,
}

#[derive(Deserialize)]
struct InterfaceRow {
    ifname: String,
    ifindex: u32,
    #[serde(default)]
    flags: Vec<String>,
    link_type: Option<String>,
    address: Option<String>,
    master: Option<String>,
    linkinfo: Option<LinkInfo>,
    #[serde(default)]
    addr_info: Vec<AddressRow>,
}

#[derive(Deserialize)]
struct LinkInfo {
    info_kind: Option<String>,
    #[serde(default)]
    info_data: Value,
}

#[derive(Deserialize)]
struct AddressRow {
    local: IpAddr,
    #[serde(default)]
    tentative: bool,
    #[serde(default)]
    dadfailed: bool,
    #[serde(flatten)]
    configured: ConfiguredAddress,
}

#[derive(Deserialize)]
struct NeighborRow {
    dst: IpAddr,
    dev: String,
    lladdr: Option<String>,
    #[serde(default)]
    state: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    proxy: bool,
}

#[derive(Deserialize)]
struct RouteRow {
    dev: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    gateway: Option<IgnoredAny>,
    via: Option<IgnoredAny>,
    encap: Option<IgnoredAny>,
}

fn probe_link<'a>(rows: &'a [InterfaceRow], interface: &str) -> Result<&'a InterfaceRow> {
    let row = rows
        .iter()
        .find(|row| row.ifname == interface)
        .ok_or_else(|| format!("no such interface: {interface:?}"))?;
    let has_flag = |flag: &str| row.flags.iter().any(|item| item == flag);
    if row.link_type.as_deref() != Some("ether")
        || !has_flag("UP")
        || !has_flag("BROADCAST")
        || has_flag("NOARP")
        || interface.parse::<IpAddr>().is_ok()
    {
        return Err(format!("{interface:?} is not an eligible up, ARP-capable interface").into());
    }
    Ok(row)
}

fn shares_prefix(address: &AddressRow, target: IpAddr) -> bool {
    if address.tentative || address.dadfailed || address.local == target {
        return false;
    }
    let prefix = u32::from(address.configured.prefix_len);
    match (address.local, target) {
        (IpAddr::V4(local), IpAddr::V4(peer)) if (1..32).contains(&prefix) => {
            let host_bits = 32 - prefix;
            let peer = u32::from(peer);
            let host = peer & (u32::MAX >> prefix);
            (u32::from(local) >> host_bits) == (peer >> host_bits)
                && (prefix == 31 || (host != 0 && host != u32::MAX >> prefix))
        }
        (IpAddr::V6(local), IpAddr::V6(peer)) if (1..128).contains(&prefix) => {
            (u128::from(local) >> (128 - prefix)) == (u128::from(peer) >> (128 - prefix))
        }
        _ => false,
    }
}

fn directly_connected(link: &InterfaceRow, target: IpAddr) -> Result<()> {
    let interface = &link.ifname;
    let family = match target {
        IpAddr::V4(ip) if ip.is_private() || ip.is_link_local() => "-4",
        IpAddr::V6(ip) if ip.is_unique_local() || ip.is_unicast_link_local() => "-6",
        _ => return Err("port scan target must be a private or link-local IP address".into()),
    };
    let off_link =
        || format!("port scan target {target} is not directly connected on {interface:?}");
    if !link
        .addr_info
        .iter()
        .any(|address| shares_prefix(address, target))
    {
        return Err(off_link().into());
    }
    let routes = ip_rows::<RouteRow>(&[
        "-j",
        family,
        "route",
        "get",
        &target.to_string(),
        "oif",
        interface,
        "ipproto",
        "tcp",
    ])?;
    if !matches!(routes.as_slice(), [route]
        if route.dev.as_deref() == Some(interface)
            && matches!(route.kind.as_deref(), None | Some("unicast"))
            && route.gateway.is_none() && route.via.is_none() && route.encap.is_none())
    {
        return Err(off_link().into());
    }
    Ok(())
}

fn present<'de, D: Deserializer<'de>>(deserializer: D) -> std::result::Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer)?;
    Ok(true)
}

fn command(program: &str, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|error| format!("could not run {program}: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "{program} {}: {}: {:?}",
            args.join(" "),
            output.status,
            stderr.trim()
        )
        .into());
    }
    Ok(output.stdout)
}

fn ip_rows<T: for<'de> Deserialize<'de>>(args: &[&str]) -> Result<Vec<T>> {
    serde_json::from_slice(&command("ip", args)?)
        .map_err(|error| format!("invalid output from ip {}: {error}", args.join(" ")).into())
}

fn ethernet_mac(mut mac: String) -> Option<String> {
    let bytes = mac.as_bytes();
    if bytes.len() != 17
        || !bytes.iter().enumerate().all(|(index, byte)| {
            if index % 3 == 2 {
                *byte == b':'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
        || u8::from_str_radix(&mac[..2], 16).ok()? & 1 != 0
        || mac == "00:00:00:00:00:00"
    {
        return None;
    }
    mac.make_ascii_lowercase();
    Some(mac)
}

fn socket(line: &str, family: &'static str) -> Option<Socket> {
    let mut fields = line.split_ascii_whitespace();
    let (transport, state) = match (fields.next()?, fields.next()?) {
        ("tcp", "LISTEN") => ("tcp", "listen"),
        ("udp", "UNCONN") => ("udp", "unconnected"),
        _ => return None,
    };
    let (address, port) = fields.nth(2)?.rsplit_once(':')?;
    let address = address
        .strip_prefix('[')
        .and_then(|address| address.strip_suffix(']'))
        .unwrap_or(address);
    Some(Socket {
        family,
        transport,
        state,
        bind_address: address.to_owned(),
        port: port.parse().ok()?,
    })
}

fn avahi_label(label: &str) -> Option<String> {
    let mut bytes = label.bytes();
    let mut decoded = Vec::with_capacity(label.len());
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'\\' {
            let first = bytes.next()?;
            match first {
                b'\\' | b'.' => first,
                b'0'..=b'9' => {
                    let digits = [first, bytes.next()?, bytes.next()?];
                    std::str::from_utf8(&digits).ok()?.parse::<u8>().ok()?
                }
                _ => return None,
            }
        } else {
            byte
        });
    }
    String::from_utf8(decoded).ok()
}

fn mdns_service(line: &str) -> Option<((&str, IpAddr), Service)> {
    let mut fields = line.strip_prefix("=;")?.splitn(9, ';');
    let interface = fields.next()?;
    if !matches!(fields.next()?, "IPv4" | "IPv6") {
        return None;
    }
    let instance = avahi_label(fields.next()?)?;
    let mut service_type = fields.next()?.to_owned();
    service_type.make_ascii_lowercase();
    let transport = match service_type.rsplit_once('.')?.1 {
        "_tcp" => "tcp",
        "_udp" => "udp",
        _ => return None,
    };
    if fields.next()? != "local" {
        return None;
    }
    let hostname = fields.next()?;
    let ip: IpAddr = fields.next()?.parse().ok()?;
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    let port = fields.next()?.parse::<u16>().ok()?;
    Some((
        (interface, ip),
        Service {
            service_type,
            instance,
            hostname: hostname.to_owned(),
            transport,
            port: (port != 0).then_some(port),
        },
    ))
}

fn device_hint(service_type: &str) -> Option<Fingerprint> {
    let (label, evidence) = match service_type {
        "_ipp._tcp" => ("IPP print endpoint", "_ipp._tcp"),
        "_ipps._tcp" => ("IPP print endpoint", "_ipps._tcp"),
        "_pdl-datastream._tcp" => ("Print endpoint", "_pdl-datastream._tcp"),
        "_airplay._tcp" => ("AirPlay-compatible receiver", "_airplay._tcp"),
        "_googlecast._tcp" => ("Cast-compatible receiver", "_googlecast._tcp"),
        "_home-assistant._tcp" => ("Home Assistant endpoint", "_home-assistant._tcp"),
        _ => return None,
    };
    Some(Fingerprint {
        kind: "device_hint",
        label,
        evidence,
    })
}

pub(crate) fn collect(
    mdns: bool,
    probe_interface: Option<&str>,
    scan_target: Option<(&str, IpAddr)>,
    scan_discovered: bool,
    ports: &[(u16, &'static str)],
    lease_files: &[(String, PathBuf)],
) -> Result<Inventory> {
    if !cfg!(target_os = "linux") {
        return Err("netdiscover requires Linux".into());
    }

    let mut interfaces = BTreeMap::new();
    let mut hosts = BTreeMap::<(String, IpAddr), Observations>::new();
    let rows = ip_rows::<InterfaceRow>(&["-j", "-d", "address", "show"])?;
    for (interface, path) in lease_files {
        if !rows.iter().any(|row| row.ifname == *interface) {
            return Err(format!("no such interface for DHCP leases: {interface:?}").into());
        }
        leases::import(path, interface, &mut hosts)?;
    }
    let scan_target = scan_target
        .map(|(interface, ip)| -> Result<_> {
            let link = probe_link(&rows, interface)?;
            directly_connected(link, ip)?;
            Ok((interface, link.ifindex, ip))
        })
        .transpose()?;
    let discovery_link = probe_interface
        .map(|interface| probe_link(&rows, interface))
        .transpose()?;
    let local = if discovery_link.is_some() {
        rows.iter()
            .flat_map(|row| row.addr_info.iter().map(|addr| addr.local))
            .collect()
    } else {
        BTreeSet::new()
    };
    let active_discovery = if let Some(row) = discovery_link {
        let interface = row.ifname.as_str();
        let addresses = row
            .addr_info
            .iter()
            .filter(|addr| !addr.tentative && !addr.dadfailed)
            .map(|addr| (addr.local, addr.configured.prefix_len));
        let (discovery, replies) = discovery::probe(interface, addresses, &local)?;
        for ip in replies {
            hosts
                .entry((interface.to_owned(), ip))
                .or_default()
                .icmp_echo_reply = true;
        }
        Some(discovery)
    } else {
        None
    };

    let port_scan = scan_target
        .map(|(interface, index, ip)| {
            port_scan::scan(interface, index, ip, ports)
                .map(|result| PortScan {
                    interface: interface.to_owned(),
                    checked_tcp_ports: ports.iter().map(|&(port, _)| port).collect(),
                    result,
                })
                .map_err(|error| format!("TCP port scan of {ip} on {interface:?}: {error}"))
        })
        .transpose()?;
    if let Some(scan) = &port_scan
        && !scan.result.open_tcp_ports.is_empty()
    {
        hosts
            .entry((scan.interface.clone(), scan.result.ip))
            .or_default()
            .tcp_connect_succeeded = true;
    }

    // IPv4 probes trigger the kernel's ARP resolution even when peers ignore echo.
    for mut row in ip_rows::<NeighborRow>(&["-j", "neighbor", "show"])? {
        if row.proxy
            || row
                .state
                .iter()
                .any(|state| matches!(state.as_str(), "FAILED" | "INCOMPLETE"))
        {
            continue;
        }
        if let Some(mac) = row.lladdr.and_then(ethernet_mac) {
            row.state.sort_unstable();
            hosts
                .entry((row.dev, row.dst))
                .or_default()
                .neighbor_cache
                .insert(Neighbor {
                    mac,
                    states: row.state,
                });
        }
    }

    let mut local_sockets = BTreeSet::new();
    for (flag, family) in [("-4", "ipv4"), ("-6", "ipv6")] {
        let output = String::from_utf8(command("ss", &["-H", "-lntu", flag])?)?;
        for (index, line) in output.lines().enumerate() {
            if !line.trim().is_empty() {
                local_sockets.insert(socket(line, family).ok_or_else(|| {
                    format!("unrecognized ss {flag} socket on line {}", index + 1)
                })?);
            }
        }
    }

    if mdns {
        let output = command(
            "avahi-browse",
            &["-a", "-c", "-r", "-p", "-k", "-d", "local"],
        )?;
        for line in String::from_utf8_lossy(&output).lines() {
            if let Some(((interface, ip), service)) = mdns_service(line) {
                let host = hosts.entry((interface.to_owned(), ip)).or_default();
                if let Some(hint) = device_hint(&service.service_type) {
                    host.fingerprints.insert(hint);
                }
                host.mdns_services.insert(service);
            }
        }
    }

    let discovered_port_scans = if scan_discovered {
        let link =
            discovery_link.ok_or("scanning discovered ports requires an active interface")?;
        let candidates: Vec<_> = hosts
            .iter()
            .filter(|((interface, ip), host)| {
                *interface == link.ifname
                    && !local.contains(ip)
                    && (host.icmp_echo_reply
                        || !host.neighbor_cache.is_empty()
                        || !host.mdns_services.is_empty())
            })
            .map(|((_, ip), _)| *ip)
            .collect();
        let scans =
            port_scan::scan_discovered(&link.ifname, link.ifindex, &candidates, ports, |ip| {
                directly_connected(link, ip)
            });

        // The candidate order comes from the host map and scan workers preserve it.
        let mut confirmed = scans
            .targets
            .iter()
            .filter_map(|target| match target {
                TargetScan::Scanned(result) if !result.open_tcp_ports.is_empty() => Some(result.ip),
                _ => None,
            })
            .peekable();
        for ((interface, ip), host) in &mut hosts {
            if *interface == link.ifname && confirmed.peek() == Some(ip) {
                host.tcp_connect_succeeded = true;
                confirmed.next();
            }
        }
        Some(scans)
    } else {
        None
    };

    for row in rows {
        for address in row.addr_info {
            let host = hosts
                .entry((row.ifname.clone(), address.local))
                .or_default();
            host.configured_address = Some(address.configured);
            host.fingerprints.insert(Fingerprint {
                kind: "local_os",
                label: "Linux kernel",
                evidence: "local_interface",
            });
        }
        let (kind, vlan_id) = match row.linkinfo {
            Some(info) => {
                let vlan_id = if info.info_kind.as_deref() == Some("vlan") {
                    info.info_data["id"]
                        .as_u64()
                        .and_then(|id| u16::try_from(id).ok())
                } else {
                    None
                };
                (info.info_kind, vlan_id)
            }
            None => (None, None),
        };
        interfaces.insert(
            row.ifname,
            Interface {
                index: row.ifindex,
                mac: (row.link_type.as_deref() == Some("ether"))
                    .then_some(row.address)
                    .flatten()
                    .and_then(ethernet_mac),
                master: row.master,
                kind,
                vlan_id,
            },
        );
    }

    Ok(Inventory {
        interfaces,
        hosts: hosts
            .into_iter()
            .map(|((interface, ip), observations)| Host {
                interface,
                ip,
                observations,
            })
            .collect(),
        local_sockets,
        mdns_cache_requested: mdns,
        active_discovery,
        port_scan,
        discovered_port_scans,
    })
}
