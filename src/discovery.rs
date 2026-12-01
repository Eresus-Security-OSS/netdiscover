use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    process::{Command, Output},
    thread,
};

use serde::Serialize;

const MAX_IPV4_TARGETS: usize = 1024;
const WORKERS: usize = 16;

#[derive(Serialize)]
pub(crate) struct Discovery {
    pub interface: String,
    pub ipv4_probes: usize,
    pub skipped_ipv4_prefixes: BTreeSet<String>,
    pub ipv6_multicast: bool,
}

pub(crate) fn probe(
    interface: &str,
    addresses: impl Iterator<Item = (IpAddr, u8)>,
    local: &BTreeSet<IpAddr>,
) -> Result<(Discovery, BTreeSet<IpAddr>), String> {
    let mut candidates = BTreeSet::new();
    let mut discovery = Discovery {
        interface: interface.to_owned(),
        ipv4_probes: 0,
        skipped_ipv4_prefixes: BTreeSet::new(),
        ipv6_multicast: false,
    };
    for (ip, prefix) in addresses {
        match ip {
            IpAddr::V6(ip) if ip.is_unicast_link_local() => discovery.ipv6_multicast = true,
            IpAddr::V6(_) => continue,
            IpAddr::V4(ip) => {
                let Some((network, broadcast)) = subnet(ip, prefix) else {
                    discovery
                        .skipped_ipv4_prefixes
                        .insert(format!("{ip}/{prefix}"));
                    continue;
                };
                let (first, last) = if prefix == 31 {
                    (network, broadcast)
                } else {
                    (network + 1, broadcast - 1)
                };
                for number in first..=last {
                    let candidate = Ipv4Addr::from(number);
                    if !local.contains(&candidate.into()) {
                        candidates.insert(candidate);
                    }
                }
                if candidates.len() > MAX_IPV4_TARGETS {
                    return Err(format!(
                        "{interface:?} exceeds the limit of {MAX_IPV4_TARGETS} IPv4 targets"
                    ));
                }
            }
        }
    }
    discovery.ipv4_probes = candidates.len();
    if candidates.is_empty() && !discovery.ipv6_multicast {
        return Err(format!(
            "no eligible targets on {interface:?}: IPv4 requires a private or link-local /22–/31; IPv6 requires a link-local address"
        ));
    }

    let candidates: Vec<_> = candidates.into_iter().collect();
    let mut replies = ipv4_replies(interface, &candidates)?;
    if discovery.ipv6_multicast {
        let output = ping(
            interface,
            &["-6", "-v", "-L", "-t", "1", "-i", "3", "-w", "2", "ff02::1"],
        )?;
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if let Some(ip) = ipv6_sender(line, interface).map(IpAddr::V6)
                && !local.contains(&ip)
            {
                replies.insert(ip);
            }
        }
    }
    Ok((discovery, replies))
}

fn subnet(ip: Ipv4Addr, prefix: u8) -> Option<(u32, u32)> {
    if !(22..=31).contains(&prefix) {
        return None;
    }
    let bits = u32::MAX >> prefix;
    let start = u32::from(ip) & !bits;
    let end = start | bits;
    let local = |value| {
        let addr = Ipv4Addr::from(value);
        addr.is_private() || addr.is_link_local()
    };
    (local(start) && local(end)).then_some((start, end))
}

fn ipv4_replies(interface: &str, candidates: &[Ipv4Addr]) -> Result<BTreeSet<IpAddr>, String> {
    let mut replies = BTreeSet::new();
    if candidates.is_empty() {
        return Ok(replies);
    }
    thread::scope(|scope| {
        let workers: Vec<_> = candidates
            .chunks(candidates.len().div_ceil(WORKERS))
            .map(|chunk| {
                scope.spawn(move || {
                    let mut replied = Vec::new();
                    for &ip in chunk {
                        let output = ping(
                            interface,
                            &[
                                "-4",
                                "-r",
                                "-t",
                                "1",
                                "-C",
                                "-c",
                                "1",
                                "-w",
                                "1",
                                "-W",
                                "0.6",
                                "-q",
                                &ip.to_string(),
                            ],
                        )?;
                        if output.status.success() {
                            replied.push(IpAddr::V4(ip));
                        }
                    }
                    Ok::<_, String>(replied)
                })
            })
            .collect();
        for worker in workers {
            replies.extend(
                worker
                    .join()
                    .map_err(|_| "IPv4 discovery worker panicked")??,
            );
        }
        Ok(replies)
    })
}

fn ping(interface: &str, args: &[&str]) -> Result<Output, String> {
    let output = Command::new("ping")
        .args(["-n", "-I", interface])
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|error| format!("could not run iputils ping: {error}"))?;
    match output.status.code() {
        Some(0 | 1) => Ok(output),
        _ => Err(format!(
            "ping on {interface:?} to {}: {}: {:?}",
            args[args.len() - 1],
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )),
    }
}

fn ipv6_sender(line: &str, interface: &str) -> Option<Ipv6Addr> {
    let (bytes, reply) = line.split_once(" bytes from ")?;
    bytes.parse::<usize>().ok()?;
    let (sender, _) = reply.rsplit_once(": icmp_seq=")?;
    let address = match sender.split_once('%') {
        Some((address, zone)) if zone == interface => address,
        Some(_) => return None,
        None => sender,
    };
    let address: Ipv6Addr = address.parse().ok()?;
    (!address.is_multicast() && !address.is_loopback() && !address.is_unspecified())
        .then_some(address)
}
