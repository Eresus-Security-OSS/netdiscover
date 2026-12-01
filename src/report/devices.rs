use std::{collections::BTreeMap, fmt, net::IpAddr};

use serde::{Serialize, Serializer};

use crate::inventory::{Host, Inventory};

#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(tag = "mac_status", rename_all = "snake_case")]
pub(super) enum MacEvidence<'a> {
    Known { mac: &'a str },
    Missing,
    Conflicting,
}

impl fmt::Display for MacEvidence<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Known { mac } => write!(out, "MAC {mac}"),
            Self::Missing => out.write_str("MAC not observed"),
            Self::Conflicting => out.write_str("Conflicting MAC evidence"),
        }
    }
}

#[derive(Serialize)]
pub(super) struct Device<'a> {
    pub interface: &'a str,
    #[serde(flatten)]
    pub identity: MacEvidence<'a>,
    #[serde(rename = "addresses", serialize_with = "serialize_addresses")]
    pub hosts: Vec<&'a Host>,
}

fn serialize_addresses<S: Serializer>(hosts: &[&Host], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(hosts.iter().map(|host| host.ip))
}

pub(super) fn group(inventory: &Inventory) -> Vec<Device<'_>> {
    let mut groups = BTreeMap::<(&str, MacEvidence<'_>, Option<IpAddr>), Vec<&Host>>::new();
    for host in &inventory.hosts {
        let interface = host.interface.as_str();
        let obs = &host.observations;
        let local = obs
            .configured_address
            .as_ref()
            .and_then(|_| inventory.interfaces.get(interface)?.mac.as_deref());
        let mut macs = local
            .into_iter()
            .chain(
                obs.neighbor_cache
                    .iter()
                    .map(|neighbor| neighbor.mac.as_str()),
            )
            .chain(
                obs.dhcp_leases
                    .iter()
                    .filter_map(|lease| lease.mac.as_deref()),
            );
        let (identity, singleton) = match macs.next() {
            Some(mac) if macs.all(|other| other == mac) => (MacEvidence::Known { mac }, None),
            Some(_) => (MacEvidence::Conflicting, Some(host.ip)),
            None => (MacEvidence::Missing, Some(host.ip)),
        };
        groups
            .entry((interface, identity, singleton))
            .or_default()
            .push(host);
    }
    groups
        .into_iter()
        .map(|((interface, identity, _), hosts)| Device {
            interface,
            identity,
            hosts,
        })
        .collect()
}
