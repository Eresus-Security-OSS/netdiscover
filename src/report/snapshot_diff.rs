use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    fs::File,
    io::{BufReader, Write},
    net::IpAddr,
    num::NonZeroU16,
    path::Path,
};

use serde::{Deserialize, Serialize, de::IgnoredAny};

use super::Visible;
use crate::inventory::agreed_mac;

// Read only the fields the comparison uses. Grouped/un-grouped and older reports
// have the same host evidence; older scans lack exact checked-port coverage.
#[derive(Deserialize)]
struct Snapshot {
    interfaces: BTreeMap<String, Mac>,
    hosts: Vec<SnapshotHost>,
    port_scan: Option<SingleScan>,
    discovered_port_scans: Option<BatchScans>,
}

#[derive(Deserialize)]
struct Mac {
    mac: Option<String>,
}

#[derive(Deserialize)]
struct SnapshotHost {
    interface: String,
    ip: IpAddr,
    configured_address: Option<IgnoredAny>,
    #[serde(default)]
    neighbor_cache: Vec<Mac>,
    #[serde(default)]
    dhcp_leases: Vec<Mac>,
}

#[derive(Deserialize)]
struct SingleScan {
    interface: String,
    checked_tcp_ports: Option<Vec<NonZeroU16>>,
    #[serde(flatten)]
    result: SnapshotScan,
}

#[derive(Deserialize)]
struct BatchScans {
    interface: String,
    checked_tcp_ports: Option<Vec<NonZeroU16>>,
    targets: Vec<SnapshotTarget>,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum SnapshotTarget {
    Scanned(SnapshotScan),
    Skipped,
    Failed,
}

#[derive(Deserialize)]
struct SnapshotScan {
    ip: IpAddr,
    open_tcp_ports: Vec<SnapshotPort>,
}

#[derive(Deserialize)]
struct SnapshotPort {
    port: NonZeroU16,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Address<'a> {
    interface: &'a str,
    ip: IpAddr,
}

impl fmt::Display for Address<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "[{}] {}", Visible(self.interface), self.ip)
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Device<'a> {
    interface: &'a str,
    mac: &'a str,
}

impl fmt::Display for Device<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "[{}] MAC {}",
            Visible(self.interface),
            Visible(self.mac)
        )
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Port<'a> {
    #[serde(flatten)]
    address: Address<'a>,
    port: NonZeroU16,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum PortObservation {
    Open,
    CheckedNotObservedOpen,
    NotChecked,
    CoverageUnknown,
}

impl fmt::Display for PortObservation {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Open => "observed open",
            Self::CheckedNotObservedOpen => "checked, not observed open",
            Self::NotChecked => "not checked",
            Self::CoverageUnknown => "coverage unknown",
        })
    }
}

#[derive(Default)]
struct ScanIndex<'a> {
    coverage: BTreeMap<Address<'a>, Option<&'a [NonZeroU16]>>,
    open: BTreeSet<Port<'a>>,
}

impl<'a> ScanIndex<'a> {
    fn new(snapshot: &'a Snapshot) -> Result<Self, String> {
        let mut index = Self::default();
        if let Some(scan) = &snapshot.port_scan {
            index.insert(
                &scan.interface,
                scan.checked_tcp_ports.as_deref(),
                &scan.result,
            )?;
        }
        if let Some(scans) = &snapshot.discovered_port_scans {
            for target in &scans.targets {
                if let SnapshotTarget::Scanned(result) = target {
                    index.insert(&scans.interface, scans.checked_tcp_ports.as_deref(), result)?;
                }
            }
        }
        Ok(index)
    }

    fn insert(
        &mut self,
        interface: &'a str,
        checked: Option<&'a [NonZeroU16]>,
        scan: &SnapshotScan,
    ) -> Result<(), String> {
        let address = Address {
            interface,
            ip: scan.ip,
        };
        if self.coverage.insert(address, checked).is_some() {
            return Err(format!("duplicate successful TCP scan for {address}"));
        }
        for open in &scan.open_tcp_ports {
            if checked.is_some_and(|ports| !ports.contains(&open.port)) {
                return Err(format!(
                    "{address} reports tcp/{} open but not in checked_tcp_ports",
                    open.port
                ));
            }
            self.open.insert(Port {
                address,
                port: open.port,
            });
        }
        Ok(())
    }

    fn status(&self, port: &Port<'_>) -> PortObservation {
        if self.open.contains(port) {
            return PortObservation::Open;
        }
        match self.coverage.get(&port.address) {
            Some(Some(checked)) if checked.contains(&port.port) => {
                PortObservation::CheckedNotObservedOpen
            }
            Some(None) => PortObservation::CoverageUnknown,
            _ => PortObservation::NotChecked,
        }
    }
}

impl Snapshot {
    fn read(path: &Path) -> Result<Self, Box<dyn Error>> {
        let file =
            File::open(path).map_err(|error| format!("cannot open snapshot {path:?}: {error}"))?;
        serde_json::from_reader(BufReader::new(file))
            .map_err(|error| format!("invalid snapshot {path:?}: {error}").into())
    }

    fn addresses(&self) -> BTreeSet<Address<'_>> {
        self.hosts
            .iter()
            .map(|host| Address {
                interface: &host.interface,
                ip: host.ip,
            })
            .collect()
    }

    fn devices(&self) -> BTreeSet<Device<'_>> {
        self.hosts
            .iter()
            .filter_map(|host| {
                let local = host
                    .configured_address
                    .as_ref()
                    .and_then(|_| self.interfaces.get(&host.interface)?.mac.as_deref());
                let evidence = local.into_iter().chain(
                    host.neighbor_cache
                        .iter()
                        .chain(&host.dhcp_leases)
                        .filter_map(|entry| entry.mac.as_deref()),
                );
                let mac = agreed_mac(evidence).ok().flatten()?;
                Some(Device {
                    interface: &host.interface,
                    mac,
                })
            })
            .collect()
    }
}

#[derive(Serialize)]
struct Changes<T> {
    newly_seen: Vec<T>,
    no_longer_seen: Vec<T>,
}

impl<T: Copy + Ord + fmt::Display> Changes<T> {
    fn between(previous: BTreeSet<T>, current: BTreeSet<T>) -> Self {
        Self {
            newly_seen: current.difference(&previous).copied().collect(),
            no_longer_seen: previous.difference(&current).copied().collect(),
        }
    }

    fn is_empty(&self) -> bool {
        self.newly_seen.is_empty() && self.no_longer_seen.is_empty()
    }

    fn write_text(&self, label: &str, out: &mut impl Write) -> std::io::Result<()> {
        for (status, entries) in [
            ("newly seen", &self.newly_seen),
            ("no longer seen", &self.no_longer_seen),
        ] {
            if !entries.is_empty() {
                writeln!(out, "{label} {status}:")?;
                for entry in entries {
                    writeln!(out, "  {entry}")?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct PortChange<'a> {
    #[serde(flatten)]
    port: Port<'a>,
    previous: PortObservation,
    current: PortObservation,
}

#[derive(Serialize)]
struct SnapshotDiff<'a> {
    addresses: Changes<Address<'a>>,
    devices: Changes<Device<'a>>,
    tcp_ports: Vec<PortChange<'a>>,
}

pub(crate) fn compare_snapshots(
    old_path: &Path,
    new_path: &Path,
    json: bool,
    mut out: impl Write,
) -> Result<(), Box<dyn Error>> {
    let previous = Snapshot::read(old_path)?;
    let current = Snapshot::read(new_path)?;
    let old_scans = ScanIndex::new(&previous)
        .map_err(|error| format!("invalid snapshot {old_path:?}: {error}"))?;
    let new_scans = ScanIndex::new(&current)
        .map_err(|error| format!("invalid snapshot {new_path:?}: {error}"))?;
    let diff = SnapshotDiff {
        addresses: Changes::between(previous.addresses(), current.addresses()),
        devices: Changes::between(previous.devices(), current.devices()),
        tcp_ports: old_scans
            .open
            .symmetric_difference(&new_scans.open)
            .map(|&port| PortChange {
                port,
                previous: old_scans.status(&port),
                current: new_scans.status(&port),
            })
            .collect(),
    };
    if json {
        serde_json::to_writer_pretty(&mut out, &diff)?;
        writeln!(out)?;
    } else if diff.addresses.is_empty() && diff.devices.is_empty() && diff.tcp_ports.is_empty() {
        writeln!(
            out,
            "No changes in address, device, or open TCP port observations."
        )?;
    } else {
        diff.addresses.write_text("Addresses", &mut out)?;
        diff.devices.write_text("Device groups", &mut out)?;
        if !diff.tcp_ports.is_empty() {
            writeln!(out, "TCP port observations (previous → current):")?;
            for change in &diff.tcp_ports {
                writeln!(
                    out,
                    "  {} tcp/{}: {} → {}",
                    change.port.address, change.port.port, change.previous, change.current
                )?;
            }
        }
    }
    out.flush()?;
    Ok(())
}
