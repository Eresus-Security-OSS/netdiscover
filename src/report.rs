mod devices;
mod diagram;
mod html;
mod snapshot_diff;

pub(crate) use snapshot_diff::compare_snapshots;

use std::{
    error::Error,
    fmt,
    io::{self, Write},
};

use serde::Serialize;

use crate::inventory::{Host, Inventory, Lease};
use crate::port_scan::{ScanResult, TargetScan};

use devices::Device;

#[derive(Serialize)]
struct GroupedReport<'a> {
    #[serde(flatten)]
    inventory: &'a Inventory,
    devices: &'a [Device<'a>],
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum Format {
    Text,
    Json,
    Svg,
    Html,
}

pub(crate) fn write(
    inventory: &Inventory,
    format: Format,
    group_devices: bool,
    mut out: impl Write,
) -> Result<(), Box<dyn Error>> {
    let devices = group_devices.then(|| devices::group(inventory));
    match format {
        Format::Text => text(inventory, devices.as_deref(), &mut out)?,
        Format::Json => {
            if let Some(devices) = devices.as_deref() {
                serde_json::to_writer_pretty(&mut out, &GroupedReport { inventory, devices })?;
            } else {
                serde_json::to_writer_pretty(&mut out, inventory)?;
            }
            writeln!(out)?;
        }
        Format::Svg => diagram::write(inventory, devices.as_deref(), &mut out)?,
        Format::Html => html::write(inventory, devices.as_deref(), &mut out)?,
    }
    out.flush()?;
    Ok(())
}

// Preserve raw metadata in JSON, but don't let a service name control the terminal or SVG.
struct Visible<'a>(&'a str);

impl fmt::Display for Visible<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut start = 0;
        for (index, ch) in self.0.char_indices() {
            if ch.is_control()
                || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{fffe}' | '\u{ffff}')
            {
                out.write_str(&self.0[start..index])?;
                out.write_str("�")?;
                start = index + ch.len_utf8();
            }
        }
        out.write_str(&self.0[start..])
    }
}

struct LeaseDetails<'a>(&'a Lease);

impl fmt::Display for LeaseDetails<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let lease = self.0;
        out.write_str("DHCP lease")?;
        if let Some(hostname) = &lease.hostname {
            write!(out, " · hostname {}", Visible(hostname))?;
        }
        if let Some(mac) = &lease.mac {
            write!(out, " · MAC {mac}")?;
        }
        if let Some(expiry) = lease.expires_at_unix {
            write!(out, " · expiry {expiry} (Unix seconds)")
        } else {
            out.write_str(" · no expiry")
        }
    }
}

fn text(
    inventory: &Inventory,
    devices: Option<&[Device<'_>]>,
    mut out: impl Write,
) -> io::Result<()> {
    writeln!(out, "Local network inventory")?;
    writeln!(
        out,
        "Cache, leases, and advertisements do not verify reachability."
    )?;
    if let Some(discovery) = &inventory.active_discovery {
        writeln!(
            out,
            "Active discovery: {} ({} IPv4 targets; IPv6 multicast {})",
            Visible(&discovery.interface),
            discovery.ipv4_probes,
            if discovery.ipv6_multicast {
                "sent"
            } else {
                "not sent"
            }
        )?;
        for prefix in &discovery.skipped_ipv4_prefixes {
            writeln!(out, "  Skipped IPv4 address/prefix: {prefix}")?;
        }
        writeln!(out, "No reply does not mean an address is unused.")?;
    }
    writeln!(out, "\nInterfaces")?;
    if inventory.interfaces.is_empty() {
        writeln!(out, "  (none)")?;
    }
    for (name, interface) in &inventory.interfaces {
        write!(out, "  {} (index {})", Visible(name), interface.index)?;
        if let Some(mac) = &interface.mac {
            write!(out, " MAC {mac}")?;
        }
        if let Some(master) = &interface.master {
            write!(out, " master {}", Visible(master))?;
        }
        if let Some(kind) = &interface.kind {
            write!(out, " kind {}", Visible(kind))?;
        }
        if let Some(id) = interface.vlan_id {
            write!(out, " VLAN {id}")?;
        }
        writeln!(out)?;
    }

    if let Some(devices) = devices {
        writeln!(out, "\nDevice groups (by interface and MAC)")?;
        if devices.is_empty() {
            writeln!(out, "  (none)")?;
        }
        for device in devices {
            writeln!(out, "  [{}] {}", Visible(device.interface), device.identity)?;
            for host in &device.hosts {
                address_text(&mut out, inventory, host, "  ")?;
            }
        }
    } else {
        writeln!(out, "\nAddresses (by interface)")?;
        if inventory.hosts.is_empty() {
            writeln!(out, "  (none)")?;
        }
        for host in &inventory.hosts {
            address_text(&mut out, inventory, host, "")?;
        }
    }
    if !inventory.mdns_cache_requested {
        writeln!(out, "  mDNS not collected (enable with --mdns-cache)")?;
    }

    if let Some(scan) = &inventory.port_scan {
        writeln!(
            out,
            "\nTCP port scan: {} [{}] ({} TCP ports checked)",
            scan.result.ip,
            Visible(&scan.interface),
            scan.result.tested_tcp_ports,
        )?;
        if !scan.result.open_tcp_ports.is_empty() {
            writeln!(
                out,
                "  Open TCP ports     Possible service (by port number)"
            )?;
        }
        scan_ports(&mut out, &scan.result)?;
    }
    if let Some(batch) = &inventory.discovered_port_scans {
        writeln!(
            out,
            "\nTCP scans of discovered addresses on {} ({} targets)",
            Visible(&batch.interface),
            batch.targets.len()
        )?;
        if batch.targets.is_empty() {
            writeln!(out, "  No peer addresses observed.")?;
        } else {
            writeln!(out, "  Possible services are inferred from port numbers.")?;
        }
        for target in &batch.targets {
            match target {
                TargetScan::Scanned(result) => {
                    writeln!(
                        out,
                        "  {} ({} TCP ports checked)",
                        result.ip, result.tested_tcp_ports
                    )?;
                    scan_ports(&mut out, result)?;
                }
                TargetScan::Skipped { ip, reason } => {
                    writeln!(out, "  {ip} — skipped: {}", Visible(reason))?
                }
                TargetScan::Failed { ip, reason } => {
                    writeln!(out, "  {ip} — failed: {}", Visible(reason))?
                }
            }
        }
    }

    writeln!(out, "\nLocal socket bindings")?;
    if inventory.local_sockets.is_empty() {
        writeln!(out, "  (none)")?;
    }
    for socket in &inventory.local_sockets {
        writeln!(
            out,
            "  {}/{} {} {} bind={}",
            socket.transport,
            socket.port,
            socket.family,
            socket.state,
            Visible(&socket.bind_address)
        )?;
    }
    Ok(())
}

fn address_text(
    mut out: impl Write,
    inventory: &Inventory,
    host: &Host,
    indent: &str,
) -> io::Result<()> {
    let obs = &host.observations;
    writeln!(out, "{indent}  {}  [{}]", host.ip, Visible(&host.interface))?;
    if let Some(address) = &obs.configured_address {
        write!(
            out,
            "{indent}    Configured /{} scope {}",
            address.prefix_len,
            Visible(&address.scope)
        )?;
        if let Some(mac) = inventory
            .interfaces
            .get(&host.interface)
            .and_then(|link| link.mac.as_deref())
        {
            write!(out, " MAC {mac}")?;
        }
        writeln!(out)?;
    }
    if obs.icmp_echo_reply {
        writeln!(out, "{indent}    ICMP echo reply")?;
    }
    if obs.tcp_connect_succeeded {
        writeln!(out, "{indent}    TCP connection accepted")?;
    }
    for neighbor in &obs.neighbor_cache {
        write!(out, "{indent}    Neighbor cache: MAC {}", neighbor.mac)?;
        for state in &neighbor.states {
            write!(out, " {}", Visible(state))?;
        }
        writeln!(out)?;
    }
    for lease in &obs.dhcp_leases {
        writeln!(out, "{indent}    {}", LeaseDetails(lease))?;
    }
    for service in &obs.mdns_services {
        write!(
            out,
            "{indent}    mDNS advertised: {}",
            Visible(&service.service_type)
        )?;
        if let Some(port) = service.port {
            write!(out, " {}/{port}", service.transport)?;
        }
        writeln!(
            out,
            " {} ({})",
            Visible(&service.instance),
            Visible(&service.hostname)
        )?;
    }
    for fingerprint in &obs.fingerprints {
        if fingerprint.kind == "local_os" {
            writeln!(out, "{indent}    Local OS: {}", fingerprint.label)?;
        } else {
            writeln!(
                out,
                "{indent}    Device hint: {} ({})",
                fingerprint.label, fingerprint.evidence
            )?;
        }
    }
    Ok(())
}

fn scan_ports(out: &mut impl Write, result: &ScanResult) -> io::Result<()> {
    if result.open_tcp_ports.is_empty() {
        writeln!(out, "    No open TCP ports verified.")?;
    }
    for port in &result.open_tcp_ports {
        writeln!(out, "    tcp/{:<13} {}", port.port, port.possible_service)?;
    }
    Ok(())
}
