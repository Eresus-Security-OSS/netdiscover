use std::{
    collections::BTreeMap,
    fmt::{self, Write as _},
    io::{self, Write},
};

use crate::inventory::{Host, Interface, Inventory, Socket};
use crate::port_scan::{DiscoveredPortScans, PortScan, ScanResult, TargetScan};

use super::devices::Device;
use super::{LeaseDetails, Visible};

const WIDTH: usize = 1000;
const TOP: usize = 144;
const LEFT: usize = 28;
const SPINE: usize = 252;
const NODE_X: usize = 276;
const NODE_WIDTH: usize = 338;
const COLUMN_STEP: usize = 358;
const ROW_STEP: usize = 128;
const DEVICE_HEADER: usize = 36;
const SECTION_GAP: usize = 24;
const SOCKET_ROW: usize = 42;
const SCAN_ROW: usize = 28;

const STYLE: &str = r#"  <style>
    .canvas { fill: #eef3f8; }
    text { fill: #17283b; font: 14px system-ui, sans-serif; }
    .heading { font-size: 36px; font-weight: 700; letter-spacing: -0.8px; }
    .section { font-size: 19px; font-weight: 650; }
    .meta { fill: #465b71; font-size: 13px; }
    .mono { font: 13px ui-monospace, monospace; }
    .ip { font-size: 12px; font-weight: 700; }
    .port { font-weight: 650; }
    .panel { fill: #fff; stroke: #bdcad8; }
    .device-band { fill: #e2ebf4; stroke: #bdcad8; }
    .trace { fill: none; stroke: #718aa4; }
    .echo { fill: #186458; }
    .observed { fill: none; stroke: #465b71; }
  </style>"#;

#[derive(Default)]
struct Branch<'a> {
    link: Option<&'a Interface>,
    hosts: Vec<&'a Host>,
    devices: Vec<&'a Device<'a>>,
}

impl Branch<'_> {
    fn height(&self) -> usize {
        if self.devices.is_empty() {
            ROW_STEP * self.hosts.len().div_ceil(2).max(1)
        } else {
            self.devices
                .iter()
                .map(|device| device_height(device))
                .sum()
        }
    }
}

pub(super) fn write(
    inventory: &Inventory,
    devices: Option<&[Device<'_>]>,
    mut out: impl Write,
) -> io::Result<()> {
    let mut branches = BTreeMap::<&str, Branch<'_>>::new();
    for (name, link) in &inventory.interfaces {
        branches.entry(name).or_default().link = Some(link);
    }
    if let Some(devices) = devices {
        for device in devices {
            branches
                .entry(device.interface)
                .or_default()
                .devices
                .push(device);
        }
    } else {
        for host in &inventory.hosts {
            branches
                .entry(&host.interface)
                .or_default()
                .hosts
                .push(host);
        }
    }

    let network_height = if branches.is_empty() {
        52
    } else {
        branches
            .values()
            .map(|branch| branch.height() + SECTION_GAP)
            .sum()
    };
    let scan_top = TOP + network_height;
    let socket_top = scan_top
        + inventory
            .port_scan
            .as_ref()
            .map_or(0, |scan| 78 + SCAN_ROW * scan_rows(&scan.result));
    let socket_top = socket_top
        + inventory.discovered_port_scans.as_ref().map_or(0, |batch| {
            78 + SCAN_ROW
                * batch
                    .targets
                    .iter()
                    .map(batch_target_rows)
                    .sum::<usize>()
                    .max(1)
        });
    let height = socket_top + 86 + SOCKET_ROW * inventory.local_sockets.len().div_ceil(2).max(1);

    writeln!(
        out,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" viewBox="0 0 {WIDTH} {height}" role="img" aria-labelledby="map-title map-desc">"#
    )?;
    writeln!(
        out,
        r#"  <title id="map-title">Local network map</title>
  <desc id="map-desc">Address observations grouped by local interface, followed by any TCP scan results and local socket bindings. Branches show observation scope, not physical links.</desc>"#
    )?;
    writeln!(out, "{STYLE}")?;
    writeln!(
        out,
        r#"  <rect class="canvas" width="{WIDTH}" height="{height}" aria-hidden="true"/>"#
    )?;
    label(
        &mut out,
        LEFT,
        52,
        "heading",
        format_args!("Local network map"),
    )?;
    let (count, units) = match devices {
        Some(devices) => (devices.len(), "device groups"),
        None => (inventory.hosts.len(), "scoped addresses"),
    };
    label(
        &mut out,
        LEFT,
        78,
        "meta",
        format_args!(
            "{} interfaces / {count} {units} · Branches show observation scope, not physical links.",
            branches.len(),
        ),
    )?;
    if let Some(discovery) = &inventory.active_discovery {
        writeln!(out, "  <g>")?;
        if !discovery.skipped_ipv4_prefixes.is_empty() {
            write!(out, "    <title>Skipped IPv4 prefixes:")?;
            for prefix in &discovery.skipped_ipv4_prefixes {
                write!(out, " {}", Xml(prefix))?;
            }
            writeln!(out, "</title>")?;
        }
        label(
            &mut out,
            LEFT,
            100,
            "meta",
            format_args!(
                "Active discovery: {} · {} IPv4 targets · IPv6 multicast {} · {} IPv4 prefixes skipped · mDNS {}",
                Visible(&discovery.interface),
                discovery.ipv4_probes,
                if discovery.ipv6_multicast {
                    "sent"
                } else {
                    "not sent"
                },
                discovery.skipped_ipv4_prefixes.len(),
                if inventory.mdns_cache_requested {
                    "included"
                } else {
                    "not collected"
                }
            ),
        )?;
        writeln!(out, "  </g>")?;
    } else {
        label(
            &mut out,
            LEFT,
            100,
            "meta",
            format_args!(
                "{} · mDNS {}",
                if inventory.port_scan.is_some() {
                    "Host discovery off"
                } else {
                    "Passive snapshot"
                },
                if inventory.mdns_cache_requested {
                    "included"
                } else {
                    "not collected"
                }
            ),
        )?;
    }
    writeln!(out, r#"  <path class="trace" d="M{LEFT} 120H972"/>"#)?;

    let mut top = TOP;
    if branches.is_empty() {
        label(
            &mut out,
            LEFT,
            top + 18,
            "meta",
            format_args!("No interfaces or addresses observed."),
        )?;
    }
    for (name, branch) in branches {
        interface_branch(&mut out, top, name, &branch)?;
        top += branch.height() + SECTION_GAP;
    }
    if let Some(scan) = &inventory.port_scan {
        scan_section(&mut out, scan_top, scan)?;
    }
    if let Some(batch) = &inventory.discovered_port_scans {
        batch_scan_section(&mut out, scan_top, batch)?;
    }
    socket_section(&mut out, socket_top, inventory)?;
    writeln!(out, "</svg>")
}

fn interface_branch(
    out: &mut impl Write,
    top: usize,
    name: &str,
    branch: &Branch<'_>,
) -> io::Result<()> {
    let card_top = top + 18;
    let start = card_top + 30;
    writeln!(out, r#"  <g class="interface">"#)?;
    write!(out, "    <title>Interface {}", Xml(Visible(name)))?;
    if let Some(link) = branch.link {
        write!(out, " · index {}", link.index)?;
        if let Some(master) = &link.master {
            write!(out, " · master {}", Xml(Visible(master)))?;
        }
        if let Some(kind) = &link.kind {
            write!(out, " · kind {}", Xml(Visible(kind)))?;
        }
    }
    writeln!(out, "</title>")?;

    if let Some(last) = branch.devices.last() {
        let tail = top + branch.height() - device_height(last) + 16;
        writeln!(
            out,
            r#"    <path class="trace" d="M226 {start}H{SPINE}M{SPINE} {}V{}"/>"#,
            top + 16,
            tail.max(start)
        )?;
        let mut y = top;
        for device in &branch.devices {
            device_node(out, y, device)?;
            y += device_height(device);
        }
    } else if branch.hosts.is_empty() {
        label(
            out,
            NODE_X,
            start + 5,
            "meta",
            format_args!("No addresses observed on this interface."),
        )?;
    } else {
        let tail = top + 8 + ROW_STEP * ((branch.hosts.len() - 1) / 2);
        writeln!(
            out,
            r#"    <path class="trace" d="M226 {start}H{SPINE}M{SPINE} {}V{}"/>"#,
            top + 8,
            tail.max(start)
        )?;
        for (row, hosts) in branch.hosts.chunks(2).enumerate() {
            let y = top + row * ROW_STEP;
            let first = NODE_X + 18;
            let last = first + (hosts.len() - 1) * COLUMN_STEP;
            writeln!(
                out,
                r#"    <path class="trace" d="M{SPINE} {}H{last}M{first} {}v10"/>"#,
                y + 8,
                y + 8
            )?;
            if hosts.len() == 2 {
                writeln!(out, r#"    <path class="trace" d="M{last} {}v10"/>"#, y + 8)?;
            }
            address_row(out, y + 18, hosts)?;
        }
    }

    writeln!(
        out,
        r#"    <rect class="panel" x="{LEFT}" y="{card_top}" width="198" height="102" rx="12"/>"#
    )?;
    label(
        out,
        LEFT + 16,
        card_top + 22,
        "meta",
        format_args!("Interface"),
    )?;
    label(
        out,
        LEFT + 16,
        card_top + 46,
        "section",
        format_args!("{}", short(name, 14)),
    )?;
    if let Some(mac) = branch.link.and_then(|link| link.mac.as_deref()) {
        label(out, LEFT + 16, card_top + 67, "mono", format_args!("{mac}"))?;
    }
    let vlan = branch.link.and_then(|link| link.vlan_id);
    let count = if branch.devices.is_empty() {
        branch.hosts.len()
    } else {
        branch.devices.iter().map(|device| device.hosts.len()).sum()
    };
    let noun = if count == 1 { "address" } else { "addresses" };
    if let Some(id) = vlan {
        label(
            out,
            LEFT + 16,
            card_top + 87,
            "meta",
            format_args!("VLAN {id} · {count} {noun}"),
        )?;
    } else {
        label(
            out,
            LEFT + 16,
            card_top + 87,
            "meta",
            format_args!("{count} {noun}"),
        )?;
    }
    writeln!(out, "  </g>")
}

fn device_height(device: &Device<'_>) -> usize {
    DEVICE_HEADER + ROW_STEP * device.hosts.len().div_ceil(2)
}

fn device_node(out: &mut impl Write, y: usize, device: &Device<'_>) -> io::Result<()> {
    writeln!(out, r#"    <g class="device">"#)?;
    let height = device_height(device) - 12;
    let center = y + 16;
    writeln!(
        out,
        r#"      <path class="trace" d="M{SPINE} {center}H266"/>"#
    )?;
    writeln!(
        out,
        r#"      <rect class="device-band" x="266" y="{y}" width="716" height="{height}" rx="12"/>"#
    )?;
    let count = device.hosts.len();
    let noun = if count == 1 { "address" } else { "addresses" };
    label(
        out,
        NODE_X + 5,
        y + 23,
        "mono ip",
        format_args!("{} · {count} {noun}", device.identity),
    )?;
    for (row, hosts) in device.hosts.chunks(2).enumerate() {
        address_row(out, y + DEVICE_HEADER + row * ROW_STEP, hosts)?;
    }
    writeln!(out, "    </g>")
}

fn address_row(out: &mut impl Write, y: usize, hosts: &[&Host]) -> io::Result<()> {
    for (column, host) in hosts.iter().enumerate() {
        address_node(out, NODE_X + column * COLUMN_STEP, y, host)?;
    }
    Ok(())
}

fn address_node(out: &mut impl Write, x: usize, y: usize, host: &Host) -> io::Result<()> {
    let obs = &host.observations;
    let lease = obs.dhcp_leases.first();
    writeln!(out, r#"    <g class="address">"#)?;
    write!(
        out,
        "      <title>{} on {}",
        host.ip,
        Xml(Visible(&host.interface))
    )?;
    if let Some(address) = &obs.configured_address {
        write!(
            out,
            "\nConfigured /{} · scope {}",
            address.prefix_len,
            Xml(Visible(&address.scope))
        )?;
    }
    if obs.icmp_echo_reply {
        write!(out, "\nICMP echo reply")?;
    }
    if obs.tcp_connect_succeeded {
        write!(out, "\nTCP connection accepted")?;
    }
    for neighbor in &obs.neighbor_cache {
        write!(out, "\nNeighbor cache: MAC {}", neighbor.mac)?;
        for state in &neighbor.states {
            write!(out, " {}", Xml(Visible(state)))?;
        }
    }
    for lease in &obs.dhcp_leases {
        write!(out, "\n{}", Xml(LeaseDetails(lease)))?;
    }
    for service in &obs.mdns_services {
        write!(
            out,
            "\nmDNS advertised: {}",
            Xml(Visible(&service.service_type))
        )?;
        if let Some(port) = service.port {
            write!(out, " {}/{port}", service.transport)?;
        }
        write!(
            out,
            " · {} ({})",
            Xml(Visible(&service.instance)),
            Xml(Visible(&service.hostname))
        )?;
    }
    for hint in &obs.fingerprints {
        write!(out, "\n{} ({})", hint.label, hint.evidence)?;
    }
    writeln!(out, "</title>")?;

    writeln!(
        out,
        r#"      <rect class="panel" x="{x}" y="{y}" width="{NODE_WIDTH}" height="102" rx="12"/>"#
    )?;
    writeln!(
        out,
        r#"      <circle class="{}" cx="{}" cy="{}" r="4"/>"#,
        if obs.icmp_echo_reply {
            "echo"
        } else {
            "observed"
        },
        x + 17,
        y + 23
    )?;
    label(out, x + 30, y + 28, "mono ip", format_args!("{}", host.ip))?;
    let mut evidence = [""; 6];
    let mut count = 0;
    for (present, source) in [
        (obs.configured_address.is_some(), "Local"),
        (obs.icmp_echo_reply, "Echo reply"),
        (!obs.neighbor_cache.is_empty(), "ARP/NDP cache"),
        (!obs.mdns_services.is_empty(), "mDNS"),
        (obs.tcp_connect_succeeded, "TCP open"),
        (!obs.dhcp_leases.is_empty(), "DHCP lease"),
    ] {
        if present {
            evidence[count] = source;
            count += 1;
        }
    }
    label(
        out,
        x + 14,
        y + 50,
        "meta",
        format_args!("{}", Listed(&evidence[..count])),
    )?;
    if let Some(neighbor) = obs.neighbor_cache.first() {
        label(
            out,
            x + 14,
            y + 70,
            "mono",
            format_args!(
                "MAC {}{}",
                neighbor.mac,
                if obs.neighbor_cache.len() > 1 {
                    " + more"
                } else {
                    ""
                }
            ),
        )?;
    } else if let Some(address) = &obs.configured_address {
        label(
            out,
            x + 14,
            y + 70,
            "meta",
            format_args!("Configured /{}", address.prefix_len),
        )?;
    } else if let Some(service) = obs.mdns_services.first() {
        label(
            out,
            x + 14,
            y + 70,
            "mono",
            format_args!("{}", short(&service.hostname, 38)),
        )?;
    } else if let Some(mac) = lease.and_then(|lease| lease.mac.as_deref()) {
        label(out, x + 14, y + 70, "mono", format_args!("Lease MAC {mac}"))?;
    } else {
        label(
            out,
            x + 14,
            y + 70,
            "meta",
            format_args!("MAC not observed"),
        )?;
    }
    if let Some(service) = obs
        .mdns_services
        .iter()
        .find(|service| service.port.is_some())
    {
        let port = service.port.unwrap();
        let extra = if obs.mdns_services.len() > 1 {
            " + more"
        } else {
            ""
        };
        label(
            out,
            x + 14,
            y + 89,
            "meta",
            format_args!("Advertised {}/{port}{extra}", service.transport),
        )?;
    } else if let Some(hint) = obs.fingerprints.first() {
        label(out, x + 14, y + 89, "meta", format_args!("{}", hint.label))?;
    } else if let Some(hostname) = lease.and_then(|lease| lease.hostname.as_deref()) {
        label(
            out,
            x + 14,
            y + 89,
            "mono",
            format_args!("{}", short(hostname, 38)),
        )?;
    }
    writeln!(out, "    </g>")
}

fn scan_section(out: &mut impl Write, y: usize, scan: &PortScan) -> io::Result<()> {
    writeln!(out, r#"  <path class="trace" d="M{LEFT} {y}H972"/>"#)?;
    label(out, LEFT, y + 32, "section", format_args!("TCP port scan"))?;
    label(
        out,
        LEFT,
        y + 54,
        "meta",
        format_args!(
            "{} on {} · {} TCP ports checked · Possible services are inferred from port numbers",
            scan.result.ip,
            Visible(&scan.interface),
            scan.result.tested_tcp_ports
        ),
    )?;
    scan_ports(out, LEFT, y + 82, 484, &scan.result)
}

fn scan_rows(result: &ScanResult) -> usize {
    result.open_tcp_ports.len().div_ceil(2).max(1)
}

fn batch_target_rows(target: &TargetScan) -> usize {
    match target {
        TargetScan::Scanned(result) => scan_rows(result),
        _ => 1,
    }
}

fn batch_scan_section(
    out: &mut impl Write,
    y: usize,
    batch: &DiscoveredPortScans,
) -> io::Result<()> {
    writeln!(out, r#"  <path class="trace" d="M{LEFT} {y}H972"/>"#)?;
    label(
        out,
        LEFT,
        y + 32,
        "section",
        format_args!("TCP scans of discovered addresses"),
    )?;
    label(
        out,
        LEFT,
        y + 54,
        "meta",
        format_args!(
            "{} targets on {} · Possible services are inferred from port numbers",
            batch.targets.len(),
            Visible(&batch.interface),
        ),
    )?;
    let mut row = y + 82;
    const DETAIL: usize = 342;
    if batch.targets.is_empty() {
        label(
            out,
            LEFT,
            row,
            "meta",
            format_args!("No peer addresses observed."),
        )?;
    }
    for target in &batch.targets {
        match target {
            TargetScan::Scanned(result) => {
                label(out, LEFT, row, "mono", format_args!("{}", result.ip))?;
                scan_ports(out, DETAIL, row, 315, result)?;
            }
            TargetScan::Skipped { ip, reason } | TargetScan::Failed { ip, reason } => {
                let status = if matches!(target, TargetScan::Skipped { .. }) {
                    "Skipped"
                } else {
                    "Failed"
                };
                writeln!(
                    out,
                    "  <g><title>{status}: {}</title>",
                    Xml(Visible(reason))
                )?;
                label(out, LEFT, row, "mono", format_args!("{ip}"))?;
                label(
                    out,
                    DETAIL,
                    row,
                    "meta",
                    format_args!("{status}: {}", short(reason, 70)),
                )?;
                writeln!(out, "  </g>")?;
            }
        }
        row += SCAN_ROW * batch_target_rows(target);
    }
    Ok(())
}

fn scan_ports(
    out: &mut impl Write,
    x: usize,
    y: usize,
    column: usize,
    result: &ScanResult,
) -> io::Result<()> {
    if result.open_tcp_ports.is_empty() {
        return label(
            out,
            x,
            y,
            "meta",
            format_args!("No open TCP ports verified."),
        );
    }
    for (index, port) in result.open_tcp_ports.iter().enumerate() {
        let x = x + index % 2 * column;
        let row = y + index / 2 * SCAN_ROW;
        label(out, x, row, "mono port", format_args!("tcp/{}", port.port))?;
        label(
            out,
            x + 104,
            row,
            "",
            format_args!("{}", port.possible_service),
        )?;
    }
    Ok(())
}

fn socket_section(out: &mut impl Write, y: usize, inventory: &Inventory) -> io::Result<()> {
    writeln!(out, r#"  <path class="trace" d="M{LEFT} {y}H972"/>"#)?;
    label(
        out,
        LEFT,
        y + 32,
        "section",
        format_args!("Local socket bindings"),
    )?;
    label(
        out,
        LEFT,
        y + 54,
        "meta",
        format_args!(
            "On this machine only. Advertised remote ports are separate from scan results."
        ),
    )?;
    if inventory.local_sockets.is_empty() {
        label(
            out,
            LEFT,
            y + 84,
            "meta",
            format_args!("No local TCP listeners or UDP bindings recorded."),
        )?;
    }
    for (index, socket) in inventory.local_sockets.iter().enumerate() {
        socket_binding(
            out,
            LEFT + index % 2 * 484,
            y + 82 + index / 2 * SOCKET_ROW,
            socket,
        )?;
    }
    Ok(())
}

fn socket_binding(out: &mut impl Write, x: usize, y: usize, socket: &Socket) -> io::Result<()> {
    writeln!(
        out,
        "  <g><title>{}/{} · {} {} · bind {}</title>",
        socket.transport,
        socket.port,
        socket.family,
        socket.state,
        Xml(Visible(&socket.bind_address))
    )?;
    label(
        out,
        x,
        y,
        "mono port",
        format_args!("{}/{}", socket.transport, socket.port),
    )?;
    label(
        out,
        x + 104,
        y,
        "mono",
        format_args!("{}", short(&socket.bind_address, 44)),
    )?;
    label(
        out,
        x + 104,
        y + 16,
        "meta",
        format_args!("{} · {}", socket.family, socket.state),
    )?;
    writeln!(out, "  </g>")
}

fn label(
    out: &mut impl Write,
    x: usize,
    y: usize,
    class: &str,
    text: fmt::Arguments<'_>,
) -> io::Result<()> {
    writeln!(
        out,
        r#"    <text class="{class}" x="{x}" y="{y}">{}</text>"#,
        Xml(text)
    )
}

fn short(value: &str, limit: usize) -> impl fmt::Display {
    let end = value.char_indices().nth(limit).map(|(index, _)| index);
    Short(value, end)
}

struct Short<'a>(&'a str, Option<usize>);

impl fmt::Display for Short<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(end) = self.1 {
            write!(out, "{}…", Visible(&self.0[..end]))
        } else {
            write!(out, "{}", Visible(self.0))
        }
    }
}

struct Listed<'a>(&'a [&'a str]);

impl fmt::Display for Listed<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, item) in self.0.iter().enumerate() {
            if index != 0 {
                out.write_str(" · ")?;
            }
            out.write_str(item)?;
        }
        Ok(())
    }
}

struct Xml<T>(T);

impl<T: fmt::Display> fmt::Display for Xml<T> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Escape<'a, 'b>(&'a mut fmt::Formatter<'b>);
        impl fmt::Write for Escape<'_, '_> {
            fn write_str(&mut self, mut value: &str) -> fmt::Result {
                while let Some(index) = value.find(['&', '<', '>']) {
                    self.0.write_str(&value[..index])?;
                    self.0.write_str(match value.as_bytes()[index] {
                        b'&' => "&amp;",
                        b'<' => "&lt;",
                        _ => "&gt;",
                    })?;
                    value = &value[index + 1..];
                }
                self.0.write_str(value)
            }
        }
        write!(Escape(out), "{}", self.0)
    }
}
