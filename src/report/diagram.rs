use std::{
    collections::BTreeMap,
    fmt::{self, Write as _},
    io::{self, Write},
};

use crate::inventory::{Host, Interface, Inventory, Socket};
use crate::port_scan::{DiscoveredPortScans, PortScan, ScanResult, TargetScan};

use super::devices::{Device, MacEvidence};
use super::{LeaseDetails, MacDetails, VendorHints, Visible};

const WIDTH: usize = 1000;
const LEFT: usize = 36;
const RIGHT: usize = WIDTH - LEFT;
const COVER_HEIGHT: usize = 148;
const TOP: usize = COVER_HEIGHT + 28;
const CONTENT_X: usize = LEFT + 24;
const GRID_GAP: usize = 16;
const NODE_WIDTH: usize = (RIGHT - CONTENT_X - GRID_GAP) / 2;
const COLUMN_STEP: usize = NODE_WIDTH + GRID_GAP;
const NODE_HEIGHT: usize = 96;
const ROW_STEP: usize = NODE_HEIGHT + 12;
const INTERFACE_HEADER: usize = 62;
const DEVICE_HEADER: usize = 40;
const SECTION_GAP: usize = 22;
const SOCKET_ROW: usize = 42;
const SCAN_ROW: usize = 28;

const STYLE: &str = r#"  <style>
    .canvas { fill: #f4f7fa; }
    .cover { fill: #102c42; }
    text { fill: #162f44; font: 14px system-ui, sans-serif; }
    .heading { fill: #fff; font-size: 36px; font-weight: 700; letter-spacing: -0.7px; }
    .cover-note { fill: #d3e0e9; font-size: 13px; }
    .cover-count { fill: #fff; font-size: 14px; font-weight: 650; text-anchor: end; }
    .section { font-size: 20px; font-weight: 700; }
    .meta { fill: #475f73; font-size: 13px; }
    .end { text-anchor: end; }
    .mono { font: 13px ui-monospace, monospace; }
    .ip { font-size: 15px; font-weight: 700; }
    .port { font-weight: 650; }
    .panel { fill: #fff; stroke: #cbd7e2; }
    .device-band { fill: #e7eef6; }
    .trace { fill: none; stroke: #a0b4c7; }
    .interface-mark { fill: #2d658a; }
    .echo, .accepted { fill: #126451; }
    .conflict { fill: #8f441a; font-weight: 650; }
    .observed { fill: none; stroke: #56748c; stroke-width: 1.5; }
  </style>"#;

#[derive(Default)]
struct Branch<'a> {
    link: Option<&'a Interface>,
    hosts: Vec<(&'a Host, bool)>,
    devices: Vec<&'a Device<'a>>,
    address_count: usize,
}

impl Branch<'_> {
    fn height(&self) -> usize {
        if self.address_count == 0 {
            return INTERFACE_HEADER;
        }
        let rows = self.hosts.len().div_ceil(2) * ROW_STEP;
        let groups: usize = self
            .devices
            .iter()
            .map(|device| device_height(device))
            .sum();
        INTERFACE_HEADER + rows + groups + SECTION_GAP
    }
}

pub(super) fn write(
    inventory: &Inventory,
    devices: Option<&[Device<'_>]>,
    hints: &VendorHints<'_>,
    mut out: impl Write,
) -> io::Result<()> {
    let mut branches = BTreeMap::<&str, Branch<'_>>::new();
    for (name, link) in &inventory.interfaces {
        branches.entry(name).or_default().link = Some(link);
    }
    if let Some(devices) = devices {
        for device in devices {
            let branch = branches.entry(device.interface).or_default();
            branch.address_count += device.hosts.len();
            if let [host] = device.hosts.as_slice() {
                branch
                    .hosts
                    .push((host, matches!(device.identity, MacEvidence::Conflicting)));
            } else {
                branch.devices.push(device);
            }
        }
    } else {
        for host in &inventory.hosts {
            let branch = branches.entry(&host.interface).or_default();
            branch.address_count += 1;
            branch.hosts.push((host, false));
        }
    }

    let network_height = if branches.is_empty() {
        52
    } else {
        branches.values().map(Branch::height).sum()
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
        r#"  <title id="map-title">Local network inventory</title>
  <desc id="map-desc">LAN addresses organized by observing interface. Filled markers identify addresses that replied to ICMP echo or accepted a TCP connection. The diagram does not show physical links.</desc>"#
    )?;
    writeln!(out, "{STYLE}")?;
    writeln!(
        out,
        r#"  <rect class="canvas" width="{WIDTH}" height="{height}" aria-hidden="true"/>"#
    )?;
    writeln!(
        out,
        r#"  <rect class="cover" width="{WIDTH}" height="{COVER_HEIGHT}" aria-hidden="true"/>"#
    )?;
    label(
        &mut out,
        LEFT,
        56,
        "heading",
        format_args!("Local network inventory"),
    )?;
    let (count, units) = match devices {
        Some(devices) => (devices.len(), "device groups"),
        None => (inventory.hosts.len(), "addresses"),
    };
    label(
        &mut out,
        RIGHT,
        52,
        "cover-count",
        format_args!("{count} {units} · {} interfaces", branches.len()),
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
            91,
            "cover-note",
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
            91,
            "cover-note",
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
    label(
        &mut out,
        LEFT,
        120,
        "cover-note",
        format_args!(
            "Branches show observation scope, not physical links. Cache, DHCP and mDNS do not verify reachability."
        ),
    )?;
    label(
        &mut out,
        RIGHT,
        120,
        "cover-note end",
        format_args!("Filled dot = live reply"),
    )?;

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
    for empty in [false, true] {
        for (name, branch) in branches
            .iter()
            .filter(|(_, branch)| (branch.address_count == 0) == empty)
        {
            interface_branch(&mut out, top, name, branch, hints)?;
            top += branch.height();
        }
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
    hints: &VendorHints<'_>,
) -> io::Result<()> {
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
        if let Some(mac) = &link.mac
            && hints.contains_key(mac.as_str())
        {
            write!(out, "\n{}", Xml(MacDetails(mac, hints)))?;
        }
    }
    writeln!(out, "</title>")?;

    let rail = LEFT + 5;
    let title_y = top + 23;
    writeln!(
        out,
        r#"    <rect class="interface-mark" x="{LEFT}" y="{}" width="10" height="10" rx="2"/>"#,
        title_y - 10
    )?;
    label(
        out,
        CONTENT_X,
        title_y,
        "section",
        format_args!("{}", short(name, 30)),
    )?;
    let count = branch.address_count;
    if count == 0 {
        label(
            out,
            RIGHT,
            title_y,
            "meta end",
            format_args!("No addresses observed on this interface."),
        )?;
    } else {
        let noun = if count == 1 { "address" } else { "addresses" };
        label(
            out,
            RIGHT,
            title_y,
            "meta end",
            format_args!("{count} {noun}"),
        )?;
    }
    if let Some(link) = branch.link {
        write!(
            out,
            r#"    <text class="meta" x="{CONTENT_X}" y="{}">Interface #{}"#,
            top + 44,
            link.index
        )?;
        if let Some(vlan) = link.vlan_id {
            write!(out, " · VLAN {vlan}")?;
        }
        if let Some(mac) = &link.mac {
            write!(out, " · {mac}")?;
        }
        writeln!(out, "</text>")?;
    } else {
        label(
            out,
            CONTENT_X,
            top + 44,
            "meta",
            format_args!("Interface reported by an observation source"),
        )?;
    }

    if count != 0 {
        let mut y = top + INTERFACE_HEADER;
        let local_mac = branch.link.and_then(|link| link.mac.as_deref());
        let mut tail = title_y;
        for device in &branch.devices {
            tail = y + 14;
            branch_tick(out, rail, tail)?;
            device_node(out, y, device, local_mac, hints)?;
            y += device_height(device);
        }
        if !branch.hosts.is_empty() {
            writeln!(out, r#"    <g class="address-grid">"#)?;
            for (row, hosts) in branch.hosts.chunks(2).enumerate() {
                let row_y = y + row * ROW_STEP;
                tail = row_y + 24;
                branch_tick(out, rail, tail)?;
                for (column, (host, conflicting)) in hosts.iter().enumerate() {
                    address_node(
                        out,
                        CONTENT_X + column * COLUMN_STEP,
                        row_y,
                        host,
                        *conflicting,
                        local_mac,
                        hints,
                    )?;
                }
            }
            writeln!(out, "    </g>")?;
        }
        writeln!(
            out,
            r#"    <path class="trace" d="M{rail} {title_y}V{tail}"/>"#
        )?;
    }
    writeln!(out, "  </g>")
}

fn branch_tick(out: &mut impl Write, rail: usize, y: usize) -> io::Result<()> {
    writeln!(
        out,
        r#"    <path class="trace" d="M{rail} {y}H{CONTENT_X}"/>"#
    )
}

fn device_height(device: &Device<'_>) -> usize {
    DEVICE_HEADER + ROW_STEP * device.hosts.len().div_ceil(2)
}

fn device_node(
    out: &mut impl Write,
    y: usize,
    device: &Device<'_>,
    local_mac: Option<&str>,
    hints: &VendorHints<'_>,
) -> io::Result<()> {
    writeln!(out, r#"    <g class="device">"#)?;
    let width = RIGHT - CONTENT_X;
    let vendor = match device.identity {
        MacEvidence::Known { mac } => hints.get(mac).copied(),
        _ => None,
    };
    if let Some(vendor) = vendor {
        writeln!(
            out,
            "      <title>Vendor hint: {}</title>",
            Xml(Visible(vendor))
        )?;
    }
    writeln!(
        out,
        r#"      <rect class="device-band" x="{CONTENT_X}" y="{y}" width="{width}" height="30" rx="6"/>"#
    )?;
    label(
        out,
        CONTENT_X + 14,
        y + 20,
        "mono port",
        format_args!("{} · {} addresses", device.identity, device.hosts.len()),
    )?;
    for (index, host) in device.hosts.iter().enumerate() {
        let x = CONTENT_X + index % 2 * COLUMN_STEP;
        let row = y + DEVICE_HEADER + index / 2 * ROW_STEP;
        address_node(out, x, row, host, false, local_mac, hints)?;
    }
    writeln!(out, "    </g>")
}

fn address_node(
    out: &mut impl Write,
    x: usize,
    y: usize,
    host: &Host,
    conflicting: bool,
    local_mac: Option<&str>,
    hints: &VendorHints<'_>,
) -> io::Result<()> {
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
        if let Some(mac) = local_mac
            && hints.contains_key(mac)
        {
            write!(out, "\n{}", Xml(MacDetails(mac, hints)))?;
        }
    }
    if obs.icmp_echo_reply {
        write!(out, "\nICMP echo reply")?;
    }
    if obs.tcp_connect_succeeded {
        write!(out, "\nTCP connection accepted")?;
    }
    for neighbor in &obs.neighbor_cache {
        write!(
            out,
            "\nNeighbor cache: {}",
            Xml(MacDetails(&neighbor.mac, hints))
        )?;
        for state in &neighbor.states {
            write!(out, " {}", Xml(Visible(state)))?;
        }
    }
    for lease in &obs.dhcp_leases {
        write!(out, "\n{}", Xml(LeaseDetails(lease, hints)))?;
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
        r#"      <rect class="panel" x="{x}" y="{y}" width="{NODE_WIDTH}" height="{NODE_HEIGHT}" rx="12"/>"#
    )?;
    writeln!(
        out,
        r#"      <circle class="{}" cx="{}" cy="{}" r="4"/>"#,
        if obs.icmp_echo_reply {
            "echo"
        } else if obs.tcp_connect_succeeded {
            "accepted"
        } else {
            "observed"
        },
        x + 17,
        y + 20
    )?;
    label(out, x + 30, y + 25, "mono ip", format_args!("{}", host.ip))?;
    let left = x + 14;
    let right = x + NODE_WIDTH - 14;
    let hostname = obs
        .mdns_services
        .first()
        .map(|service| service.hostname.as_str())
        .or_else(|| lease.and_then(|lease| lease.hostname.as_deref()));
    if let Some(hostname) = hostname {
        label(
            out,
            left,
            y + 45,
            "meta",
            format_args!("{}", short(hostname, 28)),
        )?;
    } else if let Some(hint) = obs.fingerprints.first() {
        label(out, left, y + 45, "meta", format_args!("{}", hint.label))?;
    }
    if conflicting {
        label(
            out,
            left,
            y + 63,
            "meta conflict",
            format_args!("Conflicting MAC evidence"),
        )?;
    } else if let Some(neighbor) = obs.neighbor_cache.first() {
        let extra = if obs.neighbor_cache.len() > 1 {
            " + more"
        } else {
            ""
        };
        label(
            out,
            left,
            y + 63,
            "mono",
            format_args!("MAC {}{extra}", neighbor.mac),
        )?;
    } else if let Some(address) = &obs.configured_address {
        label(
            out,
            left,
            y + 63,
            "meta",
            format_args!("Configured /{}", address.prefix_len),
        )?;
    } else if let Some(mac) = lease.and_then(|lease| lease.mac.as_deref()) {
        label(out, left, y + 63, "mono", format_args!("Lease MAC {mac}"))?;
    } else {
        label(out, left, y + 63, "meta", format_args!("MAC not observed"))?;
    }
    if let Some((service, port)) = obs
        .mdns_services
        .iter()
        .find_map(|service| service.port.map(|port| (service, port)))
    {
        let extra = if obs.mdns_services.len() > 1 {
            " + more"
        } else {
            ""
        };
        label(
            out,
            right,
            y + 63,
            "meta end",
            format_args!("Advertised {}/{port}{extra}", service.transport),
        )?;
    }
    let mut evidence = [""; 6];
    let mut count = 0;
    for (present, source) in [
        (obs.icmp_echo_reply, "Echo reply"),
        (obs.tcp_connect_succeeded, "TCP open"),
        (obs.configured_address.is_some(), "Local"),
        (!obs.neighbor_cache.is_empty(), "ARP/NDP cache"),
        (!obs.dhcp_leases.is_empty(), "DHCP lease"),
        (!obs.mdns_services.is_empty(), "mDNS"),
    ] {
        if present {
            evidence[count] = source;
            count += 1;
        }
    }
    label(
        out,
        left,
        y + 82,
        "meta",
        format_args!("{}", Listed(&evidence[..count])),
    )?;
    writeln!(out, "    </g>")
}

fn scan_section(out: &mut impl Write, y: usize, scan: &PortScan) -> io::Result<()> {
    writeln!(out, r#"  <path class="trace" d="M{LEFT} {y}H{RIGHT}"/>"#)?;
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
    writeln!(out, r#"  <path class="trace" d="M{LEFT} {y}H{RIGHT}"/>"#)?;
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
    writeln!(out, r#"  <path class="trace" d="M{LEFT} {y}H{RIGHT}"/>"#)?;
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
