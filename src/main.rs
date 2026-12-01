mod discovery;
mod inventory;
mod mac_vendors;
mod port_scan;
mod report;

use std::{env, error::Error, io, net::IpAddr, process::ExitCode};

use report::Format;

const HELP: &str = "\
Usage: netdiscover [--json | --svg | --html] [--group-devices] [--discover IFACE] [--mdns-cache]
                   [--scan-ports IFACE IP | --scan-discovered-ports]
                   [--ports LIST]
                   [--dhcp-leases IFACE FILE]...
                   [--mac-vendors FILE]
       netdiscover --diff OLD.json NEW.json [--json]

Snapshot local Linux interfaces, the ARP/NDP cache, and TCP/UDP socket bindings.
Requires ip and ss from iproute2. The default does not send probes.

  --json        Write structured inventory to stdout
  --svg         Write a standalone SVG inventory to stdout
  --html        Write an interactive, offline HTML network map to stdout
  --group-devices
                Group addresses by interface and MAC in the report.
  --discover IFACE
                Probe one up, ARP-capable interface using iputils ping.
                Sweep private or link-local IPv4 /22–/31 prefixes (up to
                1,024 targets) and listen for IPv6 all-nodes echo replies.
                Other IPv4 prefixes are skipped; no IPv6 range sweep.
  --scan-ports IFACE IP
                Check TCP ports on one directly connected private or
                link-local IP. Only scan devices you are authorized to check.
                Possible services are inferred from port numbers.
  --scan-discovered-ports
                With --discover IFACE, check TCP ports for all eligible
                peer IPs found on that interface. Scan only an authorized LAN.
  --ports LIST   Select up to 64 distinct TCP ports for either scan.
                Comma-separated numbers, inclusive ranges, or presets:
                common (27, default), extended (50, includes common).
                Example: --ports common,8443,27017,30000-30002
  --mdns-cache  Include resolved services via avahi-browse (Avahi daemon
                required). Browsing or resolution may issue mDNS queries.
  --dhcp-leases IFACE FILE
                Import dnsmasq leases for an interface. Repeat for more files.
                Imported leases do not trigger probes or prove reachability.
  --mac-vendors FILE
                Use a local Wireshark manuf table for MAC vendor hints.
  --diff OLD.json NEW.json
                Compare saved inventories offline. Output text or --json.
  -h, --help    Show this help
";

fn run() -> Result<(), Box<dyn Error>> {
    let mut format = Format::Text;
    let mut group_devices = false;
    let mut mdns = false;
    let mut discover = None;
    let mut scan = None;
    let mut scan_discovered = false;
    let mut ports = None;
    let mut leases = Vec::new();
    let mut vendors = None;
    let mut diff = None;
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let requested = match arg.to_str() {
            Some("--json") => Format::Json,
            Some("--svg") => Format::Svg,
            Some("--html") => Format::Html,
            Some("--group-devices") => {
                group_devices = true;
                continue;
            }
            Some("--discover") => {
                if discover.is_some() {
                    return Err("select one interface with --discover".into());
                }
                discover = Some(
                    args.next()
                        .and_then(|arg| arg.into_string().ok())
                        .filter(|name| !name.is_empty() && !name.starts_with("--"))
                        .ok_or("--discover requires an interface name")?,
                );
                continue;
            }
            Some("--scan-ports") => {
                if scan.is_some() {
                    return Err("select one target with --scan-ports IFACE IP".into());
                }
                let interface = args
                    .next()
                    .and_then(|arg| arg.into_string().ok())
                    .filter(|name| !name.is_empty() && !name.starts_with("--"))
                    .ok_or("--scan-ports requires an interface name and an IP address")?;
                let ip: IpAddr = args
                    .next()
                    .and_then(|arg| arg.to_str()?.parse().ok())
                    .ok_or("--scan-ports requires a numeric IP address after the interface")?;
                scan = Some((interface, ip));
                continue;
            }
            Some("--scan-discovered-ports") => {
                scan_discovered = true;
                continue;
            }
            Some("--ports") => {
                if ports.is_some() {
                    return Err("provide one comma-separated list to --ports".into());
                }
                let list = args
                    .next()
                    .and_then(|arg| arg.into_string().ok())
                    .filter(|list| !list.starts_with("--"))
                    .ok_or("--ports requires a comma-separated list")?;
                ports = Some(port_scan::select_ports(&list)?);
                continue;
            }
            Some("--mdns-cache") => {
                mdns = true;
                continue;
            }
            Some("--dhcp-leases") => {
                let interface = args
                    .next()
                    .and_then(|arg| arg.into_string().ok())
                    .filter(|name| !name.is_empty() && !name.starts_with("--"))
                    .ok_or("--dhcp-leases requires an interface name and a file")?;
                let path = args
                    .next()
                    .filter(|arg| !arg.is_empty() && !arg.to_string_lossy().starts_with("--"))
                    .ok_or("--dhcp-leases requires a file after the interface")?;
                leases.push((interface, std::path::PathBuf::from(path)));
                continue;
            }
            Some("--mac-vendors") => {
                if vendors.is_some() {
                    return Err("select one file with --mac-vendors".into());
                }
                let path = args
                    .next()
                    .filter(|arg| !arg.is_empty() && !arg.to_string_lossy().starts_with("--"))
                    .ok_or("--mac-vendors requires a Wireshark manuf file")?;
                vendors = Some(std::path::PathBuf::from(path));
                continue;
            }
            Some("--diff") => {
                if diff.is_some() {
                    return Err("provide one pair of snapshot files to --diff".into());
                }
                let [Some(old), Some(new)] = std::array::from_fn(|_| {
                    args.next()
                        .filter(|arg| !arg.is_empty() && !arg.to_string_lossy().starts_with("--"))
                }) else {
                    return Err("--diff requires an old and a new JSON snapshot".into());
                };
                diff = Some((std::path::PathBuf::from(old), std::path::PathBuf::from(new)));
                continue;
            }
            Some("-h" | "--help") => {
                print!("{HELP}");
                return Ok(());
            }
            _ => return Err(format!("unknown argument {arg:?}; see --help").into()),
        };
        if format != Format::Text && format != requested {
            return Err("--json, --svg, and --html are mutually exclusive".into());
        }
        format = requested;
    }

    if let Some((old, new)) = diff {
        if matches!(format, Format::Svg | Format::Html)
            || group_devices
            || mdns
            || discover.is_some()
            || scan.is_some()
            || scan_discovered
            || ports.is_some()
            || !leases.is_empty()
            || vendors.is_some()
        {
            return Err(
                "--diff cannot be combined with inventory options; only --json is supported".into(),
            );
        }
        return report::compare_snapshots(&old, &new, format == Format::Json, io::stdout().lock());
    }

    if scan_discovered && discover.is_none() {
        return Err("--scan-discovered-ports requires --discover IFACE".into());
    }
    if scan_discovered && scan.is_some() {
        return Err("--scan-discovered-ports and --scan-ports are mutually exclusive".into());
    }
    if ports.is_some() && scan.is_none() && !scan_discovered {
        return Err("--ports requires --scan-ports or --scan-discovered-ports".into());
    }

    let vendors = vendors
        .as_deref()
        .map(mac_vendors::VendorDb::read)
        .transpose()?;
    let inventory = inventory::collect(
        mdns,
        discover.as_deref(),
        scan.as_ref()
            .map(|(interface, ip)| (interface.as_str(), *ip)),
        scan_discovered,
        ports.as_deref().unwrap_or(port_scan::COMMON_TCP),
        &leases,
    )?;
    report::write(
        &inventory,
        format,
        group_devices,
        vendors.as_ref(),
        io::stdout().lock(),
    )?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("netdiscover: {error}");
            ExitCode::FAILURE
        }
    }
}
