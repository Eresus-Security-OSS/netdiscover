# netdiscover

A Linux CLI for discovering and inventorying devices on a local network. It reports IPv4 and IPv6 addresses, known MAC addresses, and the evidence behind each observation. It can check TCP ports on directly connected peers and export a standalone SVG network map.

## Requirements

- Linux, Rust, and Cargo to build from source.
- `ip` and `ss` from `iproute2` for the basic inventory.
- `ping` from `iputils` for active discovery. It must be allowed to send ICMP on your system.
- Optional: `avahi-browse` and a running Avahi daemon for mDNS service discovery.

## Quick start

```sh
# Show local interfaces, the ARP/NDP cache, and local TCP/UDP socket bindings.
cargo run --

# Find the name of your LAN interface, then replace wlan0 in the examples.
ip -br addr

# Actively discover addresses on that interface.
cargo run -- --discover wlan0

# Check common TCP ports on the eligible peers it finds and save a map.
cargo run -- --discover wlan0 --scan-discovered-ports --svg > network.svg
```

Open `network.svg` in a browser. Interface lanes group addresses by where they were observed, not by physical links. A filled dot marks an ICMP echo reply or accepted TCP connection; cache, DHCP, and mDNS evidence do not verify reachability. Use `--json` instead of `--svg` for machine-readable output. Without either flag, the report is plain text. Add `--mdns-cache` to include services known to Avahi; browsing or resolution may send mDNS queries.

## Explore an interactive map

```sh
cargo run -- --html --group-devices > network.html
```

Open `network.html` in a browser. Search by IP, MAC, or hostname, filter by interface or service, and expand entries to inspect address and port evidence. `--group-devices` is optional. The service filter distinguishes ports that accepted a TCP connection from services advertised over mDNS.

The file contains the snapshot and runs offline; opening it sends no probes. It contains local network details, so share it only with people who should see the inventory. Use `--svg` for a static map.

## Group addresses by device

```sh
cargo run -- --group-devices --svg > devices.svg
```

`--group-devices` puts addresses with the same reported MAC on the same interface into one group. It uses MAC evidence from local interfaces, the ARP/NDP cache, and imported DHCP leases. Addresses with no MAC or conflicting MACs each stay in their own group. A group is an inventory hint, not proof of physical device identity.

The flag works with text, SVG, HTML, and JSON without changing discovery or scans. JSON adds a `devices` list with an interface, MAC status (`known`, `missing`, or `conflicting`), a `mac` for known groups, and an `addresses` list. The original `hosts` entries retain the observations.

## Look up MAC vendors offline

Export a [Wireshark manufacturer table](https://www.wireshark.org/docs/man-pages/tshark.html) once, then use it as a local file. Netdiscover does not require TShark at runtime, download a table, or send queries for this lookup.

```sh
tshark -G manuf > mac-vendors.txt
cargo run -- --mac-vendors mac-vendors.txt --html > network.html
```

The longest matching prefix wins. Hints apply to observed or configured, globally administered unicast MACs; locally administered, multicast, and unlisted MACs get no hint. The name is the registered organization for the prefix, not proof of who made the device or what OS it runs.

Text labels hints next to the MAC, HTML also searches by vendor, and SVG includes hints in tooltips. JSON adds a `mac_vendor_hints` map keyed by MAC when matches exist. Vendor names are not considered changes by snapshot diff.

## Import DHCP leases

Copy the dnsmasq lease file from your router or DHCP server, then associate it with a local interface:

```sh
cargo run -- --dhcp-leases wlan0 ./dnsmasq.leases --json > inventory.json
```

Repeat `--dhcp-leases IFACE FILE` for other files or interfaces. The importer accepts dnsmasq’s five-column DHCPv4 and DHCPv6 lease rows. Use a file with Unix expiration timestamps (`0` means no expiry); lease-duration files from dnsmasq builds without a real-time clock are not supported. DHCPv6 rows can supply a hostname but do not contain an Ethernet MAC.

Imported rows appear as `dhcp_leases` on matching interface/IP entries in JSON. Text and SVG label them as DHCP evidence. Old entries are retained, and a lease alone does not verify reachability or trigger a bulk port scan.

## Choose which TCP ports to check

Only scan devices you are authorized to check. Use `--scan-ports IFACE IP` for one numeric IP, or `--discover IFACE --scan-discovered-ports` for eligible peers on that interface. The two scan modes cannot be combined.

```sh
# One peer: check only legacy NetBIOS sessions and SMB.
cargo run -- --scan-ports wlan0 192.168.1.42 --ports 139,445

# Discovered peers: use the extended preset and add an inclusive range.
cargo run -- --discover wlan0 --scan-discovered-ports \
  --ports extended,8000-8010 --json > inventory.json
```

`--ports` accepts a comma-separated mix of numbers, inclusive ranges, and presets, up to 64 distinct TCP ports. `common` is the 27-port default and includes TCP 139 and 445. `extended` includes all 50 preset ports, adding services such as Kerberos, LDAP, WinRM, and Redis. It replaces the old `--extended-ports` flag.

A successful TCP connection verifies that the port accepted a connection at scan time. Service labels are guesses based on port numbers: TCP 445 suggests SMB but does not distinguish Samba from Windows. A port that is not reported open may be closed, filtered, or unresponsive. Remote UDP ports are not scanned.

## Compare saved snapshots

Save two JSON inventories with the same discovery settings and, if scanning ports, the same port selection. Compare them offline:

```sh
cargo run -- --diff before.json after.json
cargo run -- --diff before.json after.json --json
```

The comparison tracks addresses by interface and IP, and device groups by interface and unambiguous MAC. You do not need `--group-devices` in the saved snapshots. “No longer seen” means absent from the newer inventory, not necessarily disconnected.

TCP results show the previous and current observation for ports reported open in exactly one snapshot. A port can be `open`, `checked_not_observed_open`, `not_checked`, or `coverage_unknown`. Older snapshots without `checked_tcp_ports` cannot establish that an unreported port was checked. A failed or skipped scan is not evidence that a port closed. The comparison does not include advertised services or local socket bindings.

## Discovery scope

- The default snapshot sends no probes. Cache entries and mDNS advertisements can be stale; they are not proof of current reachability.
- `--discover` probes private or link-local IPv4 `/22`–`/31` prefixes on the selected interface, up to 1,024 targets. ARP can reveal devices that ignore ICMP echo. IPv6 discovery listens for link-local all-nodes multicast echo replies rather than enumerating an IPv6 range.
- TCP scans are restricted to directly connected private or link-local peer addresses. Bulk scans exclude the local machine’s addresses and report selected-interface peers that were skipped or could not be scanned.
- mDNS can provide device hints, such as an advertised print endpoint. The tool does not identify remote operating systems, and no discovery method here guarantees finding every address.

## Tests

```sh
cargo test --test cli
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
