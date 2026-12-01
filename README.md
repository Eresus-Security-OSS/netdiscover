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

Open `network.svg` in a browser. The branches group addresses by the interface where they were observed; they do not show physical links. Use `--json` instead of `--svg` for machine-readable output. Without either flag, the report is plain text. Add `--mdns-cache` to include services known to Avahi; browsing or resolution may send mDNS queries.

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
