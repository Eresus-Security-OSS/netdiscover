#![cfg(target_os = "linux")]

use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    process::{Command, Output},
};

use serde_json::Value;

struct Fixture(PathBuf);

impl Fixture {
    fn new(label: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("netdiscover-cli-{}-{label}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }

    fn script(&self, name: &str, body: &str) {
        let path = self.0.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_netdiscover"))
            .env("PATH", &self.0)
            .args(args)
            .output()
            .unwrap()
    }

    fn success(&self, args: &[&str]) -> Vec<u8> {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn keeps_link_scope_and_distinguishes_advertisements_from_local_listeners() {
    let cmds = Fixture::new("inventory");
    cmds.script("ip", r#"
case "$*" in
  '-j -d address show') printf '%s\n' '[
    {"ifindex": 2, "ifname": "en0", "link_type": "ether", "address": "02:00:00:00:00:20", "addr_info": [
      {"local": "192.168.1.2", "prefixlen": 24, "scope": "global"},
      {"local": "fe80::2", "prefixlen": 64, "scope": "link"}]},
    {"ifindex": 3, "ifname": "vlan3", "master": "vrf0", "linkinfo": {"info_kind": "vlan", "info_data": {"id": 3}}}
  ]' ;;
  '-j neighbor show') printf '%s\n' '[
    {"dst": "fe80::42", "dev": "en0", "lladdr": "02:00:00:00:00:42", "state": ["STALE"]},
    {"dst": "fe80::42", "dev": "vlan3", "lladdr": "02:00:00:00:00:43", "state": ["REACHABLE"]},
    {"dst": "192.168.1.4", "dev": "en0", "state": ["INCOMPLETE"]},
    {"dst": "192.168.1.5", "dev": "en0", "lladdr": "02:00:00:00:00:45", "proxy": null},
    {"dst": "192.168.1.6", "dev": "en0", "lladdr": "02:00:00:00:00:46", "state": ["FAILED"]}
  ]' ;;
  *) exit 4 ;;
esac
"#);
    cmds.script(
        "ss",
        r#"
case "$*" in
  '-H -lntu -4') printf '%s\n' 'udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*' ;;
  '-H -lntu -6') printf '%s\n' 'tcp LISTEN 0 128 [fe80::2%en0]:8443 [::]:*' ;;
  *) exit 4 ;;
esac
"#,
    );
    cmds.script(
        "avahi-browse",
        r#"
printf '%s\n' \
  '+;en0;IPv4;unresolved;_ipp._tcp;local' \
  '=;en0;IPv6;Lab\032\060x\062\038\010\027;_ipp._tcp;local;print.local;fe80::42;631;"data=1;2"' \
  '=;en0;IPv6;Lab\032\060x\062\038\010\027;_ipp._tcp;local;print.local;fe80::42;631;"data=1;2"' \
  '=;vlan3;IPv4;Just\032Seen;_airplay._tcp;local;tv.local;192.168.2.20;7000;'
"#,
    );

    let json: Value = serde_json::from_slice(&cmds.success(&["--json", "--mdns-cache"])).unwrap();
    assert_eq!(json["interfaces"]["en0"]["mac"], "02:00:00:00:00:20");
    assert_eq!(json["interfaces"]["vlan3"]["master"], "vrf0");
    assert_eq!(json["interfaces"]["vlan3"]["vlan_id"], 3);
    let hosts = json["hosts"].as_array().unwrap();
    assert_eq!(hosts.len(), 5, "{hosts:?}");
    let host = |interface: &str, ip: &str| {
        hosts
            .iter()
            .find(|row| row["interface"] == interface && row["ip"] == ip)
            .unwrap()
    };
    let print = host("en0", "fe80::42");
    assert_eq!(print["neighbor_cache"][0]["mac"], "02:00:00:00:00:42");
    assert_eq!(print["neighbor_cache"][0]["states"][0], "STALE");
    assert_eq!(print["mdns_services"].as_array().unwrap().len(), 1);
    assert_eq!(print["mdns_services"][0]["port"], 631);
    assert_eq!(print["mdns_services"][0]["instance"], "Lab <x>&\n\x1b");
    assert_eq!(print["fingerprints"][0]["label"], "IPP print endpoint");
    assert_eq!(print["fingerprints"][0]["kind"], "device_hint");
    assert_eq!(
        host("vlan3", "fe80::42")["neighbor_cache"][0]["mac"],
        "02:00:00:00:00:43"
    );
    assert_eq!(
        host("vlan3", "fe80::42")["mdns_services"],
        serde_json::json!([])
    );
    assert_eq!(
        host("vlan3", "192.168.2.20")["configured_address"],
        Value::Null
    );
    assert_eq!(
        host("en0", "192.168.1.2")["fingerprints"][0]["label"],
        "Linux kernel"
    );
    assert_eq!(
        json["local_sockets"],
        serde_json::json!([
            {"family": "ipv4", "transport": "udp", "state": "unconnected", "bind_address": "0.0.0.0", "port": 5353},
            {"family": "ipv6", "transport": "tcp", "state": "listen", "bind_address": "fe80::2%en0", "port": 8443}
        ])
    );

    let svg = String::from_utf8(cmds.success(&["--svg", "--mdns-cache"])).unwrap();
    assert!(svg.starts_with("<svg ") && svg.ends_with("</svg>\n"));
    assert!(svg.contains("Lab &lt;x&gt;&amp;") && !svg.contains('\x1b'));
    assert!(svg.contains("tcp/8443") && svg.contains("tcp/631"));
    let mut branches = svg.split(r#"<g class="interface">"#).skip(1);
    let en0 = branches.next().unwrap();
    let vlan3 = branches.next().unwrap();
    assert!(en0.contains("<title>Interface en0") && en0.contains("<title>fe80::42 on en0"));
    assert!(vlan3.contains("<title>Interface vlan3") && vlan3.contains("<title>fe80::42 on vlan3"));
    assert!(en0.contains(r#"<path class="trace""#) && vlan3.contains(r#"<path class="trace""#));
    assert!(en0.contains("Advertised tcp/631") && !vlan3.contains("tcp/631"));
    assert!(svg.contains("Branches show observation scope, not physical links."));
    assert!(svg.find("Local socket bindings").unwrap() > svg.find("192.168.2.20").unwrap());

    cmds.script("avahi-browse", "exit 5");
    let text = String::from_utf8(cmds.success(&[])).unwrap();
    assert!(text.contains("mDNS not collected") && !text.contains("tcp/631"));
    let invalid = cmds.run(&["--json", "--svg"]);
    assert!(!invalid.status.success() && invalid.stdout.is_empty());
}

#[test]
fn discovers_arp_only_and_echo_hosts_but_does_not_probe_outside_the_lan() {
    let cmds = Fixture::new("discovery");
    cmds.script(
        "ip",
        r#"
case "$*" in
  '-j -d address show') printf '%s\n' '[
    {"ifindex":2, "ifname":"en0", "link_type":"ether", "flags":["UP","BROADCAST"], "addr_info":[
      {"local":"192.168.1.2","prefixlen":29,"scope":"global"},
      {"local":"192.168.1.3","prefixlen":29,"scope":"global"},
      {"local":"192.0.2.3","prefixlen":29,"scope":"global"},
      {"local":"10.0.0.3","prefixlen":16,"scope":"global"},
      {"local":"fe80::2","prefixlen":64,"scope":"link"}]},
    {"ifindex":3, "ifname":"tun0", "link_type":"none", "flags":["UP","NOARP"], "addr_info":[]},
    {"ifindex":4, "ifname":"en1", "link_type":"ether", "flags":["BROADCAST"], "addr_info":[]}
  ]' ;;
  '-j neighbor show')
    if [ -f "${0%/*}/probe-completed" ]; then
      printf '%s\n' '[
        {"dst":"192.168.1.4","dev":"en0","lladdr":"02:00:00:00:00:04","state":["REACHABLE"]},
        {"dst":"192.168.1.1","dev":"en0","lladdr":"02:00:00:00:00:01","state":["STALE"]},
        {"dst":"192.168.1.6","dev":"tun0","lladdr":"02:00:00:00:00:06","state":["STALE"]},
        {"dst":"203.0.113.10","dev":"en0","lladdr":"02:00:00:00:00:10","state":["STALE"]}
      ]'
    else
      printf '%s\n' '[]'
    fi ;;
  '-j -4 route get '*|'-j -6 route get '*) printf '%s\n' '[{"dev":"tun0"}]' ;;
  *) exit 4 ;;
esac
"#,
    );
    cmds.script("ss", "exit 0");
    cmds.script("ping", r#"
case "$*" in
  '-n -I en0 -4 -r -t 1 -C -c 1 -w 1 -W 0.6 -q 192.168.1.1') exit 0 ;;
  '-n -I en0 -4 -r -t 1 -C -c 1 -w 1 -W 0.6 -q 192.168.1.4')
    : > "${0%/*}/probe-completed"
    exit 1 ;;
  '-n -I en0 -4 -r -t 1 -C -c 1 -w 1 -W 0.6 -q 192.168.1.5'|'-n -I en0 -4 -r -t 1 -C -c 1 -w 1 -W 0.6 -q 192.168.1.6')
    exit 1 ;;
  '-n -I en0 -6 -v -L -t 1 -i 3 -w 2 ff02::1')
    printf '%s\n' \
      '64 bytes from fe80::30%en0: icmp_seq=1 ttl=64' \
      '64 bytes from fe80::31%en0: icmp_seq=1 ttl=64 (DUP!)' \
      '64 bytes from fe80::2%en0: icmp_seq=1 ttl=64 (DUP!)' \
      '64 bytes from fe80::33%other: icmp_seq=1 ttl=64 (DUP!)' \
      'From fe80::99%en0 icmp_seq=1 Destination unreachable' ;;
  *) printf 'unexpected probe: %s\n' "$*" >&2; exit 2 ;;
esac
"#);

    let json: Value =
        serde_json::from_slice(&cmds.success(&["--discover", "en0", "--json"])).unwrap();
    assert_eq!(json["active_discovery"]["ipv4_probes"], 4);
    assert_eq!(
        json["active_discovery"]["skipped_ipv4_prefixes"],
        serde_json::json!(["10.0.0.3/16", "192.0.2.3/29"])
    );
    let hosts = json["hosts"].as_array().unwrap();
    let host = |ip: &str| {
        hosts
            .iter()
            .find(|row| row["interface"] == "en0" && row["ip"] == ip)
    };
    assert_eq!(
        host("192.168.1.4").unwrap()["neighbor_cache"][0]["mac"],
        "02:00:00:00:00:04"
    );
    assert_eq!(host("192.168.1.4").unwrap()["icmp_echo_reply"], false);
    for ip in ["192.168.1.1", "fe80::30", "fe80::31"] {
        assert_eq!(host(ip).unwrap()["icmp_echo_reply"], true);
    }
    assert_eq!(host("fe80::2").unwrap()["icmp_echo_reply"], false);
    for ip in ["192.168.1.5", "fe80::33", "fe80::99"] {
        assert!(host(ip).is_none(), "reported unobserved address {ip}");
    }

    let svg = String::from_utf8(cmds.success(&["--discover", "en0", "--svg"])).unwrap();
    assert!(svg.contains("Active discovery: en0") && svg.contains("ICMP echo reply"));
    assert!(svg.contains(r#"<circle class="echo""#));
    assert!(svg.contains("No addresses observed on this interface."));
    let rejected = cmds.run(&["--discover", "tun0"]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("ARP-capable interface"));

    let leases = cmds.0.join("scan.leases");
    fs::write(&leases, "1770000000 02:00:00:00:00:05 192.168.1.5 lease-only *\n1770000000 02:00:00:00:00:04 192.168.1.4 observed *\n").unwrap();
    let args = [
        "--discover",
        "en0",
        "--scan-discovered-ports",
        "--dhcp-leases",
        "en0",
        leases.to_str().unwrap(),
        "--ports",
        "445,22,445",
    ];
    let batch: Value =
        serde_json::from_slice(&cmds.success(&[&args[..], &["--json"]].concat())).unwrap();
    assert_eq!(
        batch["discovered_port_scans"]["checked_tcp_ports"],
        serde_json::json!([22, 445])
    );
    let targets = batch["discovered_port_scans"]["targets"]
        .as_array()
        .unwrap();
    let ips: Vec<_> = targets
        .iter()
        .map(|target| target["ip"].as_str().unwrap())
        .collect();
    assert_eq!(
        ips,
        [
            "192.168.1.1",
            "192.168.1.4",
            "203.0.113.10",
            "fe80::30",
            "fe80::31"
        ]
    );
    assert!(targets.iter().all(|target| target["status"] == "skipped"));
    let merged_hosts = batch["hosts"].as_array().unwrap();
    assert!(merged_hosts.iter().any(|host| host["interface"] == "en0"
        && host["ip"] == "192.168.1.5"
        && host["dhcp_leases"][0]["hostname"] == "lease-only"));
    assert!(
        targets[2]["reason"]
            .as_str()
            .unwrap()
            .contains("private or link-local")
    );
    for format in [None, Some("--svg")] {
        let mut command = args.to_vec();
        command.extend(format);
        let output = String::from_utf8(cmds.success(&command)).unwrap();
        assert!(output.contains("TCP scans of discovered addresses"));
        assert!(output.contains("not directly connected"));
    }
    for (args, message) in [
        (&["--scan-discovered-ports"][..], "requires --discover"),
        (
            &["--ports", "445"][..],
            "requires --scan-ports or --scan-discovered-ports",
        ),
        (
            &[
                "--scan-discovered-ports",
                "--discover",
                "en0",
                "--scan-ports",
                "en0",
                "192.168.1.4",
            ][..],
            "mutually exclusive",
        ),
    ] {
        let rejected = cmds.run(args);
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains(message));
    }
}

#[test]
fn rejects_port_scan_targets_outside_the_selected_link() {
    let cmds = Fixture::new("scan-scope");
    cmds.script("ip", r#"
case "$*" in
  '-j -d address show')
    printf '%s\n' '[{"ifindex":2,"ifname":"en0","link_type":"ether","flags":["UP","BROADCAST"],"addr_info":[
      {"local":"10.0.0.2","prefixlen":24,"scope":"global"},
      {"local":"10.0.1.2","prefixlen":24,"scope":"global"},
      {"local":"fe80::2","prefixlen":64,"scope":"link"}
    ]}]' ;;
  '-j -4 route get 10.0.1.4 oif en0 ipproto tcp')
    printf '%s\n' '[{"dst":"10.0.1.4","dev":"en0","gateway":"10.0.0.1"}]' ;;
  '-j -6 route get fe80::5 oif en0 ipproto tcp')
    printf '%s\n' '[{"dst":"fe80::5","dev":"en1"}]' ;;
  *) exit 4 ;;
esac
"#);
    for (target, message) in [
        ("203.0.113.4", "must be a private or link-local IP"),
        ("10.0.1.4", "is not directly connected"),
        ("10.0.2.4", "is not directly connected"),
        ("10.0.0.255", "is not directly connected"),
        ("fe80::5", "is not directly connected"),
    ] {
        let output = cmds.run(&["--scan-ports", "en0", target, "--json"]);
        assert!(!output.status.success() && output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{target}: {stderr}");
    }
}

#[test]
fn rejects_invalid_tcp_port_selections_before_network_access() {
    let cmds = Fixture::new("scan-port-selection");
    for (list, expected) in [
        ("", "invalid TCP port"),
        ("22,,445", "invalid TCP port"),
        ("65536", "invalid TCP port"),
        ("0", "invalid TCP port"),
        ("445-139", "descending TCP port range"),
        ("1-65", "at most 64 distinct TCP ports"),
        ("extended,10000-10014", "at most 64 distinct TCP ports"),
    ] {
        let output = cmds.run(&[
            "--scan-ports",
            "en0",
            "192.168.1.4",
            "--ports",
            list,
            "--json",
        ]);
        assert!(!output.status.success() && output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{list:?}: {stderr}");
    }
}

#[test]
fn imports_dnsmasq_leases_without_probes_and_preserves_scope() {
    let cmds = Fixture::new("leases");
    cmds.script("ip", r#"
case "$*" in
  '-j -d address show') printf '%s\n' '[
    {"ifindex":2,"ifname":"en0","link_type":"ether"},
    {"ifindex":3,"ifname":"en1","link_type":"ether"}
  ]' ;;
  '-j neighbor show') printf '%s\n' '[{"dst":"192.168.1.20","dev":"en0","lladdr":"02:00:00:00:00:99","state":["STALE"]}]' ;;
  *) exit 4 ;;
esac
"#);
    cmds.script("ss", "exit 0");
    let first = cmds.0.join("first.leases");
    fs::write(&first, "\n1 AA:00:00:00:00:20 192.168.1.20 office&lab *\n0 02:00:00:00:00:21 192.168.1.21 * *\nduid 00:01\n1900000000 T42 fd00::30 workshop 00:01\nvendorclass fd00::30 00\nagent-info 192.168.1.20 00\n").unwrap();
    let second = cmds.0.join("second.leases");
    fs::write(
        &second,
        "1900000000 02:00:00:00:00:40 192.168.1.20 guest *\n",
    )
    .unwrap();
    let args = [
        "--dhcp-leases",
        "en0",
        first.to_str().unwrap(),
        "--dhcp-leases",
        "en1",
        second.to_str().unwrap(),
    ];
    let json: Value =
        serde_json::from_slice(&cmds.success(&[&args[..], &["--json"]].concat())).unwrap();
    assert!(json["active_discovery"].is_null() && json["port_scan"].is_null());
    let hosts = json["hosts"].as_array().unwrap();
    assert_eq!(hosts.len(), 4);
    let host = |interface: &str, ip: &str| {
        hosts
            .iter()
            .find(|host| host["interface"] == interface && host["ip"] == ip)
            .unwrap()
    };
    let office = host("en0", "192.168.1.20");
    assert_eq!(office["neighbor_cache"][0]["mac"], "02:00:00:00:00:99");
    assert_eq!(
        office["dhcp_leases"],
        serde_json::json!([{
            "mac": "aa:00:00:00:00:20", "hostname": "office&lab", "expires_at_unix": 1
        }])
    );
    assert_eq!(
        host("en1", "192.168.1.20")["dhcp_leases"][0]["hostname"],
        "guest"
    );
    assert_eq!(
        host("en0", "fd00::30")["dhcp_leases"],
        serde_json::json!([{
            "mac": null, "hostname": "workshop", "expires_at_unix": 1900000000
        }])
    );
    let unnamed = host("en0", "192.168.1.21");
    assert_eq!(unnamed["icmp_echo_reply"], false);
    assert_eq!(unnamed["tcp_connect_succeeded"], false);
    assert_eq!(
        unnamed["dhcp_leases"],
        serde_json::json!([{
            "mac": "02:00:00:00:00:21", "hostname": null, "expires_at_unix": null
        }])
    );

    let text = String::from_utf8(cmds.success(&args)).unwrap();
    assert!(text.contains("DHCP lease · hostname office&lab"));
    let svg = String::from_utf8(cmds.success(&[&args[..], &["--svg"]].concat())).unwrap();
    assert!(svg.contains("office&amp;lab") && svg.contains(">Lease MAC 02:00:00:00:00:21<"));

    let unknown = cmds.run(&["--dhcp-leases", "wrong0", first.to_str().unwrap()]);
    assert!(
        !unknown.status.success()
            && String::from_utf8_lossy(&unknown.stderr)
                .contains("no such interface for DHCP leases")
    );
    fs::write(
        &first,
        "\n1770000000 zz:00:00:00:00:20 192.168.1.20 office *\n",
    )
    .unwrap();
    let malformed = cmds.run(&args);
    assert!(!malformed.status.success() && malformed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("line 2: invalid Ethernet MAC"));
}

#[test]
fn groups_by_unambiguous_mac_within_each_interface() {
    let cmds = Fixture::new("devices");
    cmds.script(
        "ip",
        r#"
case "$*" in
  '-j -d address show') printf '%s\n' '[
    {"ifindex":2,"ifname":"en0","link_type":"ether","address":"02:00:00:00:00:01","addr_info":[
      {"local":"192.168.1.1","prefixlen":24,"scope":"global"},
      {"local":"fe80::1","prefixlen":64,"scope":"link"}]},
    {"ifindex":3,"ifname":"en1","link_type":"ether"}
  ]' ;;
  '-j neighbor show') printf '%s\n' '[
    {"dst":"192.168.1.20","dev":"en0","lladdr":"02:00:00:00:00:20","state":["STALE"]},
    {"dst":"fe80::20","dev":"en0","lladdr":"02:00:00:00:00:20","state":["REACHABLE"]},
    {"dst":"fe80::20","dev":"en1","lladdr":"02:00:00:00:00:20","state":["STALE"]},
    {"dst":"192.168.1.24","dev":"en0","lladdr":"02:00:00:00:00:20","state":["STALE"]}
  ]' ;;
  *) exit 4 ;;
esac
"#,
    );
    cmds.script("ss", "exit 0");
    let leases = cmds.0.join("devices.leases");
    fs::write(
        &leases,
        "0 02:00:00:00:00:20 192.168.1.21 lease-only *\n\
         0 02:00:00:00:00:40 192.168.1.24 conflicting *\n\
         0 1 fd00::30 same-name *\n\
         0 2 fd00::31 same-name *\n",
    )
    .unwrap();
    let args = ["--dhcp-leases", "en0", leases.to_str().unwrap()];
    let flat: Value =
        serde_json::from_slice(&cmds.success(&[&args[..], &["--json"]].concat())).unwrap();
    assert!(flat.get("devices").is_none());
    let mut grouped: Value = serde_json::from_slice(
        &cmds.success(&[&args[..], &["--group-devices", "--json"]].concat()),
    )
    .unwrap();
    let devices = grouped.as_object_mut().unwrap().remove("devices").unwrap();
    assert_eq!(grouped, flat, "grouping changed the underlying inventory");
    assert_eq!(
        devices,
        serde_json::json!([
            {"interface":"en0","mac_status":"known","mac":"02:00:00:00:00:01","addresses":["192.168.1.1","fe80::1"]},
            {"interface":"en0","mac_status":"known","mac":"02:00:00:00:00:20","addresses":["192.168.1.20","192.168.1.21","fe80::20"]},
            {"interface":"en0","mac_status":"missing","addresses":["fd00::30"]},
            {"interface":"en0","mac_status":"missing","addresses":["fd00::31"]},
            {"interface":"en0","mac_status":"conflicting","addresses":["192.168.1.24"]},
            {"interface":"en1","mac_status":"known","mac":"02:00:00:00:00:20","addresses":["fe80::20"]},
        ])
    );

    let text =
        String::from_utf8(cmds.success(&[&args[..], &["--group-devices"]].concat())).unwrap();
    assert!(text.contains("  [en0] MAC 02:00:00:00:00:20\n    192.168.1.20  [en0]\n"));
    assert!(text.contains("  [en0] Conflicting MAC evidence\n    192.168.1.24  [en0]\n"));
    let svg = String::from_utf8(cmds.success(&[&args[..], &["--group-devices", "--svg"]].concat()))
        .unwrap();
    let group = svg
        .split("<g class=\"device\">")
        .find(|section| section.contains("MAC 02:00:00:00:00:20 · 3 addresses"))
        .and_then(|section| section.split(r#"<g class="address-grid">"#).next())
        .unwrap();
    assert!(
        group.contains("192.168.1.20")
            && group.contains("192.168.1.21")
            && group.contains("fe80::20 on en0")
    );
    assert!(!group.contains("fe80::20 on en1") && !group.contains("192.168.1.24"));
    assert!(svg.contains(">Conflicting MAC evidence<"));
}

#[test]
fn compares_snapshots_offline_with_scoped_devices_and_exact_port_coverage() {
    let cmds = Fixture::new("snapshot-diff");
    let before = cmds.0.join("before.json");
    let after = cmds.0.join("after.json");
    let old = serde_json::json!({
        "interfaces": {"en0":{"mac":"02:00:00:00:00:01"}, "en1":{"mac":null}},
        "hosts":[
            {"interface":"en0","ip":"192.168.1.1","configured_address":{"prefix_len":24}},
            {"interface":"en0","ip":"192.168.1.3","neighbor_cache":[{"mac":"02:00:00:00:00:03"}]},
            {"interface":"en0","ip":"fe80::2","neighbor_cache":[{"mac":"02:00:00:00:00:02"}]},
            {"interface":"en1","ip":"fe80::2","neighbor_cache":[{"mac":"02:00:00:00:00:02"}]},
            {"interface":"en0","ip":"192.168.1.40"},
            {"interface":"en0","ip":"192.168.1.41"}
        ],
        "discovered_port_scans":{"interface":"en0","checked_tcp_ports":[22,80,443,445,631],"targets":[
            {"status":"scanned","ip":"192.168.1.40","open_tcp_ports":[{"port":22},{"port":443},{"port":631}]},
            {"status":"scanned","ip":"192.168.1.41","open_tcp_ports":[{"port":80}]}
        ]}
    });
    let new = serde_json::json!({
        "interfaces": old["interfaces"],
        "hosts":[
            {"interface":"en0","ip":"192.168.1.1","configured_address":{"prefix_len":24}},
            {"interface":"en0","ip":"192.168.1.2","dhcp_leases":[{"mac":"02:00:00:00:00:02"}]},
            {"interface":"en1","ip":"fe80::2","neighbor_cache":[{"mac":"02:00:00:00:00:02"}]},
            {"interface":"en1","ip":"192.168.2.7","neighbor_cache":[{"mac":"02:00:00:00:00:07"}]},
            {"interface":"en0","ip":"192.168.1.40"},
            {"interface":"en0","ip":"192.168.1.41","neighbor_cache":[{"mac":"02:00:00:00:00:04"}],
             "dhcp_leases":[{"mac":"02:00:00:00:00:05"}]}
        ],
        "discovered_port_scans":{"interface":"en0","checked_tcp_ports":[22,80,443,445],"targets":[
            {"status":"scanned","ip":"192.168.1.40","open_tcp_ports":[{"port":22},{"port":445}]},
            {"status":"failed","ip":"192.168.1.41","reason":"test failure"}
        ]}
    });
    fs::write(&before, old.to_string()).unwrap();
    fs::write(&after, new.to_string()).unwrap();
    let paths = ["--diff", before.to_str().unwrap(), after.to_str().unwrap()];
    let compare = || {
        serde_json::from_slice::<Value>(&cmds.success(&[&paths[..], &["--json"]].concat())).unwrap()
    };
    let diff = compare();
    assert_eq!(
        diff["addresses"],
        serde_json::json!({
            "newly_seen":[{"interface":"en0","ip":"192.168.1.2"},{"interface":"en1","ip":"192.168.2.7"}],
            "no_longer_seen":[{"interface":"en0","ip":"192.168.1.3"},{"interface":"en0","ip":"fe80::2"}]
        })
    );
    assert_eq!(
        diff["devices"],
        serde_json::json!({
            "newly_seen":[{"interface":"en1","mac":"02:00:00:00:00:07"}],
            "no_longer_seen":[{"interface":"en0","mac":"02:00:00:00:00:03"}]
        })
    );
    assert_eq!(
        diff["tcp_ports"],
        serde_json::json!([
            {"interface":"en0","ip":"192.168.1.40","port":443,"previous":"open","current":"checked_not_observed_open"},
            {"interface":"en0","ip":"192.168.1.40","port":445,"previous":"checked_not_observed_open","current":"open"},
            {"interface":"en0","ip":"192.168.1.40","port":631,"previous":"open","current":"not_checked"},
            {"interface":"en0","ip":"192.168.1.41","port":80,"previous":"open","current":"not_checked"}
        ])
    );

    let mut legacy = new;
    legacy
        .as_object_mut()
        .unwrap()
        .remove("discovered_port_scans");
    legacy["port_scan"] = serde_json::json!({
        "interface":"en0","ip":"192.168.1.40","tested_tcp_ports":4,"open_tcp_ports":[{"port":22},{"port":445}]
    });
    fs::write(&after, legacy.to_string()).unwrap();
    assert_eq!(compare()["tcp_ports"][0]["current"], "coverage_unknown");
    let text = String::from_utf8(cmds.success(&paths)).unwrap();
    assert!(text.contains("tcp/443: observed open → coverage unknown"));

    let same = cmds.success(&["--diff", paths[1], paths[1]]);
    assert_eq!(
        String::from_utf8(same).unwrap().trim(),
        "No changes in address, device, or open TCP port observations."
    );
    for format in ["--svg", "--html"] {
        let incompatible = cmds.run(&[&paths[..], &[format]].concat());
        assert!(!incompatible.status.success() && incompatible.stdout.is_empty());
    }
    fs::write(&after, "{\"not-a-snapshot\":true}").unwrap();
    let invalid = cmds.run(&paths);
    assert!(!invalid.status.success() && invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("after.json"));
}

#[test]
fn html_export_preserves_inventory_and_cannot_inject_markup() {
    let cmds = Fixture::new("html");
    cmds.script(
        "ip",
        r#"
case "$*" in
  '-j -d address show') printf '%s\n' '[{"ifindex":2,"ifname":"en0","link_type":"ether"}]' ;;
  '-j neighbor show') printf '%s\n' '[]' ;;
  *) exit 4 ;;
esac
"#,
    );
    cmds.script("ss", "exit 0");
    let leases = cmds.0.join("html.leases");
    let hostname = "</ScRiPt><script>window.untrusted=1</script>";
    fs::write(
        &leases,
        format!("0 02:00:00:00:00:42 192.168.1.42 {hostname} *\n"),
    )
    .unwrap();
    let args = [
        "--dhcp-leases",
        "en0",
        leases.to_str().unwrap(),
        "--group-devices",
    ];
    let html = String::from_utf8(cmds.success(&[&args[..], &["--html"]].concat())).unwrap();
    let payload = html
        .split_once(r#"<script type="application/json" id="inventory-data">"#)
        .unwrap()
        .1
        .split_once("</script>")
        .unwrap()
        .0;
    let embedded: Value = serde_json::from_str(payload).unwrap();
    let expected: Value =
        serde_json::from_slice(&cmds.success(&[&args[..], &["--json"]].concat())).unwrap();
    assert_eq!(embedded, expected);
    assert_eq!(embedded["hosts"][0]["dhcp_leases"][0]["hostname"], hostname);
    assert!(!html.contains(hostname) && !payload.contains('<'));

    for other in ["--json", "--svg"] {
        let invalid = cmds.run(&["--html", other]);
        assert!(!invalid.status.success() && invalid.stdout.is_empty());
        assert!(String::from_utf8_lossy(&invalid.stderr).contains("mutually exclusive"));
    }
}

#[test]
fn annotates_global_macs_offline_with_the_most_specific_vendor() {
    let cmds = Fixture::new("vendors");
    cmds.script("ip", r#"
case "$*" in
  '-j -d address show') printf '%s\n' '[
    {"ifindex":2,"ifname":"en0","link_type":"ether","address":"00:11:22:01:02:03","addr_info":[{"local":"192.168.1.2","prefixlen":24,"scope":"global"}]}
  ]' ;;
  '-j neighbor show') printf '%s\n' '[
    {"dst":"192.168.1.3","dev":"en0","lladdr":"00:11:22:37:8f:a0","state":["STALE"]},
    {"dst":"192.168.1.4","dev":"en0","lladdr":"02:11:22:01:02:03","state":["STALE"]},
    {"dst":"192.168.1.5","dev":"en0","lladdr":"01:11:22:01:02:03","state":["STALE"]},
    {"dst":"192.168.1.6","dev":"en0","lladdr":"00:33:44:01:02:03","state":["STALE"]}
  ]' ;;
  *) exit 4 ;;
esac
"#);
    cmds.script("ss", "exit 0");
    let leases = cmds.0.join("leases");
    fs::write(&leases, "0 00:11:22:3f:0f:00 192.168.1.7 office *\n").unwrap();
    let table = cmds.0.join("manuf");
    let name = "Most Specific </ScRiPt><script>window.untrusted=1</script>";
    fs::write(
        &table,
        format!("# prefix table\n\n00:11:22:37:80/36\tSpecific\t{name}\n00:11:22 Wide Wide Network, Inc.\n00:11:22:30/28\tMid\n02:11:22 Local\n01:11:22 Multicast\n"),
    ).unwrap();
    let args = [
        "--dhcp-leases",
        "en0",
        leases.to_str().unwrap(),
        "--mac-vendors",
        table.to_str().unwrap(),
    ];
    let snapshot = cmds.success(&[&args[..], &["--json"]].concat());
    let mut json: Value = serde_json::from_slice(&snapshot).unwrap();
    let hints = json
        .as_object_mut()
        .unwrap()
        .remove("mac_vendor_hints")
        .unwrap();
    assert_eq!(
        hints,
        serde_json::json!({
            "00:11:22:01:02:03": "Wide Network, Inc.",
            "00:11:22:37:8f:a0": name,
            "00:11:22:3f:0f:00": "Mid",
        })
    );
    let baseline = cmds.success(&[&args[..3], &["--json"]].concat());
    assert_eq!(json, serde_json::from_slice::<Value>(&baseline).unwrap());
    let old = cmds.0.join("old.json");
    let new = cmds.0.join("new.json");
    fs::write(&old, baseline).unwrap();
    fs::write(&new, snapshot).unwrap();
    let diff = cmds.success(&["--diff", old.to_str().unwrap(), new.to_str().unwrap()]);
    assert!(String::from_utf8(diff).unwrap().contains("No changes"));

    let text = String::from_utf8(cmds.success(&args)).unwrap();
    assert!(text.contains("00:11:22:37:8f:a0 · vendor hint: Most Specific"));
    assert!(text.contains("00:11:22:3f:0f:00 · vendor hint: Mid"));
    let svg = String::from_utf8(cmds.success(&[&args[..], &["--svg"]].concat())).unwrap();
    assert!(svg.contains("vendor hint: Most Specific &lt;/ScRiPt&gt;"));
    let html = String::from_utf8(cmds.success(&[&args[..], &["--html"]].concat())).unwrap();
    assert!(html.contains(r"Most Specific \u003c/ScRiPt>") && !html.contains(name));

    fs::write(&table, "# invalid prefix\n00:11:22/36 Invalid\n").unwrap();
    let invalid = cmds.run(&args);
    assert!(!invalid.status.success() && invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("line 2"));
}
