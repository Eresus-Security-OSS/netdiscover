use std::{fmt, io, net::IpAddr, thread};

use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct PortScan {
    pub interface: String,
    pub checked_tcp_ports: Vec<u16>,
    #[serde(flatten)]
    pub result: ScanResult,
}

#[derive(Serialize)]
pub(crate) struct ScanResult {
    pub ip: IpAddr,
    pub tested_tcp_ports: usize,
    pub open_tcp_ports: Vec<OpenPort>,
}

#[derive(Serialize)]
pub(crate) struct DiscoveredPortScans {
    pub interface: String,
    pub checked_tcp_ports: Vec<u16>,
    pub targets: Vec<TargetScan>,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum TargetScan {
    Scanned(ScanResult),
    Skipped { ip: IpAddr, reason: String },
    Failed { ip: IpAddr, reason: String },
}

pub(crate) fn scan_discovered<E: fmt::Display>(
    interface: &str,
    index: u32,
    candidates: &[IpAddr],
    ports: &[(u16, &'static str)],
    validate: impl Fn(IpAddr) -> Result<(), E> + Sync,
) -> DiscoveredPortScans {
    const MAX_WORKERS: usize = 16;
    let chunk_size = candidates.len().div_ceil(MAX_WORKERS).max(1);
    let mut targets = Vec::with_capacity(candidates.len());
    thread::scope(|scope| {
        let workers: Vec<_> = candidates
            .chunks(chunk_size)
            .map(|chunk| {
                let validate = &validate;
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|&ip| {
                            if let Err(error) = validate(ip) {
                                return TargetScan::Skipped {
                                    ip,
                                    reason: error.to_string(),
                                };
                            }
                            match scan(interface, index, ip, ports) {
                                Ok(result) => TargetScan::Scanned(result),
                                Err(error) => TargetScan::Failed {
                                    ip,
                                    reason: error.to_string(),
                                },
                            }
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for worker in workers {
            targets.extend(worker.join().expect("TCP scan worker panicked"));
        }
    });
    DiscoveredPortScans {
        interface: interface.to_owned(),
        checked_tcp_ports: ports.iter().map(|&(port, _)| port).collect(),
        targets,
    }
}

#[derive(Copy, Clone, Serialize)]
pub(crate) struct OpenPort {
    pub port: u16,
    pub possible_service: &'static str,
}

// These are port-number conventions, not protocol or product fingerprints.
pub(crate) const COMMON_TCP: &[(u16, &str)] = &[
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (25, "SMTP"),
    (53, "DNS"),
    (80, "HTTP"),
    (110, "POP3"),
    (139, "NetBIOS Session Service"),
    (143, "IMAP"),
    (443, "HTTPS"),
    (445, "SMB"),
    (554, "RTSP"),
    (587, "SMTP submission"),
    (631, "IPP"),
    (993, "IMAPS"),
    (995, "POP3S"),
    (1883, "MQTT"),
    (2049, "NFS"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (8000, "Alternate HTTP"),
    (8080, "Alternate HTTP"),
    (8443, "Alternate HTTPS"),
    (8883, "MQTT over TLS"),
    (9100, "Raw printing"),
];

const EXTENDED_TCP: &[(u16, &str)] = &[
    (88, "Kerberos"),
    (111, "rpcbind"),
    (135, "Microsoft RPC mapper"),
    (389, "LDAP"),
    (464, "Kerberos password change"),
    (465, "SMTP submission over TLS"),
    (548, "AFP"),
    (636, "LDAPS"),
    (873, "rsync"),
    (990, "Implicit FTPS"),
    (1080, "SOCKS proxy"),
    (1433, "Microsoft SQL Server"),
    (1521, "Oracle Net Listener"),
    (2375, "Docker API"),
    (2376, "Docker API over TLS"),
    (3128, "HTTP proxy"),
    (3260, "iSCSI"),
    (3268, "AD Global Catalog"),
    (3269, "AD Global Catalog (TLS)"),
    (5357, "Web Services for Devices"),
    (5985, "WinRM over HTTP"),
    (5986, "WinRM over HTTPS"),
    (6379, "Redis"),
];

pub(crate) fn select_ports(list: &str) -> Result<Vec<(u16, &'static str)>, String> {
    const MAX_PORTS: usize = 64;
    let mut selected = Vec::<(u16, &'static str)>::new();
    let mut insert = |port| -> Result<(), String> {
        if let Err(index) = selected.binary_search_by_key(&port, |entry| entry.0) {
            if selected.len() == MAX_PORTS {
                return Err(format!(
                    "--ports accepts at most {MAX_PORTS} distinct TCP ports"
                ));
            }
            let service = [COMMON_TCP, EXTENDED_TCP]
                .into_iter()
                .find_map(|preset| {
                    preset
                        .binary_search_by_key(&port, |entry| entry.0)
                        .ok()
                        .map(|index| preset[index].1)
                })
                .unwrap_or("Unknown");
            selected.insert(index, (port, service));
        }
        Ok(())
    };
    let number = |text: &str| {
        text.trim()
            .parse::<std::num::NonZeroU16>()
            .map(std::num::NonZeroU16::get)
            .map_err(|_| format!("invalid TCP port {text:?}; use 1–65535 or a named preset"))
    };
    for item in list.split(',').map(str::trim) {
        match item {
            "common" => {
                for &(port, _) in COMMON_TCP {
                    insert(port)?;
                }
            }
            "extended" => {
                for &(port, _) in COMMON_TCP.iter().chain(EXTENDED_TCP) {
                    insert(port)?;
                }
            }
            _ => {
                if let Some((start, end)) = item.split_once('-') {
                    let (start, end) = (number(start)?, number(end)?);
                    if start > end {
                        return Err(format!("descending TCP port range {item:?}"));
                    }
                    for port in start..=end {
                        insert(port)?;
                    }
                } else {
                    insert(number(item)?)?;
                }
            }
        }
    }
    Ok(selected)
}

#[cfg(target_os = "linux")]
pub(crate) fn scan(
    interface: &str,
    index: u32,
    ip: IpAddr,
    ports: &[(u16, &'static str)],
) -> io::Result<ScanResult> {
    use std::{
        net::{SocketAddr, SocketAddrV6},
        time::Duration,
    };

    use socket2::{Domain, Protocol, Socket, Type};

    let mut open_tcp_ports = Vec::new();
    for &(port, possible_service) in ports {
        let address = match ip {
            IpAddr::V6(addr) if addr.is_unicast_link_local() => {
                SocketAddrV6::new(addr, port, 0, index).into()
            }
            _ => SocketAddr::new(ip, port),
        };
        let socket = Socket::new(
            Domain::for_address(address),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        socket.bind_device(Some(interface.as_bytes()))?;
        match ip {
            IpAddr::V4(_) => socket.set_ttl_v4(1)?,
            IpAddr::V6(_) => socket.set_unicast_hops_v6(1)?,
        }
        match socket.connect_timeout(&address.into(), Duration::from_millis(300)) {
            Ok(()) => open_tcp_ports.push(OpenPort {
                port,
                possible_service,
            }),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::HostUnreachable
                        | io::ErrorKind::NetworkUnreachable
                        | io::ErrorKind::WouldBlock
                ) =>
            {
                ()
            }
            Err(error) => return Err(error),
        }
    }
    Ok(ScanResult {
        ip,
        tested_tcp_ports: ports.len(),
        open_tcp_ports,
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn scan(
    _: &str,
    _: u32,
    _: IpAddr,
    _: &[(u16, &'static str)],
) -> io::Result<ScanResult> {
    Err(io::Error::other("TCP port scan requires Linux"))
}
