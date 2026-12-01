(() => {
  'use strict';

  const data = JSON.parse(document.getElementById('inventory-data').textContent);
  const byId = id => document.getElementById(id);
  const key = (iface, ip) => `${iface}\0${ip}`;
  const readable = value => String(value).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/gu, '\ufffd');
  const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
  const vendors = data.mac_vendor_hints ?? {};
  const vendorHint = mac => mac && Object.hasOwn(vendors, mac) ? `vendor hint: ${vendors[mac]}` : null;
  const macDetails = mac => [`MAC ${mac}`, vendorHint(mac)].filter(Boolean).join(' · ');

  function node(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = readable(text);
    return el;
  }

  const checks = new Map();
  if (data.port_scan) {
    const scan = data.port_scan;
    checks.set(key(scan.interface, scan.ip), { iface: scan.interface, target: scan, ports: scan.checked_tcp_ports, status: 'scanned' });
  }
  if (data.discovered_port_scans) {
    const scans = data.discovered_port_scans;
    for (const target of scans.targets) {
      checks.set(key(scans.interface, target.ip), { iface: scans.interface, target, ports: scans.checked_tcp_ports, status: target.status });
    }
  }

  const interfaceFilter = byId('interface');
  const serviceFilter = byId('service');
  const search = byId('search');
  if (Object.keys(vendors).length) search.placeholder = 'IP, MAC, name, or vendor';
  const reset = byId('reset');
  const choices = new Map();
  const hosts = new Map();
  for (const host of data.hosts) {
    const id = key(host.interface, host.ip);
    const link = Object.hasOwn(data.interfaces, host.interface) ? data.interfaces[host.interface] : null;
    const check = checks.get(id);
    const leases = host.dhcp_leases ?? [];
    const macs = [...new Set([
      ...(host.configured_address && link?.mac ? [link.mac] : []),
      ...host.neighbor_cache.map(neighbor => neighbor.mac),
      ...leases.flatMap(lease => lease.mac ? [lease.mac] : []),
    ])];
    const names = [
      ...host.mdns_services.flatMap(service => [service.hostname, service.instance]),
      ...leases.flatMap(lease => lease.hostname ? [lease.hostname] : []),
    ].filter(Boolean);
    const services = new Set();
    for (const service of host.mdns_services) {
      const id = `mdns:${service.service_type}`;
      choices.set(id, `mDNS advertised · ${service.service_type}`);
      services.add(id);
    }
    for (const port of check?.target.open_tcp_ports ?? []) {
      const id = `tcp:${port.port}`;
      choices.set(id, `Checked open · TCP ${port.port} (${port.possible_service})`);
      services.add(id);
    }
    const vendorNames = macs.flatMap(mac => Object.hasOwn(vendors, mac) ? [vendors[mac]] : []);
    const searchable = [host.ip, host.interface, ...macs, ...names, ...vendorNames].map(value => readable(value).toLowerCase());
    hosts.set(id, { host, check, leases, macs, names, services, searchable, localMac: host.configured_address ? link?.mac : null });
  }

  function checkEvidence(check) {
    const list = node('ul', 'evidence');
    if (check.status !== 'scanned') {
      list.append(node('li', 'warning', `Scan ${check.status}: ${check.target.reason}`));
      return list;
    }
    const coverage = check.ports ? ` (${check.ports.join(', ')})` : '';
    list.append(node('li', '', `${count(check.target.tested_tcp_ports, 'TCP port')} checked${coverage}.`));
    if (!check.target.open_tcp_ports.length) {
      list.append(node('li', '', 'No open TCP ports verified.'));
    }
    for (const port of check.target.open_tcp_ports) {
      list.append(node('li', '', `TCP ${port.port} accepted a connection · possible ${port.possible_service} (by port number)`));
    }
    return list;
  }

  function addressDetails(entry) {
    const { host, check, leases, localMac } = entry;
    const detail = node('div', 'address-detail');
    const heading = node('h4');
    heading.append(node('code', '', host.ip));
    detail.append(heading);
    const evidence = node('ul', 'evidence');
    const add = text => evidence.append(node('li', '', text));
    if (host.configured_address) {
      const address = host.configured_address;
      add(`Configured locally /${address.prefix_len} · scope ${address.scope}${localMac ? ` · ${macDetails(localMac)}` : ''}`);
    }
    if (host.icmp_echo_reply) add('ICMP echo reply');
    if (host.tcp_connect_succeeded) add('TCP connection accepted');
    for (const neighbor of host.neighbor_cache) {
      add(`ARP/NDP cache · ${macDetails(neighbor.mac)}${neighbor.states.length ? ` · ${neighbor.states.join(', ')}` : ''}`);
    }
    for (const lease of leases) {
      const expiry = lease.expires_at_unix === null ? 'no expiry' : `expires at Unix time ${lease.expires_at_unix}`;
      add(['DHCP lease', lease.hostname, lease.mac && macDetails(lease.mac), expiry].filter(Boolean).join(' · '));
    }
    for (const service of host.mdns_services) {
      const port = service.port === null ? '' : ` · ${service.transport}/${service.port}`;
      add(`mDNS advertised · ${service.instance} (${service.hostname}) · ${service.service_type}${port}`);
    }
    for (const hint of host.fingerprints) {
      add(`${hint.kind === 'local_os' ? 'Local OS' : 'Device hint'}: ${hint.label} · ${hint.evidence}`);
    }
    if (evidence.childElementCount) detail.append(evidence);
    if (check) detail.append(node('h4', '', 'TCP port check'), checkEvidence(check));
    return detail;
  }

  function buildEntry(members, group) {
    const row = node('details', 'entry');
    const summary = node('summary');
    const main = node('span', 'summary-main');
    const first = members[0];
    const name = members.find(member => member.names.length)?.names[0];
    const title = node('span', 'summary-title');
    title.append(name ? document.createTextNode(readable(name)) : node('code', '', first.host.ip));
    const state = members.some(({host}) => host.icmp_echo_reply || host.tcp_connect_succeeded)
      ? ['live', 'Replied']
      : members.some(({host}) => host.configured_address) ? ['local', 'Local'] : ['indirect', 'Indirect'];
    const badge = node('span', `badge ${state[0]}`);
    const marker = node('span', `dot ${state[0]}`);
    marker.setAttribute('aria-hidden', 'true');
    badge.append(marker, state[1]);
    main.append(title, badge);
    const conflict = group?.mac_status === 'conflicting' || (!group && first.macs.length > 1);
    const identity = group?.mac ?? (!group && first.macs.length === 1 ? first.macs[0] : null);
    const secondary = [name && first.host.ip, members.length > 1 && count(members.length, 'address', 'addresses'), identity, vendorHint(identity)].filter(Boolean);
    if (conflict) secondary.push('Conflicting MAC evidence');
    if (secondary.length) main.append(node('span', `summary-secondary${conflict ? ' warning' : ''}`, secondary.join(' · ')));
    summary.append(main);
    row.append(summary);
    const expand = () => {
      if (!row.open) return;
      const body = node('div', 'entry-body');
      for (const member of members) body.append(addressDetails(member));
      row.append(body);
      row.removeEventListener('toggle', expand);
    };
    row.addEventListener('toggle', expand);
    return { members, row };
  }

  const scoped = new Map(Object.keys(data.interfaces).map(name => [name, []]));
  function addRow(iface, row) {
    if (!scoped.has(iface)) scoped.set(iface, []);
    scoped.get(iface).push(row);
  }
  const grouped = Array.isArray(data.devices);
  if (grouped) {
    for (const group of data.devices) {
      const members = group.addresses.map(ip => hosts.get(key(group.interface, ip)));
      addRow(group.interface, buildEntry(members, group));
    }
  } else {
    for (const entry of hosts.values()) addRow(entry.host.interface, buildEntry([entry], null));
  }

  function option(select, value, description) {
    const el = node('option', '', description);
    el.value = value;
    select.append(el);
  }

  const lanes = [];
  const map = byId('lanes');
  for (const [iface, rows] of scoped) {
    option(interfaceFilter, iface, iface);
    const section = node('section', 'lane');
    const laneHeading = node('h3', '', iface);
    const meta = node('p', 'lane-meta');
    const content = node('div', 'lane-body');
    const link = Object.hasOwn(data.interfaces, iface) ? data.interfaces[iface] : null;
    const metadata = link
      ? [`Interface #${link.index}`, link.kind, link.vlan_id !== null && `VLAN ${link.vlan_id}`, link.master && `master ${link.master}`, link.mac, vendorHint(link.mac)].filter(Boolean).join(' · ')
      : 'Interface reported by an observation source';
    for (const item of rows) content.append(item.row);
    if (!rows.length) content.append(node('p', 'notice', 'No addresses observed on this interface.'));
    section.append(laneHeading, meta, content);
    map.append(section);
    lanes.push({ iface, rows, section, meta, metadata });
  }
  for (const [id, label] of [...choices].sort((a, b) => a[1].localeCompare(b[1]))) option(serviceFilter, id, label);

  const update = () => {
    const iface = interfaceFilter.value;
    const service = serviceFilter.value;
    const terms = search.value.trim().toLowerCase().split(/\s+/u).filter(Boolean);
    let seen = 0;
    let visibleLanes = 0;
    for (const lane of lanes) {
      let subset = 0;
      const inScope = !iface || lane.iface === iface;
      for (const entry of lane.rows) {
        const matches = inScope ? entry.members.filter(member => (!service || member.services.has(service)) && terms.every(term => member.searchable.some(field => field.includes(term)))).length : 0;
        entry.row.hidden = matches === 0;
        subset += matches;
      }
      lane.section.hidden = !subset && !(inScope && iface && !lane.rows.length && !service && !terms.length);
      if (!lane.section.hidden) {
        visibleLanes += 1;
        lane.meta.textContent = `${readable(lane.metadata)} · ${count(subset, 'matching address', 'matching addresses')}`;
      }
      seen += subset;
    }
    byId('result-count').textContent = `${seen} of ${hosts.size} addresses`;
    const empty = byId('empty');
    empty.hidden = visibleLanes > 0;
    empty.textContent = !hosts.size && !iface ? 'No addresses were recorded. Try another snapshot with discovery enabled.' : 'No matching addresses. Change the filters or clear them to show the snapshot.';
    reset.disabled = !iface && !service && !terms.length;
  };
  byId('filters').addEventListener('submit', event => event.preventDefault());
  for (const el of [search, interfaceFilter, serviceFilter]) {
    el.addEventListener(el === search ? 'input' : 'change', update);
    el.disabled = el === serviceFilter && !choices.size;
  }
  reset.addEventListener('click', () => {
    search.value = interfaceFilter.value = serviceFilter.value = '';
    search.focus();
    update();
  });

  for (const [id, check] of checks) {
    if (hosts.has(id)) continue;
    const row = node('div', 'check');
    row.append(node('h3', '', `${check.target.ip} · ${check.iface}`), checkEvidence(check));
    byId('other-check-list').append(row);
    byId('other-checks').hidden = false;
  }
  const bindings = byId('binding-list');
  for (const socket of data.local_sockets) {
    const row = node('tr');
    row.append(...[`${socket.transport}/${socket.port}`, socket.bind_address, socket.family, socket.state].map(value => node('td', '', value)));
    bindings.append(row);
  }
  byId('binding-count').textContent = count(data.local_sockets.length, 'binding');
  byId('local-bindings').hidden = data.local_sockets.length === 0;
  const discovery = data.active_discovery;
  const scope = discovery?.skipped_ipv4_prefixes.length
    ? ` · ${count(discovery.skipped_ipv4_prefixes.length, 'IPv4 prefix', 'IPv4 prefixes')} skipped` : '';
  const mode = discovery
    ? `Active discovery on ${discovery.interface} · ${count(discovery.ipv4_probes, 'IPv4 probe')}${discovery.ipv6_multicast ? ' · IPv6 multicast sent' : ''}${scope}`
    : 'No active host discovery';
  byId('snapshot-mode').textContent = readable(`${mode} · mDNS ${data.mdns_cache_requested ? 'collected' : 'not collected'}`);
  const groups = grouped ? ` · ${count(data.devices.length, 'device group')}` : '';
  byId('snapshot-count').textContent = `${count(scoped.size, 'interface')} · ${count(hosts.size, 'address', 'addresses')}${groups}`;
  update();
})();
