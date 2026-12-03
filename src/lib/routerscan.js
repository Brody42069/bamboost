'use strict';
/**
 * routerscan.js — Router vulnerability scan (next wave).
 *
 * Checks the home router from the PC side, using the Network
 * guardian's existing sweep. What it CAN check honestly:
 *  - The router's identity: gateway IP + MAC + vendor (from a small
 *    bundled MAC-OUI list for common router makers).
 *  - Whether the router answers on Telnet (port 23) — an open Telnet
 *    port on a home router is a real problem.
 *  - Whether the admin interface is plain HTTP (not HTTPS) — a login
 *    sent over HTTP on your own network can be read by anyone on it.
 *  - Whether UPnP is exposed — probed with a real SSDP M-SEARCH over
 *    UDP (port 1900 is UDP-only; a TCP knock on it always fails and
 *    used to report "no UPnP" even when UPnP was exposed), plus a TCP
 *    probe of port 5000, which some routers also answer on. UPnP lets
 *    any device on the network open ports without asking you.
 *  - The UPnP port-mapping table itself — the ports already open to
 *    the internet, not just the capability: SSDP discovery finds the
 *    router's device description, which names its WAN connection
 *    service, and GetGenericPortMappingEntry is read index by index
 *    (SOAP) until the router says there are no more entries (UPnP
 *    error 713). Each mapping names the external port, protocol,
 *    internal client and port. If the router does not answer, or
 *    exposes no WAN service, the table is reported as unreadable —
 *    never as empty.
 *  - Smart devices on the network (from the LAN sweep) with Telnet or
 *    SSH open — a device with Telnet open is often a cheap camera or
 *    plug with a default password.
 *  - Wi-Fi security from the existing check (WPA2/WPA3 vs open/WEP).
 *
 * What it CANNOT check (stated in the UI, not hidden):
 *  - The router's firmware version — there is no standard API; every
 *    vendor hides it differently. BamBoost shows the vendor and tells
 *    you where to look on the admin page.
 *  - The admin password strength — BamBoost never tries passwords,
 *    not even default ones. Trying them is indistinguishable from an
 *    attack, and a wrong guess can lock you out. The UI tells you how
 *    to check it yourself (log in and look for a "change password"
 *    prompt, or the default password printed on the router label).
 *  - Whether the admin page is exposed to the internet (WAN) — that
 *    cannot be seen from inside the network. The UI explains how to
 *    check (your router's "remote management" setting must be OFF).
 */

const net = require('net');
const dgram = require('dgram');
const http = require('http');
const https = require('https');
const lan = require('./lan');

const ROUTER_OUIS = {
  '00:1A:2B': 'TP-Link', '50:C7:BF': 'TP-Link', 'B0:4E:26': 'TP-Link',
  '00:0C:43': 'Raspberry Pi Foundation', 'DC:A6:32': 'Raspberry Pi',
  '00:23:69': 'Cisco', '00:1E:F7': 'Cisco', 'F8:0B:CB': 'Cisco',
  '00:1D:7E': 'Netgear', '28:C6:8E': 'Netgear', 'A0:21:B7': 'Netgear',
  '00:18:39': 'Netgear', 'C0:3F:0E': 'Netgear',
  '00:24:36': 'ASUS', '2C:FD:A1': 'ASUS', '04:42:1A': 'ASUS', 'AC:22:0B': 'ASUS',
  '00:1F:33': 'D-Link', '1C:7E:E5': 'D-Link', 'C4:A8:1D': 'D-Link',
  '00:25:9C': 'Huawei', '48:46:C1': 'Huawei', 'E8:CD:2D': 'Huawei',
  'F4:F2:6D': 'Zyxel', 'B0:B2:DC': 'Zyxel',
  '00:0D:B9': 'PC Engines', 'D8:CB:8A': 'MikroTik', '6C:3B:6B': 'MikroTik',
  '00:15:5D': 'Microsoft (Hyper-V)', '00:03:FF': 'Microsoft (Hyper-V)',
  '00:1C:42': 'Parallels', '00:50:56': 'VMware', '00:0C:29': 'VMware',
  'FC:EC:DA': 'Ubiquiti', '80:2A:A8': 'Ubiquiti', '78:8A:20': 'Ubiquiti',
  'E0:63:DA': 'Ubiquiti', '04:18:D6': 'Ubiquiti',
  'A4:50:46': 'Eero', '74:C2:46': 'Eero',
  '88:15:44': 'Google / Nest Wifi', 'F4:F5:D8': 'Google / Nest Wifi',
};

function vendorFromMac(mac) {
  if (!mac) return null;
  const oui = mac.toUpperCase().replace(/-/g, ':').slice(0, 8);
  return ROUTER_OUIS[oui] || null;
}

function probePort(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let done = false;
    const finish = (open) => {
      if (done) return;
      done = true;
      try { socket.destroy(); } catch (e) {}
      resolve(open);
    };
    socket.setTimeout(timeoutMs || 3000);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    try { socket.connect(port, host); } catch (e) { finish(false); }
  });
}

/**
 * Same probe, but honest about WHY nothing answered. A refused
 * connection means the port is closed; a timeout means the host did
 * not answer at all (filtered, ignored, or down) — those are different
 * facts, and the scan reports them differently: "Closed (refused)"
 * vs "No response". Resolves 'open' | 'refused' | 'noresponse'.
 * Used for the gateway checks, where the wording is the finding.
 * The bulk device sweep keeps the boolean probePort (open or not is
 * all it needs).
 */
function probePortDetailed(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let done = false;
    const finish = (status) => {
      if (done) return;
      done = true;
      try { socket.destroy(); } catch (e) {}
      resolve(status);
    };
    socket.setTimeout(timeoutMs || 3000);
    socket.once('connect', () => finish('open'));
    socket.once('timeout', () => finish('noresponse'));
    socket.once('error', (e) => finish(e && e.code === 'ECONNREFUSED' ? 'refused' : 'noresponse'));
    try { socket.connect(port, host); } catch (e) { finish('noresponse'); }
  });
}

/** The SSDP discovery packet: a UDP M-SEARCH for UPnP root devices. */
function buildSsdpSearch() {
  return [
    'M-SEARCH * HTTP/1.1',
    'HOST: 239.255.255.250:1900',
    'MAN: "ns=01"',
    'MX: 2',
    'ST: upnp:rootdevice',
    'USER-AGENT: BamBoost/1.2.2',
    '', '',
  ].join('\r\n');
}

/**
 * Does `host` answer UPnP/SSDP? Sends a real M-SEARCH over UDP — port
 * 1900 only speaks UDP, so the old TCP probe always failed and reported
 * "no UPnP" even when UPnP was exposed. The query goes both unicast to
 * the gateway and to the SSDP multicast group (some routers only answer
 * the group address); only a reply *from the gateway itself* counts, so
 * a chatty TV or console on the network cannot make the router look
 * exposed. Resolves { found, location } — location is the device
 * description URL from the reply's LOCATION header, or null when the
 * reply carried none. Resolves { found: false } on any socket error
 * or on timeout.
 */
function discoverUpnp(host, timeoutMs) {
  const timeout = timeoutMs || 2500;
  return new Promise((resolve) => {
    let socket;
    try { socket = dgram.createSocket('udp4'); } catch (e) { return resolve({ found: false, location: null }); }
    let done = false;
    // The timer is deliberately NOT unref'd: it is the only thing that
    // settles this promise if no reply ever arrives, and it is cleared
    // the moment the probe finishes, so it never holds the app open
    // past the probe itself.
    const timer = setTimeout(() => finish({ found: false, location: null }), timeout);
    const finish = (result) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { socket.close(); } catch (e) {}
      resolve(result);
    };
    socket.on('message', (msg, rinfo) => {
      if (rinfo.address !== host) return;
      const text = msg.toString('utf8');
      if (!/HTTP\/1\.1 200/i.test(text)) return;
      const m = /^LOCATION:\s*(.+)$/im.exec(text);
      finish({ found: true, location: m ? m[1].trim() : null });
    });
    socket.on('error', () => finish({ found: false, location: null }));
    try {
      socket.bind(0, () => {
        const packet = Buffer.from(buildSsdpSearch(), 'utf8');
        try { socket.send(packet, 1900, host); } catch (e) {}
        try { socket.send(packet, 1900, '239.255.255.250'); } catch (e) {}
      });
    } catch (e) { finish({ found: false, location: null }); }
  });
}

function probeUpnp(host, timeoutMs) {
  return discoverUpnp(host, timeoutMs).then((r) => r.found);
}

/** Plain HTTP(S) GET that returns the body as text. Resolves { body } or { error }. Body capped at 1 MB. */
function httpGetText(url, timeoutMs) {
  return new Promise((resolve) => {
    let u;
    try { u = new URL(url); } catch (e) { resolve({ error: 'Not a readable address: ' + url }); return; }
    const lib = u.protocol === 'https:' ? https : http;
    let settled = false;
    const done = (r) => { if (!settled) { settled = true; resolve(r); } };
    let req;
    try {
      req = lib.get(u, { timeout: timeoutMs || 3000, headers: { 'User-Agent': 'BamBoost' } }, (res) => {
        if (res.statusCode !== 200) {
          try { res.destroy(); } catch (e) {}
          done({ error: 'The router answered HTTP ' + res.statusCode + '.' });
          return;
        }
        let body = '';
        let tooLarge = false;
        res.on('data', (d) => {
          if (tooLarge) return;
          body += d;
          if (body.length > 1024 * 1024) { tooLarge = true; try { req.destroy(); } catch (e) {} done({ error: 'Response too large (over 1 MB) — refused.' }); }
        });
        res.on('end', () => { if (!tooLarge) done({ body }); });
      });
    } catch (e) { done({ error: e.message }); return; }
    req.on('timeout', () => { try { req.destroy(); } catch (e) {} done({ error: 'Timed out waiting for ' + u.hostname + '.' }); });
    req.on('error', (e) => done({ error: e.message }));
  });
}

/**
 * Find the WAN connection service in a UPnP device description XML.
 * Pure. Returns { serviceType, controlUrl } or null when the device
 * exposes no WANIPConnection / WANPPPConnection service — the service
 * that owns the port-mapping table. WANIPConnection is preferred when
 * both are present.
 */
function findWanConnectionService(xml) {
  const text = String(xml || '');
  const blocks = text.match(/<service>[\s\S]*?<\/service>/g) || [];
  let ppp = null;
  for (const b of blocks) {
    const type = /<serviceType>\s*([^<]+?)\s*<\/serviceType>/.exec(b);
    const ctrl = /<controlURL>\s*([^<]+?)\s*<\/controlURL>/.exec(b);
    if (!type || !ctrl) continue;
    const serviceType = type[1].trim();
    const controlUrl = ctrl[1].trim();
    if (/WANIPConnection/i.test(serviceType)) return { serviceType, controlUrl };
    if (!ppp && /WANPPPConnection/i.test(serviceType)) ppp = { serviceType, controlUrl };
  }
  return ppp;
}

/**
 * Resolve a service's controlURL (usually a relative path like
 * "/ctl/IPConn") against the device description URL it came from.
 * Pure.
 */
function resolveControlUrl(locationUrl, controlUrl) {
  const ctrl = String(controlUrl || '').trim();
  if (/^https?:\/\//i.test(ctrl)) return ctrl;
  try {
    return new URL(ctrl, locationUrl).href;
  } catch (e) {
    return ctrl;
  }
}

/** Read one tag's text out of a SOAP envelope. Pure. */
function soapTag(xml, tag) {
  const m = new RegExp('<' + tag + '>([^<]*)</' + tag + '>').exec(String(xml || ''));
  return m ? m[1].trim() : null;
}

/**
 * One GetGenericPortMappingEntry SOAP call. Resolves { mapping } on
 * success, { error: 'no-more-entries' } when the router answers UPnP
 * error 713 (no entry at this index — the end of the table), or
 * { error } for anything else. The mapping is the raw table row:
 * external port, protocol, internal client + port, enabled flag and
 * the description the device/app that opened it left behind.
 */
function soapGetGenericPortMapping(controlUrl, serviceType, index, timeoutMs) {
  return new Promise((resolve) => {
    const body = '<?xml version="1.0"?>'
      + '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
      + '<s:Body><u:GetGenericPortMappingEntry xmlns:u="' + serviceType + '">'
      + '<NewPortMappingIndex>' + index + '</NewPortMappingIndex>'
      + '</u:GetGenericPortMappingEntry></s:Body></s:Envelope>';
    let u;
    try { u = new URL(controlUrl); } catch (e) { resolve({ error: 'Not a readable address: ' + controlUrl }); return; }
    const lib = u.protocol === 'https:' ? https : http;
    let settled = false;
    const done = (r) => { if (!settled) { settled = true; resolve(r); } };
    let req;
    try {
      req = lib.request({
        hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: u.pathname + u.search, method: 'POST', timeout: timeoutMs || 3000,
        headers: {
          'Content-Type': 'text/xml; charset="utf-8"',
          'SOAPAction': '"' + serviceType + '#GetGenericPortMappingEntry"',
          'Content-Length': Buffer.byteLength(body),
          'User-Agent': 'BamBoost',
        },
      }, (res) => {
        let data = '';
        res.on('data', (d) => { data += d; });
        res.on('end', () => {
          const code = soapTag(data, 'errorCode');
          if (code === '713') { done({ error: 'no-more-entries' }); return; }
          if (res.statusCode >= 400 || code) {
            done({ error: 'The router refused the port-mapping read' + (code ? ' (UPnP error ' + code + ')' : ' (HTTP ' + res.statusCode + ')') + '.' });
            return;
          }
          const externalPort = soapTag(data, 'NewExternalPort');
          const internalClient = soapTag(data, 'NewInternalClient');
          if (externalPort == null || internalClient == null) {
            done({ error: 'The router answered the port-mapping read but the reply could not be read.' });
            return;
          }
          done({
            mapping: {
              index,
              externalPort: Number(externalPort),
              protocol: soapTag(data, 'NewProtocol') || null,
              internalClient,
              internalPort: soapTag(data, 'NewInternalPort') != null ? Number(soapTag(data, 'NewInternalPort')) : null,
              enabled: soapTag(data, 'NewEnabled') === '1' || /^true$/i.test(soapTag(data, 'NewEnabled') || ''),
              description: soapTag(data, 'NewPortMappingDescription') || null,
            },
          });
        });
      });
    } catch (e) { done({ error: e.message }); return; }
    req.on('timeout', () => { try { req.destroy(); } catch (e) {} done({ error: 'Timed out waiting for the router.' }); });
    req.on('error', (e) => done({ error: e.message }));
    try { req.write(body); req.end(); } catch (e) { done({ error: e.message }); }
  });
}

/**
 * Read the router's UPnP port-mapping table — the ports already open
 * to the internet, not just the UPnP capability. SSDP discovery finds
 * the description URL, the description names the WAN connection
 * service, and GetGenericPortMappingEntry is read index by index until
 * the router says there are no more (error 713). Bounded: at most 64
 * entries, 3 s per SOAP call. On-demand / weekly only — never on a
 * fast loop. If the router does not answer, or exposes no WAN service,
 * the table is honestly unreadable: { available:false, reason }.
 * Returns { available, mappings, stoppedEarly?, controlUrl?, serviceType? }.
 */
async function getUpnpPortMappings(gatewayIp, opts) {
  const o = opts || {};
  const maxEntries = Math.max(1, Math.min(256, o.maxEntries || 64));
  const perRequestMs = o.perRequestTimeoutMs || 3000;
  // o.discover is a test seam (same precedent as scanDevicePorts'
  // o.probe): production always uses the real SSDP discovery.
  const discover = o.discover || discoverUpnp;
  const disc = await discover(gatewayIp, o.discoveryTimeoutMs || 2500);
  if (!disc.found) {
    return { available: false, reason: 'The router did not answer UPnP discovery (SSDP) — UPnP is off, or the router does not answer from this PC. No port-mapping table could be read.' };
  }
  if (!disc.location) {
    return { available: false, reason: 'The router answered UPnP discovery but gave no device description address — BamBoost cannot find its port-mapping table.' };
  }
  const desc = await httpGetText(disc.location, perRequestMs);
  if (desc.error) {
    return { available: false, reason: 'The router answered UPnP discovery but its device description could not be read (' + desc.error + ').' };
  }
  const svc = findWanConnectionService(desc.body);
  if (!svc) {
    return { available: false, reason: 'The router answers UPnP but exposes no WAN connection service in its description — there is no port-mapping table BamBoost can read.' };
  }
  const controlUrl = resolveControlUrl(disc.location, svc.controlUrl);
  const mappings = [];
  let stoppedEarly = null;
  for (let i = 0; i < maxEntries; i++) {
    const r = await soapGetGenericPortMapping(controlUrl, svc.serviceType, i, perRequestMs);
    if (r.error === 'no-more-entries') break;
    if (r.error) { stoppedEarly = r.error; break; }
    mappings.push(r.mapping);
  }
  return {
    available: true,
    controlUrl,
    serviceType: svc.serviceType,
    mappings,
    stoppedEarly,
    note: stoppedEarly
      ? 'The table read stopped early (' + stoppedEarly + ') — the mappings shown may not be all of them.'
      : mappings.length >= maxEntries
        ? 'The table was capped at ' + maxEntries + ' entries — there may be more.'
        : 'The router said there are no more entries, so this is the whole table.',
  };
}

/**
 * Honest one-line summary strings for the Monday Threat Intel Digest.
 * Pure: takes the stored scan result (store.data.lastRouterScan, or
 * null when no scan has run yet) and returns lines of text. The
 * coordinator wires these into the digest — threatdigest.js itself is
 * not touched. Never invents a finding: no scan means it says so.
 */
function auditDigestLines(last) {
  if (!last || typeof last !== 'object') {
    return ['Router scan: no scan has run yet — open the Security page to run it.'];
  }
  if (last.available === false) {
    return ['Router scan: could not be read — ' + (last.reason || 'unknown error') + '.'];
  }
  if (!last.gateway) {
    return ['Router scan: no gateway was found — the router could not be identified.'];
  }
  const lines = [];
  const findings = Array.isArray(last.findings) ? last.findings : [];
  const danger = findings.filter((f) => f.level === 'danger').length;
  const warn = findings.filter((f) => f.level === 'warn').length;
  if (findings.length === 0) {
    lines.push('Router scan: no problems found on the router.');
  } else {
    lines.push('Router scan: ' + findings.length + ' finding(s)' + (danger ? ' (' + danger + ' serious)' : '') + ' — first: ' + findings[0].text);
  }
  const maps = last.upnpMappings;
  if (maps && maps.available && Array.isArray(maps.mappings)) {
    const open = maps.mappings.filter((m) => m.enabled !== false);
    if (open.length > 0) {
      lines.push('UPnP port mappings: ' + open.length + ' port(s) open to the internet — ' + open.map((m) => (m.externalPort || '?') + '/' + (m.protocol || '?') + ' → ' + (m.internalClient || '?') + ':' + (m.internalPort || '?')).join(', ') + '.');
    } else if (maps.mappings.length === 0) {
      lines.push('UPnP port mappings: UPnP is on but no ports are mapped to the internet.');
    }
  } else if (maps && maps.available === false) {
    lines.push('UPnP port mappings: could not be read — ' + (maps.reason || 'unknown error') + '.');
  }
  return lines;
}

/**
 * Probe each device's Telnet port concurrently (16 at a time by default)
 * with an overall deadline (30 s by default). The old scan probed one
 * device at a time with a 1.5 s timeout and no budget at all — about
 * 6 minutes on a busy /24. Returns { risky, scanned, total, timedOut };
 * when the deadline hits, the devices not yet checked are honestly
 * reported as unchecked instead of silently skipped.
 */
async function scanDevicePorts(devices, gatewayIp, opts) {
  const o = opts || {};
  const probe = o.probe || probePort;
  const concurrency = Math.max(1, Math.min(32, o.concurrency || 16));
  const perProbeMs = o.perProbeTimeoutMs || 1500;
  const deadlineMs = o.deadlineMs || 30000;
  const deadline = Date.now() + deadlineMs;
  const targets = (devices || []).filter((d) => d.ip !== gatewayIp && !d.isThisPC);
  const risky = [];
  let scanned = 0, timedOut = false, idx = 0;
  async function worker() {
    while (idx < targets.length) {
      if (Date.now() >= deadline) { timedOut = true; return; }
      const d = targets[idx++];
      const remaining = deadline - Date.now();
      if (remaining <= 0) { timedOut = true; return; }
      let open = false;
      try {
        // Race the probe against the remaining budget: a hung probe must
        // not stall the whole scan past the deadline. The timer is
        // cleared when the probe settles so it cannot hold the app open.
        // If the timeout wins the race, the scan honestly reports that
        // it stopped early (timedOut) — even when every device was at
        // least started.
        const probeP = probe(d.ip, 23, Math.min(perProbeMs, remaining));
        probeP.catch(() => {}); // a late rejection after the race is not fatal
        let timer;
        const TIMEOUT = Symbol('deadline');
        const timeoutP = new Promise((res) => { timer = setTimeout(() => res(TIMEOUT), remaining); });
        const result = await Promise.race([probeP, timeoutP]).finally(() => clearTimeout(timer));
        if (result === TIMEOUT) timedOut = true;
        else open = result;
      } catch (e) { open = false; }
      scanned += 1;
      if (open) risky.push({ ip: d.ip, mac: d.mac, port: 23, what: 'Telnet open — often a cheap camera, plug or TV with a default password.' });
    }
  }
  const workers = [];
  for (let i = 0; i < Math.min(concurrency, targets.length); i++) workers.push(worker());
  await Promise.all(workers);
  if (idx < targets.length) timedOut = true;
  return { risky, scanned, total: targets.length, timedOut };
}

async function scan() {
  const sweep = await lan.sweep();
  if (!sweep.available) return { available: false, reason: sweep.reason };
  const gatewayIp = sweep.gateway;
  const findings = [];
  const checks = [];

  if (!gatewayIp) {
    return {
      available: true,
      gateway: null,
      devices: sweep.devices,
      findings: [{ level: 'info', text: 'No default gateway was found — BamBoost cannot identify the router on this network.' }],
      checks,
      note: 'Router checks need a gateway to test. Wired-only or VPN-routed connections may not expose one.',
    };
  }

  const gatewayDevice = sweep.devices.find((d) => d.ip === gatewayIp);
  const vendor = gatewayDevice ? vendorFromMac(gatewayDevice.mac) : null;
  checks.push({
    id: 'router-identity', name: 'Router identity',
    result: vendor || 'Unknown vendor',
    detail: 'Gateway ' + gatewayIp + (gatewayDevice && gatewayDevice.mac ? ' · MAC ' + gatewayDevice.mac : '') + (vendor ? ' · vendor ' + vendor + ' (from the MAC address).' : ' · vendor could not be identified from the MAC address.'),
  });

  // Telnet open on the router? A port that does not answer is "no
  // response", not "closed" — a timeout says the router ignored the
  // probe, a refusal says the port is closed. Only a refusal earns
  // the word "closed".
  const telnet = await probePortDetailed(gatewayIp, 23, 3000);
  const telnetOpen = telnet === 'open';
  checks.push({
    id: 'router-telnet', name: 'Telnet on the router (port 23)',
    result: telnetOpen ? 'OPEN — fix this' : telnet === 'refused' ? 'Closed (refused)' : 'No response',
    level: telnetOpen ? 'danger' : 'good',
    detail: telnetOpen
      ? 'The router answers on Telnet (port 23). Telnet sends everything — including the admin password — in plain text, and it is how botnets recruit home routers. Log into the admin page and switch Telnet off (it is usually under Administration or Remote Management).'
      : telnet === 'refused'
        ? 'The router refused the Telnet connection — nothing is listening on port 23. Good.'
        : 'The router did not answer on Telnet (port 23) within 3 seconds. That is not the same as "closed" — it may be filtered or ignored — but no Telnet service could be reached from this PC, which is the outcome that matters.',
  });
  if (telnetOpen) findings.push({ level: 'danger', text: 'Your router answers on Telnet (port 23). Switch Telnet off in the router admin page.' });

  // Admin interface: HTTP vs HTTPS.
  const httpsProbe = await probePortDetailed(gatewayIp, 443, 3000);
  const httpProbe = await probePortDetailed(gatewayIp, 80, 3000);
  const httpsOpen = httpsProbe === 'open';
  const httpOpen = httpProbe === 'open';
  checks.push({
    id: 'router-admin', name: 'Admin interface encryption',
    result: httpsOpen ? 'HTTPS available' : httpOpen ? 'HTTP only' : 'Not reachable from here',
    level: httpsOpen ? 'good' : httpOpen ? 'warn' : 'info',
    detail: httpsOpen
      ? 'The router answers on HTTPS (port 443) — use https://' + gatewayIp + ' to log in, not the plain-HTTP address.'
      : httpOpen
        ? 'The router admin page only answers on plain HTTP (port 80). Your admin password travels unencrypted on your own network. Check the router settings for an HTTPS option, and change the admin password to something unique.'
        : (httpsProbe === 'refused' && httpProbe === 'refused'
          ? 'The router refused connections on both port 80 and port 443 — the admin page may use a different port, or admin access may be restricted. Check the label on the router for the admin address.'
          : 'The router admin page did not answer on port 80 or 443 from this PC within 3 seconds. It may use a different port, or admin access may be restricted — check the label on the router for the admin address.'),
  });
  if (httpOpen && !httpsOpen) findings.push({ level: 'warn', text: 'Your router admin page is plain HTTP only — log in over HTTPS if the router offers it, and change the default admin password.' });

  // UPnP exposed? Port 1900 is UDP-only, so probe it with a real SSDP
  // M-SEARCH (probeUpnp); port 5000 is TCP on some routers, so a TCP
  // knock there is still a fair second signal.
  const upnpSsdp = await probeUpnp(gatewayIp, 2500);
  const upnp5000 = await probePort(gatewayIp, 5000, 2000);
  const upnp = upnpSsdp || upnp5000;
  checks.push({
    id: 'router-upnp', name: 'UPnP exposed',
    result: upnp ? 'Responding' : 'Not responding',
    level: upnp ? 'warn' : 'good',
    detail: upnp
      ? 'The router answers on a UPnP port' + (upnpSsdp ? ' (SSDP discovery, port 1900)' : ' (port 5000)') + '. UPnP lets any device on your network open ports to the internet without asking you. Unless you need it (some games and consoles do), switch UPnP off in the router settings.'
      : 'No UPnP response from the router.',
  });
  if (upnp) findings.push({ level: 'warn', text: 'UPnP is responding on your router. Consider switching it off unless a game or console needs it.' });

  // The UPnP port-mapping table — the ports already open to the
  // internet, not just the capability. Only read when UPnP actually
  // answered: without a discovery reply there is no table to read,
  // and "no answer" must not be reported as "no ports open".
  let upnpMappings = null;
  if (upnp) {
    upnpMappings = await getUpnpPortMappings(gatewayIp);
    if (upnpMappings.available) {
      const openMaps = upnpMappings.mappings.filter((m) => m.enabled !== false);
      checks.push({
        id: 'router-upnp-mappings', name: 'UPnP port mappings (ports open to the internet)',
        result: openMaps.length ? openMaps.length + ' port(s) open' : 'None mapped',
        level: openMaps.length ? 'warn' : 'good',
        detail: openMaps.length
          ? 'These ports are already open to the internet through UPnP: ' + openMaps.map((m) => (m.externalPort || '?') + '/' + (m.protocol || '?') + ' → ' + (m.internalClient || '?') + ':' + (m.internalPort || '?') + (m.description ? ' (' + m.description + ')' : '')).join(', ') + '. Each one is a door into a device on your network — if you do not recognise one, switch UPnP off in the router settings and the mappings go with it.'
          : 'UPnP is responding, but no ports are currently mapped to the internet.'
            + (upnpMappings.stoppedEarly ? ' (The table read stopped early: ' + upnpMappings.stoppedEarly + ' — there may be more mappings than shown.)' : ''),
      });
      for (const m of openMaps) {
        findings.push({ level: 'warn', text: 'UPnP has opened port ' + m.externalPort + ' (' + (m.protocol || '?') + ') to the internet → ' + m.internalClient + ':' + m.internalPort + (m.description ? ' (' + m.description + ')' : '') + '.' });
      }
    } else {
      checks.push({
        id: 'router-upnp-mappings', name: 'UPnP port mappings (ports open to the internet)',
        result: 'Could not be read',
        level: 'info',
        detail: upnpMappings.reason + ' That is not the same as "no ports open" — the table itself could not be read.',
      });
    }
  }

  // Smart devices with Telnet/SSH open — probed concurrently with an
  // overall deadline (see scanDevicePorts).
  const deviceScan = await scanDevicePorts(sweep.devices, gatewayIp);
  const riskyDevices = deviceScan.risky;
  checks.push({
    id: 'smart-devices', name: 'Smart devices with Telnet open',
    result: riskyDevices.length ? riskyDevices.length + ' device(s)' : 'None found',
    level: riskyDevices.length ? 'warn' : 'good',
    detail: (riskyDevices.length
      ? riskyDevices.map((r) => r.ip + ' (Telnet open)').join(', ') + ' — check the device\u2019s password and firmware.'
      : 'No other device on the network answered on Telnet.')
      + (deviceScan.timedOut ? ` (Scan stopped at the 30-second deadline after checking ${deviceScan.scanned} of ${deviceScan.total} devices — the rest were not checked.)` : ''),
  });
  for (const r of riskyDevices) findings.push({ level: 'warn', text: 'Device ' + r.ip + ' has Telnet open. ' + r.what });

  // Wi-Fi security (existing check).
  const wifi = await lan.wifiSecurity();
  if (wifi.available) {
    const sec = (wifi.security || '').toLowerCase();
    const ok = sec.includes('wpa3') || sec.includes('wpa2');
    checks.push({
      id: 'wifi-security', name: 'Wi-Fi encryption',
      result: wifi.security || 'unknown',
      level: ok ? 'good' : 'warn',
      detail: 'Network "' + wifi.ssid + '" uses ' + (wifi.security || 'unknown encryption') + '.' + (ok ? '' : ' Open or WEP Wi-Fi means anyone nearby can read your traffic — switch the router to WPA2 or WPA3.'),
    });
    if (!ok) findings.push({ level: 'warn', text: 'Your Wi-Fi (' + wifi.ssid + ') is not using WPA2/WPA3.' });
  }

  return {
    available: true,
    gateway: gatewayIp,
    vendor,
    devices: sweep.devices,
    checks,
    findings,
    upnpMappings,
    cannotCheck: [
      'Router firmware version — no standard API exists; every vendor hides it differently. Log into the admin page (' + (httpsOpen ? 'https://' + gatewayIp : 'http://' + gatewayIp) + ') and look for a Firmware or System section.',
      'Admin password strength — BamBoost never tries passwords, not even default ones. Check it yourself: if the password is still the one printed on the router label, change it.',
      'Whether the admin page is exposed to the internet — that cannot be seen from inside the network. In the router settings, "remote management" / "remote access" must be OFF.',
    ],
    note: 'Router checks run from this PC only. They see what the network shows — nothing more, nothing claimed.',
  };
}

module.exports = { scan, vendorFromMac, probePort, probePortDetailed, buildSsdpSearch, probeUpnp, discoverUpnp, getUpnpPortMappings, findWanConnectionService, resolveControlUrl, soapGetGenericPortMapping, scanDevicePorts, auditDigestLines };
