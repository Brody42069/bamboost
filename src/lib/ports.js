'use strict';
/**
 * ports.js — Port & Firewall Auditor.
 *
 * Lists every open port on this PC, says which program is listening,
 * and flags anything unusual.
 *
 * Real data: `netstat -ano` on Windows (or `ss -tulnp` on Linux) gives
 * the listening ports with the owning PID; BamBoost joins that to the
 * live process list, so each port shows its program. TCP and UDP are
 * both listed — M54: the old code only reported TCP listeners despite
 * the header saying every open port. Ports are labelled against a
 * small known-services table (80/443 web, 3389 RDP, 445 SMB ...). A
 * listening port is not a vulnerability by itself — the audit says
 * which ones are expected and which deserve a look, and shows the
 * firewall state alongside.
 *
 * Firewall state is NOT read here: security.firewallStatus() is the
 * honest read (available:false when the output is unparseable, never
 * an empty "all clear"). firewallStatus() below reuses it and only
 * converts the shape — the renderer expects a { Domain, Private,
 * Public } map — so there is exactly one firewall parser in the app.
 * runAudit() is the scheduled auditor: listening ports + firewall +
 * findings built from real data only (auditFromParts is pure, so the
 * findings logic is testable without spawning netstat).
 *
 * EXPOSURE (2026-12-02): the netstat/ss local-address field used to
 * be discarded. It is now kept as `localAddress` on every listener
 * and classified by classifyExposure(): 0.0.0.0 / :: = exposed to
 * the LAN (any device on the network can reach it), 127.0.0.1 / ::1
 * = local only, any other address = bound to that one interface.
 * A risky port on localhost-only is reported as info, not a
 * warning — "RDP is listening" means something very different when
 * nothing off the PC can reach it.
 *
 * NEW LISTENERS (2026-12-02): diffListeners() / recordListeners()
 * persist the last listening set (store key `portsLastSeen`, owned
 * by the caller) and flag a port that was not listening before.
 * The key is protocol:port:exposure — PIDs are deliberately NOT in
 * the key, so a normal service restart does not re-alert. A port
 * that moves from localhost-only to all-interfaces re-alerts,
 * because that is a real change. runAudit(prevSnapshot) is
 * backwards-compatible: without a snapshot it behaves exactly as
 * before and reports newListeners: [].
 */

const { execFile } = require('child_process');
const security = require('./security');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

const KNOWN_PORTS = {
  80: 'HTTP web server', 443: 'HTTPS web server', 8080: 'HTTP (alternate)',
  3389: 'Remote Desktop (RDP) — remote access into this PC',
  445: 'SMB file sharing', 139: 'NetBIOS file sharing',
  22: 'SSH', 21: 'FTP', 23: 'Telnet (insecure — should not be open)',
  3306: 'MySQL database', 5432: 'PostgreSQL database',
  5900: 'VNC remote desktop', 27017: 'MongoDB database',
  53: 'DNS', 5353: 'mDNS / device discovery',
};

/**
 * Pure: classify what a listening local address means. 'lan' =
 * bound to all interfaces (0.0.0.0 / ::) — any device on the
 * network can reach it. 'local' = loopback only (127.0.0.1 / ::1).
 * 'interface' = bound to one specific address. 'unknown' = no
 * usable address was captured — the audit says so instead of
 * guessing either way.
 */
function classifyExposure(address) {
  const a = String(address || '').trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (!a) return 'unknown';
  if (a === '127.0.0.1' || a === '::1') return 'local';
  if (a === '0.0.0.0' || a === '::' || a === '0:0:0:0:0:0:0:0') return 'lan';
  if (/^[0-9a-f:.%]+$/.test(a)) return 'interface';
  return 'unknown';
}

/** Split a "host:port" token (ss Local Address column) at the last colon. */
function splitHostPort(token) {
  const s = String(token || '');
  const i = s.lastIndexOf(':');
  if (i <= 0) return { address: null, port: null };
  const port = parseInt(s.slice(i + 1), 10);
  if (Number.isNaN(port)) return { address: null, port: null };
  return { address: s.slice(0, i), port };
}

async function listeningPorts() {
  const cmd = process.platform === 'win32' ? 'netstat' : 'ss';
  const args = process.platform === 'win32' ? ['-ano'] : ['-tulnp'];
  const { err, stdout } = await execFileP(cmd, args);
  if (err) return { available: false, reason: 'Could not read listening ports.' };
  const ports = [];
  const lines = (stdout || '').split('\n');
  for (const line of lines) {
    if (process.platform === 'win32') {
      // The local-address field is captured now (it used to be
      // discarded): 0.0.0.0 = LAN-exposed, 127.0.0.1 = local only.
      const tm = /TCP\s+([\[\]0-9a-f.:%]+)\:(\d+)\s+\S+\s+LISTENING\s+(\d+)/i.exec(line);
      if (tm) { ports.push({ protocol: 'TCP', localAddress: tm[1], port: parseInt(tm[2], 10), pid: parseInt(tm[3], 10) }); continue; }
      // M54: UDP lines have no LISTENING state (`UDP  0.0.0.0:5353  *:*  1234`)
      // and were silently dropped by the old /LISTEN/ filter.
      const um = /UDP\s+([\[\]0-9a-f.:%]+)\:(\d+)\s+\S+\s+(\d+)/i.exec(line);
      if (um) ports.push({ protocol: 'UDP', localAddress: um[1], port: parseInt(um[2], 10), pid: parseInt(um[3], 10) });
    } else {
      // M54: `ss -tulnp` lists UDP too (state UNCONN); the old `-tlnp`
      // only ever saw TCP LISTEN lines.
      const protoM = /^\s*(tcp|udp)\b/i.exec(line);
      if (!protoM) continue;
      const proto = protoM[1].toUpperCase();
      if (proto === 'TCP' && !/LISTEN/i.test(line)) continue;
      if (proto === 'UDP' && !/UNCONN/i.test(line)) continue;
      // Local Address:Port is the 5th whitespace column in ss output.
      const cols = line.trim().split(/\s+/);
      const local = splitHostPort(cols[4] || '');
      const m = /:(\d+)\s+.*users:\(\("([^"]+)",pid=(\d+)/.exec(line);
      if (m) ports.push({ protocol: proto, localAddress: local.address, port: parseInt(m[1], 10), pid: parseInt(m[3], 10), process: m[2] });
      else {
        const m2 = /:(\d+)\s/.exec(line);
        if (m2) ports.push({ protocol: proto, localAddress: local.address, port: parseInt(m2[1], 10), pid: null });
      }
    }
  }
  // De-duplicate by protocol+port+pid+address (the same port can listen
  // on both TCP and UDP — those are two different listeners — and the
  // same port on 127.0.0.1 and 0.0.0.0 is two different listeners too).
  const seen = new Set();
  const unique = ports.filter((p) => {
    const k = p.protocol + ':' + p.port + ':' + p.pid + ':' + (p.localAddress || '');
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  return {
    available: true,
    ports: unique.map((p) => ({
      ...p,
      localAddress: p.localAddress || null,
      exposure: classifyExposure(p.localAddress),
      service: KNOWN_PORTS[p.port] || null,
      note: KNOWN_PORTS[p.port] ? '' : 'Uncommon port — check which program owns it.',
    })).sort((a, b) => a.port - b.port),
  };
}

/**
 * Firewall state, reusing the honest read in security.js. The shape
 * stays { available, profiles: { Domain: 'ON', Private: 'ON', ... } }
 * because the Network page renders it with Object.entries(). A failed
 * or unparseable read comes back { available: false, reason } — never
 * an empty profile map that would read as "everything off" or "all
 * clear". (The old code here returned available:true with {} when
 * netsh output could not be parsed.)
 */
async function firewallStatus() {
  const res = await security.firewallStatus();
  if (!res.available) return res;
  const profiles = {};
  for (const p of res.profiles || []) profiles[p.profile] = p.on ? 'ON' : 'OFF';
  return { available: true, profiles };
}

/**
 * Ports that deserve a finding when they are listening. The finding
 * is an OBSERVED fact with a plain explanation — never "vulnerable"
 * or "attacked". Anything else listening is listed, not flagged.
 */
const RISKY_PORTS = {
  23: {
    severity: 'warning', kind: 'insecure-service',
    title: 'Telnet (port 23) is listening',
    detail: 'Telnet sends everything — including passwords — in plain text. Nothing on a modern home PC needs it open.',
  },
  3389: {
    severity: 'warning', kind: 'remote-access',
    title: 'Remote Desktop (port 3389) is listening',
    detail: 'Remote access into this PC is possible over the network. If you did not set that up yourself, look into which program opened it.',
  },
  445: {
    severity: 'info', kind: 'file-sharing',
    title: 'SMB file sharing (port 445) is listening',
    detail: 'Normal on a home network for sharing folders between your own PCs — worth knowing it is on.',
  },
  139: {
    severity: 'info', kind: 'file-sharing',
    title: 'NetBIOS file sharing (port 139) is listening',
    detail: 'Older file-sharing protocol. Normal on a home network, but only needed if you share folders with older devices.',
  },
};

/**
 * Pure: the stable identity of a listener for the new-listener
 * diff. Protocol + port + exposure — deliberately NOT the PID, so
 * a normal service restart (new PID, same port) does not re-alert.
 * A port that moves from localhost-only to all-interfaces IS a new
 * key, because that is a real change in who can reach it.
 */
function listenerKey(p) {
  const exposure = p.exposure || classifyExposure(p.localAddress);
  return `${String(p.protocol || '?').toUpperCase()}:${p.port}:${exposure}`;
}

const MAX_LISTENERS_SEEN = 200;

/**
 * Pure: diff a current listening list against the persisted
 * snapshot (recordListeners() output). Returns the listeners that
 * were not listening before (`newListeners`, full port objects)
 * and the snapshot entries that are no longer listening (`gone`).
 * A first run (no snapshot) reports nothing new — there is no
 * "before" to compare against, and flagging every port on first
 * run would be noise, not a finding.
 */
function diffListeners(prevSnapshot, currentPorts) {
  if (!Array.isArray(prevSnapshot)) return { newListeners: [], gone: [] };
  const prevKeys = new Map(prevSnapshot.map((e) => [e.key || listenerKey(e), e]));
  const curKeys = new Set((currentPorts || []).map((p) => listenerKey(p)));
  const newListeners = (currentPorts || []).filter((p) => !prevKeys.has(listenerKey(p)));
  const gone = prevSnapshot.filter((e) => !curKeys.has(e.key || listenerKey(e)));
  return { newListeners, gone };
}

/**
 * Pure: record the current listening set as the snapshot for the
 * next diff. First-seen is kept for listeners that were already
 * recorded; new ones get firstSeen = now. Capped at
 * MAX_LISTENERS_SEEN, most recently seen first.
 */
function recordListeners(prevSnapshot, currentPorts, nowIso) {
  const now = nowIso || new Date().toISOString();
  const byKey = new Map((prevSnapshot || []).filter((e) => e && e.key).map((e) => [e.key, { ...e }]));
  for (const p of currentPorts || []) {
    const key = listenerKey(p);
    const prev = byKey.get(key);
    if (prev) {
      prev.lastSeen = now;
      prev.pid = p.pid != null ? p.pid : prev.pid;
      if (p.process) prev.process = p.process;
      if (p.localAddress) prev.localAddress = p.localAddress;
    } else {
      byKey.set(key, {
        key,
        protocol: p.protocol,
        port: p.port,
        exposure: p.exposure || classifyExposure(p.localAddress),
        localAddress: p.localAddress || null,
        pid: p.pid != null ? p.pid : null,
        process: p.process || null,
        firstSeen: now,
        lastSeen: now,
      });
    }
  }
  return [...byKey.values()]
    .sort((a, b) => String(b.lastSeen || '').localeCompare(String(a.lastSeen || '')))
    .slice(0, MAX_LISTENERS_SEEN);
}

/** Plain-English exposure note for a finding, or '' when unknown. */
function exposureNote(p) {
  const exposure = p.exposure || classifyExposure(p.localAddress);
  if (exposure === 'lan') return ' It is listening on all network interfaces, so any device on the network can reach it.';
  if (exposure === 'local') return ' It is listening on localhost only, so nothing off this PC can reach it.';
  if (exposure === 'interface') return ` It is listening on ${p.localAddress || 'one network interface'} only.`;
  return '';
}

/**
 * Pure: build audit findings from a listening-ports result and a
 * firewall result (security.js shape: { available, profiles:
 * [{ profile, on }] }). Findings come from real data only:
 *   - a risky port listening (table above),
 *   - a port whose owning program could not be identified,
 *   - a firewall profile that is off — only when the firewall read
 *     actually worked. An unreadable firewall produces NO finding:
 *     the audit carries firewall: { available:false, reason } and a
 *     firewallNote instead, so "could not be read" is never dressed
 *     up as "off" or "on".
 *   - when `prevSnapshot` is given, a port that was not listening
 *     at the last audit (kind 'new-listener').
 * Exposure changes what a risky port means: a risky port bound to
 * localhost only is info, not a warning — the detail says so.
 */
function auditFromParts(portsRes, fwRes, prevSnapshot) {
  const findings = [];
  const ports = (portsRes && portsRes.available && Array.isArray(portsRes.ports)) ? portsRes.ports : [];
  for (const p of ports) {
    const exposure = p.exposure || classifyExposure(p.localAddress);
    const rule = RISKY_PORTS[p.port];
    if (rule) {
      const localOnly = exposure === 'local';
      findings.push({
        severity: localOnly ? 'info' : rule.severity,
        kind: rule.kind,
        protocol: p.protocol, port: p.port, pid: p.pid != null ? p.pid : null, process: p.process || null,
        localAddress: p.localAddress || null, exposure,
        title: rule.title + (localOnly ? ' (localhost only)' : ''),
        detail: rule.detail + exposureNote(p),
      });
    } else if (!p.process && p.pid == null) {
      findings.push({
        severity: 'info', kind: 'unknown-owner', protocol: p.protocol, port: p.port, pid: null, process: null,
        localAddress: p.localAddress || null, exposure,
        title: `${p.protocol} port ${p.port} is listening, owner unknown`,
        detail: 'BamBoost could not work out which program owns this port. It may be a system service — check it before deciding.' + exposureNote(p),
      });
    }
  }
  if (Array.isArray(prevSnapshot)) {
    for (const p of diffListeners(prevSnapshot, ports).newListeners) {
      const exposure = p.exposure || classifyExposure(p.localAddress);
      findings.push({
        severity: 'info', kind: 'new-listener', protocol: p.protocol, port: p.port,
        pid: p.pid != null ? p.pid : null, process: p.process || null,
        localAddress: p.localAddress || null, exposure,
        title: `New listener: ${p.protocol} port ${p.port}${p.process ? ` (${p.process})` : ''}`,
        detail: `This port was not listening at the last audit.${exposureNote(p)} If you did not start something new, check which program opened it.`,
      });
    }
  }
  if (fwRes && fwRes.available && Array.isArray(fwRes.profiles)) {
    for (const prof of fwRes.profiles) {
      if (!prof.on) {
        findings.push({ severity: 'warning', kind: 'firewall-off', profile: prof.profile, title: `${prof.profile} firewall is off`, detail: `The Windows Firewall ${String(prof.profile || '').toLowerCase()} profile is off, so nothing is filtering incoming connections on this network type.` });
      }
    }
  }
  return findings;
}

/**
 * One full audit: listening ports + firewall state + findings.
 * available:false only when the port list itself could not be read —
 * a failed firewall read is carried in `firewall` + `firewallNote`,
 * not hidden and not invented. `prevSnapshot` is optional: pass the
 * stored `portsLastSeen` list to get new-listener findings (and the
 * `newListeners` array); without it the audit is exactly as before.
 */
async function runAudit(prevSnapshot) {
  const [portsRes, fwRes] = await Promise.all([listeningPorts(), security.firewallStatus()]);
  if (!portsRes.available) return { available: false, reason: portsRes.reason || 'Could not read listening ports.' };
  const newListeners = Array.isArray(prevSnapshot) ? diffListeners(prevSnapshot, portsRes.ports).newListeners : [];
  return {
    available: true,
    at: new Date().toISOString(),
    ports: portsRes.ports,
    firewall: fwRes,
    findings: auditFromParts(portsRes, fwRes, prevSnapshot),
    newListeners,
    firewallNote: fwRes.available ? null : (fwRes.reason || 'Firewall status could not be read.'),
  };
}

module.exports = { listeningPorts, firewallStatus, runAudit, auditFromParts, KNOWN_PORTS, RISKY_PORTS, classifyExposure, listenerKey, diffListeners, recordListeners, MAX_LISTENERS_SEEN };
