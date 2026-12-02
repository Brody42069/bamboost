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

async function listeningPorts() {
  const cmd = process.platform === 'win32' ? 'netstat' : 'ss';
  const args = process.platform === 'win32' ? ['-ano'] : ['-tulnp'];
  const { err, stdout } = await execFileP(cmd, args);
  if (err) return { available: false, reason: 'Could not read listening ports.' };
  const ports = [];
  const lines = (stdout || '').split('\n');
  for (const line of lines) {
    if (process.platform === 'win32') {
      const tm = /TCP\s+[\[\]0-9a-f.:]+\:(\d+)\s+\S+\s+LISTENING\s+(\d+)/i.exec(line);
      if (tm) { ports.push({ protocol: 'TCP', port: parseInt(tm[1], 10), pid: parseInt(tm[2], 10) }); continue; }
      // M54: UDP lines have no LISTENING state (`UDP  0.0.0.0:5353  *:*  1234`)
      // and were silently dropped by the old /LISTEN/ filter.
      const um = /UDP\s+[\[\]0-9a-f.:]+\:(\d+)\s+\S+\s+(\d+)/i.exec(line);
      if (um) ports.push({ protocol: 'UDP', port: parseInt(um[1], 10), pid: parseInt(um[2], 10) });
    } else {
      // M54: `ss -tulnp` lists UDP too (state UNCONN); the old `-tlnp`
      // only ever saw TCP LISTEN lines.
      const protoM = /^\s*(tcp|udp)\b/i.exec(line);
      if (!protoM) continue;
      const proto = protoM[1].toUpperCase();
      if (proto === 'TCP' && !/LISTEN/i.test(line)) continue;
      if (proto === 'UDP' && !/UNCONN/i.test(line)) continue;
      const m = /:(\d+)\s+.*users:\(\("([^"]+)",pid=(\d+)/.exec(line);
      if (m) ports.push({ protocol: proto, port: parseInt(m[1], 10), pid: parseInt(m[3], 10), process: m[2] });
      else {
        const m2 = /:(\d+)\s/.exec(line);
        if (m2) ports.push({ protocol: proto, port: parseInt(m2[1], 10), pid: null });
      }
    }
  }
  // De-duplicate by protocol+port+pid (the same port can listen on
  // both TCP and UDP — those are two different listeners).
  const seen = new Set();
  const unique = ports.filter((p) => {
    const k = p.protocol + ':' + p.port + ':' + p.pid;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  return {
    available: true,
    ports: unique.map((p) => ({
      ...p,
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
 */
function auditFromParts(portsRes, fwRes) {
  const findings = [];
  const ports = (portsRes && portsRes.available && Array.isArray(portsRes.ports)) ? portsRes.ports : [];
  for (const p of ports) {
    const rule = RISKY_PORTS[p.port];
    if (rule) {
      findings.push({ severity: rule.severity, kind: rule.kind, protocol: p.protocol, port: p.port, pid: p.pid != null ? p.pid : null, process: p.process || null, title: rule.title, detail: rule.detail });
    } else if (!p.process && p.pid == null) {
      findings.push({ severity: 'info', kind: 'unknown-owner', protocol: p.protocol, port: p.port, pid: null, process: null, title: `${p.protocol} port ${p.port} is listening, owner unknown`, detail: 'BamBoost could not work out which program owns this port. It may be a system service — check it before deciding.' });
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
 * not hidden and not invented.
 */
async function runAudit() {
  const [portsRes, fwRes] = await Promise.all([listeningPorts(), security.firewallStatus()]);
  if (!portsRes.available) return { available: false, reason: portsRes.reason || 'Could not read listening ports.' };
  return {
    available: true,
    at: new Date().toISOString(),
    ports: portsRes.ports,
    firewall: fwRes,
    findings: auditFromParts(portsRes, fwRes),
    firewallNote: fwRes.available ? null : (fwRes.reason || 'Firewall status could not be read.'),
  };
}

module.exports = { listeningPorts, firewallStatus, runAudit, auditFromParts, KNOWN_PORTS, RISKY_PORTS };
