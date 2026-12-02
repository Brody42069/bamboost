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
 */

const { execFile } = require('child_process');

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

async function firewallStatus() {
  if (process.platform !== 'win32') return { available: false, reason: 'Windows Firewall status is a Windows feature.' };
  const { stdout } = await execFileP('netsh', ['advfirewall', 'show', 'allprofiles', 'state']);
  const profiles = {};
  const re = /(Domain|Private|Public) Profile Settings:[\s\S]*?State\s+(\w+)/g;
  let m;
  while ((m = re.exec(stdout || ''))) profiles[m[1]] = m[2];
  return { available: true, profiles };
}

module.exports = { listeningPorts, firewallStatus, KNOWN_PORTS };
