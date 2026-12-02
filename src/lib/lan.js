'use strict';
/**
 * lan.js — Network guardian: who's on your Wi-Fi?
 *
 * Real results only:
 *   - Local interfaces + default gateway from systeminformation.
 *   - ARP table (arp -a) for devices the PC has already talked to.
 *   - A ping sweep of the local subnet (from the interface's real
 *     netmask, not an assumed /24 — up to 254 hosts on a /24, fewer on
 *     a /25, more on a /23; very large subnets are capped at 1,024
 *     hosts and the result says so), limited concurrency, ~30s max, to
 *     find devices that are on right now. The sweep prefers the
 *     interface that holds the default gateway, so a VPN or virtual
 *     adapter is not mistaken for the LAN.
 *   - Current Wi-Fi security (WPA2/WPA3/Open) from systeminformation
 *     wifiConnections where the OS exposes it.
 *
 * Devices the user has labelled "mine" are remembered in the local store.
 * Everything else is labelled "unknown device" — never "malicious" without
 * evidence. The honest label is the point.
 */

const { execFile } = require('child_process');
const si = require('systeminformation');
const { timedSi } = require('./telemetry');
const os = require('os');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 10000 }, (err, stdout) => {
      resolve({ err, stdout: stdout || '' });
    });
  });
}

function pingOne(ip) {
  const args = process.platform === 'win32' ? ['-n', '1', '-w', '800', ip] : ['-c', '1', '-W', '1', ip];
  return new Promise((resolve) => {
    execFile('ping', args, { windowsHide: true, timeout: 5000 }, (err, stdout) => {
      if (err) return resolve(null);
      const macM = /([0-9a-f]{2}[:-]){5}[0-9a-f]{2}/i.exec(stdout);
      resolve({ ip, mac: macM ? macM[0].toLowerCase() : null, alive: /ttl=/i.test(stdout) || /bytes from/i.test(stdout) });
    });
  });
}

async function arpTable() {
  const { stdout } = await execFileP('arp', ['-a']);
  const devices = [];
  for (const line of stdout.split('\n')) {
    const m = /(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2})/i.exec(line);
    if (m) devices.push({ ip: m[1], mac: m[2].toLowerCase().replace(/-/g, ':') });
  }
  return devices;
}

function ipToInt(ip) {
  const parts = String(ip || '').split('.').map((x) => parseInt(x, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((parts[0] * 256 + parts[1]) * 256 + parts[2]) * 256 + parts[3];
}

function intToIp(n) {
  return [Math.floor(n / 16777216) % 256, Math.floor(n / 65536) % 256, Math.floor(n / 256) % 256, n % 256].join('.');
}

/** Prefix length (e.g. 24) for a dotted netmask, or null if invalid. */
function maskToPrefix(netmask) {
  const m = ipToInt(netmask);
  if (m == null) return null;
  let prefix = 0, seenZero = false;
  for (let i = 31; i >= 0; i--) {
    const bit = (m >>> i) & 1;
    if (bit === 1) { if (seenZero) return null; prefix++; }
    else seenZero = true;
  }
  return prefix;
}

/** The subnet mask for an interface. systeminformation 5.x reports it
 * as `ip4subnet`; older versions used `netmask`. Accept both. */
function ifaceNetmask(iface) {
  return (iface && (iface.ip4subnet || iface.netmask)) || null;
}

function ipInSubnet(ip, networkIp, netmask) {
  const a = ipToInt(ip), b = ipToInt(networkIp), m = ipToInt(netmask);
  if (a == null || b == null || m == null) return false;
  return (a & m) === (b & m);
}

/**
 * Usable host addresses for an interface's real subnet (network and
 * broadcast excluded). Returns { hosts, prefix, network, total, partial }
 * or null when the ip/netmask cannot be read. Very large subnets are
 * capped at 1,024 hosts (a /16 is 65,534 addresses — far too many to
 * ping in one sweep); partial: true says so honestly.
 */
function subnetHosts(ip4, netmask) {
  const ip = ipToInt(ip4);
  const prefix = maskToPrefix(netmask);
  if (ip == null || prefix == null) return null;
  const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
  const network = (ip & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  const total = broadcast - network - 1;
  if (total <= 0) return { hosts: [], prefix, network: intToIp(network), total: 0, partial: false };
  const MAX_HOSTS = 1024;
  const count = Math.min(total, MAX_HOSTS);
  const hosts = [];
  for (let i = 1; i <= count; i++) hosts.push(intToIp(network + i));
  return { hosts, prefix, network: intToIp(network), total, partial: total > MAX_HOSTS };
}

/**
 * Pick the LAN interface: the one whose subnet holds the default
 * gateway when it is known (a VPN/virtual adapter may be listed first
 * but is not the LAN); otherwise the first usable non-internal one.
 */
function pickInterface(ifaces, gatewayIp) {
  const usable = (ifaces || []).filter((i) => i.ip4 && !i.internal && i.ip4 !== '127.0.0.1');
  if (!usable.length) return null;
  if (gatewayIp) {
    const onGatewayNet = usable.find((i) => ipInSubnet(gatewayIp, i.ip4, ifaceNetmask(i)));
    if (onGatewayNet) return onGatewayNet;
  }
  return usable[0];
}

async function sweep(onProgress) {
  // Hotfix 1.2.5: a timed-out interface read is "no interfaces found",
  // not a rejected sweep — the bare await below used to hang forever
  // on a wedged shell (the "Scan my network" button did nothing).
  const rawIfaces = await timedSi(si.networkInterfaces()).catch(() => []);
  const ifaces = Array.isArray(rawIfaces) ? rawIfaces : rawIfaces ? [rawIfaces] : [];
  // Prefer the interface holding the default gateway: the first
  // non-internal interface may be a VPN or virtual adapter, not the LAN.
  const def = await timedSi(si.networkGatewayDefault()).catch(() => null);
  const gatewayIp = def || null;
  const active = pickInterface(ifaces, gatewayIp);
  if (!active) return { available: false, reason: 'No active local network interface found.' };
  // The sweep range comes from the interface's REAL netmask — the old
  // code always pinged .1–.254 whatever the network size was, missing
  // real hosts on bigger networks and pinging non-local addresses on
  // smaller ones.
  const range = subnetHosts(active.ip4, ifaceNetmask(active));
  if (!range || !range.hosts.length) return { available: false, reason: 'Could not work out the local subnet from the network interface (missing or invalid netmask).' };
  const hosts = range.hosts;

  const arp = await arpTable();
  const arpByIp = new Map(arp.map((d) => [d.ip, d.mac]));
  const found = new Map(); // ip -> { ip, mac, source }
  for (const d of arp) found.set(d.ip, { ip: d.ip, mac: d.mac, source: 'ARP table' });

  // Ping sweep, 32 at a time.
  let done = 0;
  for (let i = 0; i < hosts.length; i += 32) {
    const batch = hosts.slice(i, i + 32);
    const results = await Promise.all(batch.map((h) => pingOne(h)));
    for (const r of results) {
      if (r && r.alive) {
        const mac = r.mac || arpByIp.get(r.ip) || null;
        found.set(r.ip, { ip: r.ip, mac, source: mac ? 'ARP table + ping' : 'ping (no MAC seen)' });
      }
    }
    done += batch.length;
    if (onProgress) onProgress({ done, total: hosts.length });
  }
  const devices = [...found.values()].map((d) => ({
    ...d,
    isGateway: d.ip === gatewayIp,
    isThisPC: d.ip === active.ip4,
  }));
  return {
    available: true,
    subnet: `${range.network}/${range.prefix}`,
    localIp: active.ip4,
    gateway: gatewayIp,
    devices,
    sweptHosts: hosts.length,
    totalHosts: range.total,
    partial: range.partial,
    note: range.partial ? `This network has ${range.total.toLocaleString()} usable addresses — the sweep covered the first ${hosts.length} only.` : null,
  };
}

async function wifiSecurity() {
  try {
    const conns = await timedSi(si.wifiConnections());
    if (!conns || !conns.length) return { available: false, reason: 'No Wi-Fi connection found (wired, or Wi-Fi data not exposed).' };
    const c = conns[0];
    return {
      available: true,
      ssid: c.ssid || '(hidden)',
      security: c.security || 'unknown',
      signalLevel: c.signalLevel,
      frequency: c.frequency,
    };
  } catch (e) {
    return { available: false, reason: e.message };
  }
}

module.exports = { sweep, arpTable, wifiSecurity, subnetHosts, maskToPrefix, ipInSubnet, pickInterface, ifaceNetmask };
