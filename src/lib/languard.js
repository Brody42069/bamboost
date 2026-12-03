'use strict';
/**
 * languard.js — Network guardian: scheduled sweep + Wi-Fi encryption check.
 *
 * The one-liner in Control Centre: "Sweeps your Wi-Fi for unknown
 * devices and checks your encryption."
 *
 * No new detection code lives here: lan.sweep() (ARP + ping sweep of
 * the real subnet) and lan.wifiSecurity() (current Wi-Fi security
 * from systeminformation) do the measuring. This file adds the
 * guardian behaviour on top:
 *   - diffDevices(): split sweep results into known (labelled "mine"
 *     in store.knownDevices, or this PC / the router by role),
 *     unknown, and brand-new-unknown (an unknown MAC never recorded
 *     in store.lanUnknownSeen). Brand-new devices are flagged ONCE —
 *     later sweeps see them in lanUnknownSeen and stay quiet.
 *   - recordUnknownSeen(): pure — remember unknown MACs with
 *     firstSeen/lastSeen so the flag is once-only.
 *   - runGuardian(): one full pass — sweep + Wi-Fi encryption,
 *     diffed against the trust lists, with findings built from real
 *     data only (open Wi-Fi, unreadable Wi-Fi security, each
 *     brand-new device). A failed sweep is { available:false, reason };
 *     a failed Wi-Fi read is NOT fatal — the sweep still counts, and
 *     the result says the encryption is unknown, with the reason.
 *
 * Honest limits: a sweep takes up to ~30 s and only finds devices
 * that answer a ping or sit in the ARP table — a silent device is
 * missed, and the result says how many hosts were swept. A device
 * with no MAC address cannot be remembered, so it is listed as
 * unknown on every sweep and the result says so. MAC addresses can
 * be spoofed, so "unknown" means "never seen you label it", never
 * "malicious". Wi-Fi security comes from what Windows exposes; on
 * some adapters it reads as "unknown" and the result says that
 * instead of guessing WPA2.
 *
 * MAC VENDOR LOOKUP (2026-12-02): lookupVendor() answers "who made
 * this network chip?" from a small BUNDLED OUI table below — no
 * network request, no data leaves the PC, nothing to update. It is
 * a curated subset (~115 prefixes) of the IEEE registry, checked
 * against published OUI lists for the vendors a home network most
 * often sees; anything not in the table reads "unknown", never
 * guessed. Two honest limits: the OUI names the registered
 * assignee of the MAC prefix — for chip makers (Intel, Broadcom)
 * that is the chip maker, not the brand on the box — and a
 * locally-administered (randomised) MAC carries no vendor at all,
 * so those read as "randomised MAC — vendor cannot be told".
 */

const lan = require('./lan');

const MAX_UNKNOWN_SEEN = 200;

// Bundled OUI table (first 3 octets of a MAC → registered assignee).
// Curated subset of the IEEE OUI registry, cross-checked against
// published OUI lists (Wireshark manuf data, macvendor tables) for
// the vendors a home network most often sees. Deliberately small:
// the full registry is 50,000+ assignments and would be stale the
// day it shipped. A prefix NOT in this table is "unknown" — never
// guessed. A locally-administered (randomised) MAC has no vendor
// by definition; see lookupVendor().
// Note: the assignee is who registered the prefix — for chip makers
// (Intel, Broadcom, Espressif) that is the chip inside the device,
// not the brand on the box. The UI says "MAC registered to", never
// "made by", for exactly that reason.
const OUI_TABLE = {
  // Apple
  '00:03:93': 'Apple', '00:05:02': 'Apple', '00:0A:27': 'Apple', '00:0A:95': 'Apple',
  '00:17:F2': 'Apple', '00:1B:63': 'Apple', '00:1E:52': 'Apple', '00:25:00': 'Apple',
  '28:CF:E9': 'Apple', 'A4:83:E7': 'Apple', 'A4:C3:F0': 'Apple', 'F0:18:98': 'Apple',
  // Samsung
  '00:07:AB': 'Samsung', '00:12:47': 'Samsung', '00:12:FB': 'Samsung', '00:15:99': 'Samsung',
  '00:16:6B': 'Samsung', '00:1C:B3': 'Samsung', '00:23:39': 'Samsung', '00:90:F5': 'Samsung',
  '08:08:C2': 'Samsung', '34:23:87': 'Samsung', '34:23:BA': 'Samsung', '50:85:69': 'Samsung',
  // Intel (network chips — the device brand is not shown by the MAC)
  '00:07:E9': 'Intel', '00:0D:93': 'Intel', '00:13:02': 'Intel', '00:15:17': 'Intel',
  '00:1B:21': 'Intel', '68:05:CA': 'Intel', '8C:85:90': 'Intel', 'A0:36:9F': 'Intel',
  // Cisco
  '00:00:0C': 'Cisco', '00:01:42': 'Cisco', '00:02:16': 'Cisco', '00:1A:2B': 'Cisco', '00:1E:14': 'Cisco',
  // Microsoft (incl. Xbox / Surface / Hyper-V virtual NICs)
  '00:15:5D': 'Microsoft', '00:50:F2': 'Microsoft', '28:18:78': 'Microsoft', '60:45:BD': 'Microsoft',
  // PC makers
  '00:14:22': 'Dell', '00:1D:AA': 'Dell', '18:03:73': 'Dell', '34:17:EB': 'Dell', 'B0:83:FE': 'Dell', 'F8:DB:88': 'Dell',
  '00:01:E6': 'HP', '00:08:83': 'HP', '00:0E:7F': 'HP', '3C:D9:2B': 'HP', '94:18:82': 'HP',
  '00:21:CC': 'Lenovo', '20:76:93': 'Lenovo', '54:E1:AD': 'Lenovo', 'A0:51:0B': 'Lenovo', 'CC:07:E4': 'Lenovo', 'E8:6F:38': 'Lenovo',
  '00:1F:C6': 'ASUS',
  // Network gear
  '00:18:82': 'Huawei', '00:1E:10': 'Huawei', '04:25:C5': 'Huawei', '20:F3:A3': 'Huawei', '38:BC:01': 'Huawei',
  '00:1D:0F': 'TP-Link', '00:27:19': 'TP-Link', '14:CC:20': 'TP-Link', '50:C7:BF': 'TP-Link',
  '98:DA:C4': 'TP-Link', 'C0:25:E9': 'TP-Link', 'D8:0D:17': 'TP-Link',
  '00:09:5B': 'Netgear', '00:14:6C': 'Netgear', '00:1B:2F': 'Netgear', '20:E5:2A': 'Netgear', '4C:60:DE': 'Netgear',
  '00:15:6D': 'Ubiquiti', '04:18:D6': 'Ubiquiti', '24:5A:4C': 'Ubiquiti', '24:A4:3C': 'Ubiquiti',
  '74:AC:B9': 'Ubiquiti', 'FC:EC:DA': 'Ubiquiti',
  '00:1B:11': 'D-Link',
  '00:05:85': 'Juniper', '00:12:1E': 'Juniper', '00:14:F6': 'Juniper', '00:17:CB': 'Juniper', '00:1F:12': 'Juniper',
  '00:0B:86': 'Aruba', '00:1A:1E': 'Aruba', '20:4C:03': 'Aruba', '94:B4:0F': 'Aruba',
  '00:0C:42': 'MikroTik', '4C:5E:0C': 'MikroTik', '6C:3B:6B': 'MikroTik', 'B8:69:F4': 'MikroTik',
  // Chips / IoT
  '00:0A:F7': 'Broadcom', '00:10:18': 'Broadcom', '00:1B:E9': 'Broadcom', 'D4:01:29': 'Broadcom',
  '5C:CF:7F': 'Espressif',
  // Virtual machines
  '00:05:69': 'VMware', '00:0C:29': 'VMware', '00:1C:14': 'VMware', '00:50:56': 'VMware',
  '08:00:27': 'VirtualBox',
  // Other consumer
  '00:FC:8B': 'Amazon',
  '00:09:BF': 'Nintendo',
  '00:1D:BA': 'Sony',
  '00:1C:62': 'LG',
  'B8:27:EB': 'Raspberry Pi', 'DC:A6:32': 'Raspberry Pi',
  '00:1B:A9': 'Brother',
  '00:30:48': 'Supermicro',
};

// Second hex digit of the first octet with the U/L bit set —
// locally administered (usually randomised by the OS for privacy).
const LOCAL_ADMIN_SECOND_DIGITS = new Set(['2', '3', '6', '7', 'A', 'B', 'E', 'F']);

/**
 * Pure: look a MAC address up in the bundled OUI table. No network,
 * no data leaves the PC. Returns { vendor, known, localAdmin }:
 *   - known + vendor: the prefix is in the table (the registered
 *     assignee — for chip makers, the chip maker).
 *   - localAdmin: the MAC is locally administered / randomised, so
 *     no vendor can be told from it at all.
 *   - otherwise: vendor null, known false — "unknown", never guessed.
 * Accepts colon, hyphen or bare hex; anything malformed is unknown.
 */
function lookupVendor(mac) {
  const hex = String(mac || '').replace(/[^0-9A-Fa-f]/g, '').toUpperCase();
  if (hex.length !== 12) return { vendor: null, known: false, localAdmin: false };
  if (LOCAL_ADMIN_SECOND_DIGITS.has(hex[1])) return { vendor: null, known: false, localAdmin: true };
  const oui = `${hex.slice(0, 2)}:${hex.slice(2, 4)}:${hex.slice(4, 6)}`;
  const vendor = OUI_TABLE[oui] || null;
  return { vendor, known: vendor !== null, localAdmin: false };
}

/**
 * Pure: annotate sweep devices with their MAC vendor. Each device
 * gains `vendor` (string or null — null means unknown, never
 * guessed), `vendorKnown` and `vendorLocalAdmin` (randomised MAC).
 * A device with no MAC gets all three as "unknown" — it cannot be
 * looked up at all.
 */
function annotateDevices(devices) {
  return (devices || []).map((d) => {
    const v = d.mac ? lookupVendor(d.mac) : { vendor: null, known: false, localAdmin: false };
    return { ...d, vendor: v.vendor, vendorKnown: v.known, vendorLocalAdmin: v.localAdmin };
  });
}

/**
 * Normalise the security string systeminformation reports into a
 * plain label. Unknown strings pass through verbatim with
 * known:false — never mapped to a standard they might not be.
 */
function normaliseSecurity(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s || s === 'unknown') return { label: 'unknown', open: false, known: false };
  if (s === 'open' || s === 'none' || s === 'unsecured') return { label: 'Open (no encryption)', open: true, known: true };
  if (s.includes('wpa3')) return { label: 'WPA3', open: false, known: true };
  if (s.includes('wpa2')) return { label: 'WPA2', open: false, known: true };
  if (s.includes('wpa')) return { label: 'WPA', open: false, known: true };
  if (s.includes('wep')) return { label: 'WEP (outdated)', open: false, known: true };
  return { label: String(raw), open: false, known: false };
}

/**
 * Pure: split sweep devices into known / unknown / brand-new-unknown.
 * This PC and the router are known by role, never "unknown". A device
 * with no MAC cannot be tracked, so it is unknown with
 * trackable:false and is never "brand-new" — otherwise it would be
 * flagged as new on every single sweep.
 */
function diffDevices(knownList, seenUnknownList, devices) {
  const knownMacs = new Set((knownList || []).map((d) => String(d.mac || '').toLowerCase()).filter(Boolean));
  const seenMacs = new Set((seenUnknownList || []).map((d) => String(d.mac || '').toLowerCase()).filter(Boolean));
  const known = [];
  const unknown = [];
  const brandNewUnknown = [];
  const noMac = [];
  for (const d of devices || []) {
    if (d.isThisPC || d.isGateway) {
      known.push({ ...d, role: d.isThisPC ? 'this-pc' : 'router', trackable: true });
      continue;
    }
    const mac = String(d.mac || '').toLowerCase();
    if (!mac) {
      noMac.push(d);
      unknown.push({ ...d, trackable: false });
      continue;
    }
    if (knownMacs.has(mac)) {
      known.push({ ...d, trackable: true });
      continue;
    }
    unknown.push({ ...d, trackable: true });
    if (!seenMacs.has(mac)) brandNewUnknown.push({ ...d, trackable: true });
  }
  return { known, unknown, brandNewUnknown, noMac };
}

/**
 * Pure: record unknown devices (MACs only — a MAC-less device cannot
 * be remembered) with firstSeen/lastSeen. Capped at MAX_UNKNOWN_SEEN,
 * most recently seen first.
 */
function recordUnknownSeen(seenList, unknownDevices, nowIso) {
  const now = nowIso || new Date().toISOString();
  const byMac = new Map((seenList || []).filter((d) => d.mac).map((d) => [String(d.mac).toLowerCase(), { ...d }]));
  for (const d of unknownDevices || []) {
    const mac = String(d.mac || '').toLowerCase();
    if (!mac) continue;
    const prev = byMac.get(mac);
    if (prev) {
      prev.lastSeen = now;
      if (d.ip) prev.ip = d.ip;
    } else {
      byMac.set(mac, { mac, ip: d.ip || null, firstSeen: now, lastSeen: now });
    }
  }
  return [...byMac.values()]
    .sort((a, b) => String(b.lastSeen || '').localeCompare(String(a.lastSeen || '')))
    .slice(0, MAX_UNKNOWN_SEEN);
}

/**
 * One full guardian pass. Takes the trust lists as explicit args
 * (settings-free, testable); the caller owns the store.
 */
async function runGuardian(knownDevices, seenUnknown) {
  const [sweepRes, wifiRes] = await Promise.all([lan.sweep(), lan.wifiSecurity()]);
  if (!sweepRes.available) return { available: false, reason: sweepRes.reason || 'Could not sweep the local network.' };
  const devices = annotateDevices(sweepRes.devices);
  const diff = diffDevices(knownDevices, seenUnknown, devices);
  const sec = wifiRes.available ? normaliseSecurity(wifiRes.security) : { label: 'unknown', open: false, known: false };
  const findings = [];
  if (wifiRes.available && sec.open) {
    findings.push({ severity: 'warning', kind: 'open-wifi', title: `Wi-Fi network "${wifiRes.ssid || 'unknown'}" has no encryption`, detail: 'Anyone nearby can read traffic on this network. If this is your home Wi-Fi, turn on WPA2 or WPA3 in the router settings.' });
  }
  if (!wifiRes.available) {
    findings.push({ severity: 'info', kind: 'wifi-unknown', title: 'Wi-Fi encryption could not be read', detail: wifiRes.reason || 'The Wi-Fi security type was not exposed by Windows.' });
  }
  for (const d of diff.brandNewUnknown) {
    findings.push({ severity: 'info', kind: 'new-device', ip: d.ip, mac: d.mac, vendor: d.vendor || null, title: `New device on your network: ${d.ip}`, detail: `A device BamBoost has never seen before (${d.mac}${d.vendor ? `, MAC registered to ${d.vendor}` : d.vendorLocalAdmin ? ', randomised MAC — vendor cannot be told' : ''}) is on your network. If you recognise it, mark it as yours; if not, check your router's connected-devices list.` });
  }
  return {
    available: true,
    at: new Date().toISOString(),
    ssid: wifiRes.available ? (wifiRes.ssid || null) : null,
    security: sec.label,
    securityOpen: sec.open,
    securityKnown: sec.known,
    wifiAvailable: wifiRes.available,
    wifiReason: wifiRes.available ? null : (wifiRes.reason || null),
    subnet: sweepRes.subnet,
    localIp: sweepRes.localIp,
    gateway: sweepRes.gateway,
    devices,
    known: diff.known,
    unknown: diff.unknown,
    brandNewUnknown: diff.brandNewUnknown,
    noMacCount: diff.noMac.length,
    findings,
    note: diff.noMac.length
      ? `${diff.noMac.length} device(s) had no MAC address and cannot be remembered — they will be listed as unknown on every sweep.`
      : (sweepRes.note || null),
  };
}

module.exports = { runGuardian, diffDevices, recordUnknownSeen, normaliseSecurity, MAX_UNKNOWN_SEEN, OUI_TABLE, lookupVendor, annotateDevices };
