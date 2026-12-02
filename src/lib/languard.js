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
 */

const lan = require('./lan');

const MAX_UNKNOWN_SEEN = 200;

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
  const diff = diffDevices(knownDevices, seenUnknown, sweepRes.devices);
  const sec = wifiRes.available ? normaliseSecurity(wifiRes.security) : { label: 'unknown', open: false, known: false };
  const findings = [];
  if (wifiRes.available && sec.open) {
    findings.push({ severity: 'warning', kind: 'open-wifi', title: `Wi-Fi network "${wifiRes.ssid || 'unknown'}" has no encryption`, detail: 'Anyone nearby can read traffic on this network. If this is your home Wi-Fi, turn on WPA2 or WPA3 in the router settings.' });
  }
  if (!wifiRes.available) {
    findings.push({ severity: 'info', kind: 'wifi-unknown', title: 'Wi-Fi encryption could not be read', detail: wifiRes.reason || 'The Wi-Fi security type was not exposed by Windows.' });
  }
  for (const d of diff.brandNewUnknown) {
    findings.push({ severity: 'info', kind: 'new-device', ip: d.ip, mac: d.mac, title: `New device on your network: ${d.ip}`, detail: `A device BamBoost has never seen before (${d.mac}) is on your network. If you recognise it, mark it as yours; if not, check your router's connected-devices list.` });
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
    devices: sweepRes.devices,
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

module.exports = { runGuardian, diffDevices, recordUnknownSeen, normaliseSecurity, MAX_UNKNOWN_SEEN };
