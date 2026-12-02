'use strict';
/**
 * usbguard.js — USB Device Guardian: trust list + brand-new device flagging.
 *
 * The one-liner in Control Centre: "Records USB devices you trust and
 * flags brand-new ones."
 *
 * Detection reuses the same CIM query as usb.js (Win32_PnPEntity, USB
 * class or USB* DeviceID) but runs it through the shared powershell.js
 * shell instead of a fresh powershell.exe per poll — the guardian polls
 * every 5 minutes, and a fresh spawn each time would be the spawn
 * storm all over again. usb.js itself is untouched (the manual USB
 * page keeps working exactly as before).
 *
 * Behaviour — record + flag only, never block:
 *   - Every device ever seen is recorded in store.usbSeen
 *     { deviceId, name, firstSeen, lastSeen }.
 *   - Devices the user marked as theirs live in store.usbKnown
 *     { deviceId, name, firstSeen } (the existing field, written by
 *     the existing usb:mark-known handler).
 *   - A device in neither list when it appears is brand-new: the
 *     scheduled check records it in usbSeen and raises a timeline
 *     event + a renderer push. It is flagged ONCE — later polls see
 *     it in usbSeen and stay quiet.
 *   - "Forget" removes a device from both lists, so if it is still
 *     plugged in the next poll flags it as brand-new again.
 *   - Blocking is NOT this feature: usb storage blocking already
 *     exists (usb.setStorageBlocked, behind its own confirm dialog)
 *     and only runs when the user explicitly asks.
 *
 * Honest limits: polling is every 5 minutes, so a device plugged in
 * and removed inside one interval is never seen. A device with no
 * hardware ID cannot be remembered, so it is listed as
 * "unidentifiable" and never flagged as brand-new twice — the result
 * says so. USBSTOR DeviceIDs are storage; anything else is labelled
 * by its real name only. This cannot stop a BadUSB device pretending
 * to be a keyboard — no software on Windows can, reliably.
 */

const { runPs } = require('./powershell');

const MAX_SEEN = 200;

function isStorageDevice(deviceId) {
  return /^USBSTOR\\/i.test(String(deviceId || ''));
}

async function listDevices() {
  if (process.platform !== 'win32') return { available: false, reason: 'USB device enumeration uses Windows CIM.' };
  const out = await runPs(`Get-CimInstance Win32_PnPEntity | Where-Object { $_.PNPClass -eq 'USB' -or $_.DeviceID -like 'USB*' } | Select-Object Name, DeviceID, Status | ConvertTo-Json -Compress`);
  if (out == null) return { available: false, reason: 'Could not list USB devices.' };
  try {
    let arr = JSON.parse(out || 'null');
    if (!arr) return { available: true, devices: [] };
    if (!Array.isArray(arr)) arr = [arr];
    return {
      available: true,
      devices: arr.map((d) => ({
        name: d.Name || 'Unknown USB device',
        deviceId: d.DeviceID || null,
        status: d.Status || null,
        isStorage: isStorageDevice(d.DeviceID),
      })),
    };
  } catch (e) {
    return { available: false, reason: 'USB device list came back unreadable.' };
  }
}

/**
 * Pure: split a current device list into brand-new vs seen-before.
 * A device with no hardware ID cannot be remembered, so it lands in
 * `unidentifiable` — never flagged as brand-new, because it would be
 * "brand-new" on every single poll.
 */
function diffDevices(seenList, currentDevices) {
  const seen = new Set((seenList || []).map((d) => d.deviceId).filter(Boolean));
  const brandNew = [];
  const seenBefore = [];
  const unidentifiable = [];
  for (const d of currentDevices || []) {
    if (!d.deviceId) { unidentifiable.push(d); continue; }
    if (seen.has(d.deviceId)) seenBefore.push(d);
    else brandNew.push(d);
  }
  return { brandNew, seenBefore, unidentifiable };
}

/**
 * Pure: record the current devices in the seen list. Brand-new ones
 * get firstSeen = now; known ones get lastSeen = now (and a fresher
 * name if Windows reports one). Capped at MAX_SEEN, most recently
 * seen first, so the list cannot grow without bound.
 */
function recordSeen(seenList, currentDevices, nowIso) {
  const now = nowIso || new Date().toISOString();
  const byId = new Map((seenList || []).filter((d) => d.deviceId).map((d) => [d.deviceId, { ...d }]));
  for (const d of currentDevices || []) {
    if (!d.deviceId) continue;
    const prev = byId.get(d.deviceId);
    if (prev) {
      prev.lastSeen = now;
      if (d.name && prev.name !== d.name) prev.name = d.name;
    } else {
      byId.set(d.deviceId, { deviceId: d.deviceId, name: d.name || 'Unknown USB device', firstSeen: now, lastSeen: now });
    }
  }
  return [...byId.values()]
    .sort((a, b) => String(b.lastSeen || '').localeCompare(String(a.lastSeen || '')))
    .slice(0, MAX_SEEN);
}

/** Pure: mark a device trusted — adds to the known list if absent. */
function markTrusted(knownList, deviceId, name, nowIso) {
  const list = Array.isArray(knownList) ? [...knownList] : [];
  if (!deviceId || list.some((d) => d.deviceId === deviceId)) return list;
  list.push({ deviceId, name: name || 'Unknown USB device', firstSeen: nowIso || new Date().toISOString() });
  return list;
}

/**
 * Pure: forget a device — removes it from both the trusted list and
 * the seen list, so a still-plugged-in device is flagged as
 * brand-new again on the next poll.
 */
function forgetDevice(knownList, seenList, deviceId) {
  return {
    known: (knownList || []).filter((d) => d.deviceId !== deviceId),
    seen: (seenList || []).filter((d) => d.deviceId !== deviceId),
  };
}

/**
 * Pure: annotate a live device list with known/seen flags for the UI.
 * `known` = the user marked it as theirs; `seenBefore` = BamBoost
 * has recorded it before (even if not trusted); `firstSeen` = when.
 */
function annotate(devices, knownList, seenList) {
  const known = new Set((knownList || []).map((d) => d.deviceId).filter(Boolean));
  const seen = new Map((seenList || []).filter((d) => d.deviceId).map((d) => [d.deviceId, d]));
  return (devices || []).map((d) => ({
    ...d,
    known: !!d.deviceId && known.has(d.deviceId),
    seenBefore: !!d.deviceId && seen.has(d.deviceId),
    firstSeen: d.deviceId && seen.get(d.deviceId) ? seen.get(d.deviceId).firstSeen : null,
  }));
}

module.exports = { listDevices, diffDevices, recordSeen, markTrusted, forgetDevice, annotate, isStorageDevice, MAX_SEEN };
