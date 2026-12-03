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
 *
 * REAL-TIME PLUG-IN EVENTS (2026-12-02, checked, not built): there
 * is no clean real-time USB arrival event available to this app.
 * Electron 33's powerMonitor has power events only — no USB or
 * device-change events — and the app ships no native module, so
 * there is no WM_DEVICECHANGE hook to subscribe to without adding
 * one (a native addon or a window-message hook in a compiled helper).
 * navigator.usb / WebUSB in the renderer is not a substitute: it
 * only sees devices the page explicitly requests, never system-wide
 * arrivals. So the 5-minute poll stands, and the honest first-seen
 * latency is "up to 5 minutes" (POLL_NOTE below). If a native
 * WM_DEVICECHANGE source is ever added, it should feed checkOnce()
 * — the diff/record logic is already event-shaped.
 *
 * SAFE EJECT (2026-12-02): ejectDrive() ejects a removable drive by
 * letter with the real Windows Shell "Eject" verb, then verifies by
 * re-listing: the letter gone means ejected, the letter still there
 * means it failed (usually a program holding a file open) and the
 * real reason is reported. Nothing is force-ejected.
 */

const { runPs } = require('./powershell');

const MAX_SEEN = 200;

// Honest first-seen latency for the 5-minute poll (see header: no
// real-time WM_DEVICECHANGE source exists in this app). Shown wherever
// the guardian reports a "first seen" time, so "just now" is never
// read as "the instant it was plugged in".
const POLL_NOTE = 'USB checks run every 5 minutes, so a device may have been plugged in up to 5 minutes before it was first seen.';

/** Pure: a single drive letter is valid only as one letter, A–Z. */
function normaliseDriveLetter(letter) {
  const m = /^([A-Za-z])(?::)?$/.exec(String(letter || '').trim());
  return m ? m[1].toUpperCase() : null;
}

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

/**
 * One full guardian pass over explicit lists (settings-free, so the
 * 5-minute loop in main.js and the on-demand `usb:check` IPC can
 * share it instead of each inlining list+diff+record). Returns the
 * updated seen list as `updatedSeen` — the caller owns the store
 * and saves it. `brandNew` is empty on the first run for a device
 * that was already recorded; a device is flagged once, by diff.
 */
async function checkOnce(seenList, knownList) {
  const res = await listDevices();
  if (!res.available) return { ...res, brandNew: [], seenBefore: [], unidentifiable: [] };
  const diff = diffDevices(seenList || [], res.devices);
  const updatedSeen = recordSeen(seenList || [], res.devices);
  const annotated = annotate(res.devices, knownList || [], updatedSeen);
  return {
    available: true,
    devices: annotated,
    brandNew: diff.brandNew,
    seenBefore: diff.seenBefore,
    unidentifiable: diff.unidentifiable,
    updatedSeen,
    pollNote: POLL_NOTE,
  };
}

/**
 * Pure: first-seen dates as timeline-ready entries, for Time
 * Machine. Each entry matches the shape store.addEvent(kind, title,
 * detail, severity) takes, with `ts` set to the device's firstSeen
 * — so the coordinator can merge them into the timeline without
 * touching any backup code. Newest first, capped at `limit`
 * (default 50). `currentDevices` (a live listDevices() result) is
 * optional: when given, an entry says whether the device is still
 * plugged in; without it, the entry says only when it was last seen.
 * Entries with no firstSeen are skipped — a first-seen date that
 * was never recorded is never invented.
 */
function usbFirstSeenEvents(seenList, currentDevices, limit) {
  const cap = typeof limit === 'number' && limit > 0 ? Math.floor(limit) : 50;
  const present = new Set((currentDevices || []).map((d) => d.deviceId).filter(Boolean));
  return (seenList || [])
    .filter((d) => d.deviceId && d.firstSeen)
    .map((d) => ({
      ts: d.firstSeen,
      kind: 'threat',
      title: `USB device first seen: ${d.name || 'Unknown USB device'}`,
      detail: `Device ID ${d.deviceId} · first seen ${d.firstSeen}${currentDevices ? (present.has(d.deviceId) ? ' · still plugged in' : ` · last seen ${d.lastSeen || d.firstSeen}`) : ` · last seen ${d.lastSeen || d.firstSeen}`}.`,
      severity: 'info',
    }))
    .sort((a, b) => String(b.ts).localeCompare(String(a.ts)))
    .slice(0, cap);
}

/**
 * Pure: parse the Win32_LogicalDisk JSON for removable drives
 * (DriveType 2) into { letter, label, size, freeSpace }. A drive
 * with no letter cannot be ejected by letter and is skipped.
 */
function parseRemovableDrives(jsonText) {
  try {
    let arr = JSON.parse(jsonText || 'null');
    if (!arr) return [];
    if (!Array.isArray(arr)) arr = [arr];
    return arr
      .map((d) => ({
        letter: d.DeviceID ? String(d.DeviceID).replace(/:$/, '').toUpperCase() : null,
        label: d.VolumeName || null,
        size: typeof d.Size === 'number' ? d.Size : (d.Size != null ? Number(d.Size) : null),
        freeSpace: typeof d.FreeSpace === 'number' ? d.FreeSpace : (d.FreeSpace != null ? Number(d.FreeSpace) : null),
      }))
      .filter((d) => d.letter);
  } catch (e) {
    return null; // unreadable output — the caller reports it, never an empty list
  }
}

/** List removable (USB) drives by letter via the shared shell. */
async function listRemovableDrives() {
  if (process.platform !== 'win32') return { available: false, reason: 'Removable-drive listing is a Windows feature.' };
  const out = await runPs(`Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DriveType -eq 2 } | Select-Object DeviceID, VolumeName, Size, FreeSpace | ConvertTo-Json -Compress`);
  if (out == null) return { available: false, reason: 'Could not list removable drives.' };
  const drives = parseRemovableDrives(out);
  if (drives === null) return { available: false, reason: 'Removable-drive list came back unreadable.' };
  return { available: true, drives };
}

/**
 * Safe-eject a removable drive by letter, for real. Steps:
 *   1. The letter must be a single A–Z letter (anything else is
 *      refused before it can reach PowerShell).
 *   2. The letter must currently be a removable drive (DriveType 2)
 *      — ejecting a fixed drive is refused, not attempted.
 *   3. The Windows Shell "Eject" verb is invoked on the drive.
 *   4. The result is VERIFIED by re-listing: if the letter is gone,
 *      the eject worked; if it is still there, the eject failed —
 *      usually a program holding a file open — and the real reason
 *      is reported. The verb itself returns no success signal, so
 *      without this check "ejected" would be a guess.
 * Returns { available, ok, ejected, letter, reason } — ok is only
 * true when the re-list proves the drive is gone.
 */
async function ejectDrive(letter) {
  const clean = normaliseDriveLetter(letter);
  if (!clean) return { available: false, ok: false, ejected: false, letter: String(letter || ''), reason: 'Not a drive letter — eject needs a single letter such as E.' };
  if (process.platform !== 'win32') return { available: false, ok: false, ejected: false, letter: clean, reason: 'Safe eject is a Windows feature.' };
  const before = await listRemovableDrives();
  if (!before.available) return { available: false, ok: false, ejected: false, letter: clean, reason: before.reason || 'Could not list removable drives.' };
  if (!before.drives.some((d) => d.letter === clean)) {
    return { available: true, ok: false, ejected: false, letter: clean, reason: `Drive ${clean}: is not a removable drive right now — nothing was ejected.` };
  }
  const script = `$sa = New-Object -ComObject Shell.Application; $item = $sa.Namespace(17).ParseName('${clean}:'); if ($null -eq $item) { 'NOITEM' } else { $item.InvokeVerb('Eject'); 'OK' }`;
  const out = await runPs(script);
  if (out == null) return { available: false, ok: false, ejected: false, letter: clean, reason: 'The eject request could not be sent.' };
  if (String(out).trim() === 'NOITEM') {
    return { available: true, ok: false, ejected: false, letter: clean, reason: `Drive ${clean}: could not be found by Windows Explorer — it may already have been removed.` };
  }
  // The verb is asynchronous and reports nothing: verify by re-listing.
  await runPs('Start-Sleep -Milliseconds 1500');
  const after = await listRemovableDrives();
  if (!after.available) return { available: false, ok: false, ejected: false, letter: clean, reason: 'Eject was requested but the result could not be verified — the drive list could not be re-read.' };
  if (after.drives.some((d) => d.letter === clean)) {
    return { available: true, ok: false, ejected: false, letter: clean, reason: `Drive ${clean}: is still present — Windows did not eject it. A program is probably still using a file on it; close the file and try again.` };
  }
  return { available: true, ok: true, ejected: true, letter: clean, reason: null };
}

module.exports = { listDevices, diffDevices, recordSeen, markTrusted, forgetDevice, annotate, isStorageDevice, MAX_SEEN, POLL_NOTE, normaliseDriveLetter, checkOnce, usbFirstSeenEvents, parseRemovableDrives, listRemovableDrives, ejectDrive };
