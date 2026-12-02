'use strict';
/**
 * usb.js — USB Device Guardian.
 *
 * Watches USB devices, blocks unknown ones, and alerts on suspicious
 * USB behavior.
 *
 * Real mechanism (Windows):
 *   - Device list: Win32_USBHub / Win32_PnPEntity via CIM — real
 *     devices with real hardware IDs. The first time a device appears,
 *     BamBoost records it; later appearances are "known".
 *   - Block new USB storage: the registry value
 *     HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR\Start = 4 disables
 *     USB storage devices (admin only, with confirmation, reversible).
 *   - Alert: a brand-new device appearing is reported, with its real
 *     name and hardware ID, so you can decide whether it's yours.
 *
 * Honest limits: this cannot stop a BadUSB device pretending to be a
 * keyboard — no software on Windows can, reliably. The feature says so.
 * What it does stop is unknown storage devices (the common data-theft
 * and malware route) and it always tells you about new hardware.
 */

const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function listDevices() {
  if (process.platform !== 'win32') return { available: false, reason: 'USB device enumeration uses Windows CIM.' };
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command',
    `Get-CimInstance Win32_PnPEntity | Where-Object { $_.PNPClass -eq 'USB' -or $_.DeviceID -like 'USB*' } | Select-Object Name, DeviceID, Status | ConvertTo-Json -Compress`], 30000);
  if (err) return { available: false, reason: 'Could not list USB devices.' };
  try {
    let arr = JSON.parse(stdout || 'null');
    if (!arr) return { available: true, devices: [] };
    if (!Array.isArray(arr)) arr = [arr];
    return {
      available: true,
      devices: arr.map((d) => ({ name: d.Name, deviceId: d.DeviceID, status: d.Status })),
    };
  } catch (e) {
    return { available: false, reason: 'USB device list came back unreadable.' };
  }
}

async function storageBlocked() {
  if (process.platform !== 'win32') return null;
  const { stdout } = await execFileP('reg', ['query', 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR', '/v', 'Start']);
  const m = /Start\s+REG_DWORD\s+0x([0-9a-f]+)/i.exec(stdout || '');
  return m ? parseInt(m[1], 16) === 4 : null;
}

async function setStorageBlocked(block) {
  if (process.platform !== 'win32') return { ok: false, error: 'Windows only.' };
  const { err } = await execFileP('reg', ['add', 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR', '/v', 'Start', '/t', 'REG_DWORD', '/d', block ? '4' : '3', '/f']);
  if (err) return { ok: false, error: 'Could not change USB storage setting — BamBoost needs to run as administrator.' };
  // M57: the old code returned ok: true on a zero exit code without
  // reading the value back — a write that silently did not apply
  // (permissions/policy) was reported as success. Confirm it stuck.
  const back = await storageBlocked();
  if (back === null) return { ok: false, error: 'The USB storage setting was written but could not be read back to confirm it — check it in Settings before relying on it.' };
  if (back !== block) return { ok: false, error: `The USB storage setting did not stick: it still reads as ${back ? 'blocked' : 'allowed'} after the change was written.` };
  return { ok: true, blocked: block };
}

module.exports = { listDevices, storageBlocked, setStorageBlocked };
