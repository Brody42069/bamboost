'use strict';
/**
 * updates.js — Windows Update, drivers, boot time and Controlled Folder
 * Access. All read-only except the explicit "enable CFA" action, which
 * only runs after the user confirms in a dialog.
 *
 *  - Drivers: Win32_PnPSignedDriver via PowerShell (device, version, date).
 *  - Pending updates: Microsoft.Update.Session COM API in PowerShell —
 *    the same API Windows Update itself uses. Counts + titles only.
 *  - Boot time: Diagnostics-Performance log, Event ID 100 (BootDuration
 *    in ms) — the real measured boot-to-usable time Windows records.
 *  - Controlled Folder Access: Get-MpPreference / Set-MpPreference.
 *
 * Everything here is Windows-only. On other systems each function returns
 * { available: false, reason } and the UI says so honestly.
 */

const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 60000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

function notWindows(what) {
  return { available: false, reason: `${what} is a Windows feature. This system is not Windows.` };
}

/**
 * M44: WMI driver dates arrive as CIM datetimes like
 * "20240101000000.000000-000" — slicing the first 10 characters gave
 * "2024010100", not a date. Parse the leading YYYYMMDD into YYYY-MM-DD;
 * an already-ISO value passes through, an unparseable one is 'unknown'.
 */
function formatDriverDate(v) {
  if (v == null) return 'unknown';
  const s = String(v);
  if (/^\d{4}-\d{2}-\d{2}/.test(s)) return s.slice(0, 10);
  const m = /^(\d{4})(\d{2})(\d{2})/.exec(s);
  if (!m) return 'unknown';
  const mo = parseInt(m[2], 10), d = parseInt(m[3], 10);
  if (mo < 1 || mo > 12 || d < 1 || d > 31) return 'unknown';
  return `${m[1]}-${m[2]}-${m[3]}`;
}

async function drivers() {
  if (process.platform !== 'win32') return notWindows('Driver information');
  const ps = `Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceName } | Select-Object DeviceName, DriverVersion, DriverDate, Manufacturer | Sort-Object DeviceName | ConvertTo-Json -Depth 2`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 60000);
  if (err) return { available: false, reason: 'Could not read driver information.' };
  try {
    let arr = JSON.parse(stdout);
    if (!Array.isArray(arr)) arr = [arr];
    return {
      available: true,
      drivers: arr.filter((d) => d.DeviceName).map((d) => ({
        device: d.DeviceName,
        version: d.DriverVersion || 'unknown',
        date: d.DriverDate ? formatDriverDate(d.DriverDate) : 'unknown',
        manufacturer: d.Manufacturer || '',
      })),
    };
  } catch (e) {
    return { available: false, reason: 'Driver data came back unreadable.' };
  }
}

async function pendingUpdates() {
  if (process.platform !== 'win32') return notWindows('Windows Update');
  // Microsoft.Update.Session — the real Windows Update search API.
  const ps = `
$u = New-Object -ComObject Microsoft.Update.Session
$s = $u.CreateUpdateSearcher()
$r = $s.Search("IsInstalled=0 and Type='Software'")
$list = @()
foreach ($upd in $r.Updates) { $list += @{ Title = $upd.Title; KB = ($upd.KBArticleIDs -join ','); SizeMB = [math]::Round($upd.MaxDownloadSize / 1MB, 1); IsMandatory = $upd.IsMandatory } }
@{ Count = $r.Updates.Count; Updates = $list } | ConvertTo-Json -Depth 3
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 120000);
  if (err) return { available: false, reason: 'Windows Update search did not complete (it can be slow the first time).' };
  try {
    const j = JSON.parse(stdout);
    // PowerShell's ConvertTo-Json serialises a single update as one
    // object, not a one-item array — normalise first, the same way
    // drivers() and bootHistory() in this file already do. Without
    // this, .slice threw and the most common case (exactly one pending
    // update) always reported "unavailable".
    const updates = j && j.Updates ? (Array.isArray(j.Updates) ? j.Updates : [j.Updates]) : [];
    return { available: true, count: j.Count || updates.length, updates: updates.slice(0, 50) };
  } catch (e) {
    return { available: false, reason: 'Windows Update returned unreadable data.' };
  }
}

async function bootTime() {
  if (process.platform !== 'win32') return notWindows('Boot-time measurement');
  // Event ID 100 in Microsoft-Windows-Diagnostics-Performance/Operational.
  const ps = `
$e = Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100 } -MaxEvents 1 -ErrorAction SilentlyContinue
if ($null -eq $e) { @{ Found = $false } | ConvertTo-Json; exit }
$bd = ($e.Properties | Where-Object { $_.Id -eq 0 }).Value
@{ Found = $true; BootMs = [int]$bd; Time = $e.TimeCreated.ToString('o') } | ConvertTo-Json
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 30000);
  if (err) return { available: false, reason: 'Could not read the boot performance log.' };
  try {
    const j = JSON.parse(stdout);
    if (!j.Found) return { available: false, reason: 'No boot measurement found yet — Windows writes one after each full boot.' };
    return { available: true, bootMs: j.BootMs, bootSec: Math.round(j.BootMs / 100) / 10, measuredAt: j.Time };
  } catch (e) {
    return { available: false, reason: 'Boot data came back unreadable.' };
  }
}

async function bootHistory() {
  if (process.platform !== 'win32') return notWindows('Boot-time history');
  const ps = `
$evts = Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100 } -MaxEvents 14 -ErrorAction SilentlyContinue
$list = @()
foreach ($e in $evts) { $bd = ($e.Properties | Where-Object { $_.Id -eq 0 }).Value; $list += @{ Ms = [int]$bd; Time = $e.TimeCreated.ToString('o') } }
$list | ConvertTo-Json -Depth 2
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 30000);
  if (err) return { available: false, reason: 'Could not read boot history.' };
  try {
    let arr = JSON.parse(stdout);
    if (!arr) return { available: true, history: [] };
    if (!Array.isArray(arr)) arr = [arr];
    return { available: true, history: arr.map((h) => ({ ms: h.Ms, sec: Math.round(h.Ms / 100) / 10, at: h.Time })) };
  } catch (e) {
    return { available: false, reason: 'Boot history came back unreadable.' };
  }
}

async function controlledFolderAccess() {
  if (process.platform !== 'win32') return notWindows('Controlled Folder Access');
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', '(Get-MpPreference).EnableControlledFolderAccess']);
  if (err) return { available: false, reason: 'Could not read Controlled Folder Access status.' };
  const v = parseInt((stdout || '').trim(), 10);
  // M45: when the output cannot be parsed, v is NaN — and NaN fell
  // through to the "Disabled" label with available: true, so an
  // unknown state was reported as disabled. Unknown is unknown.
  if (Number.isNaN(v)) return { available: false, reason: 'Controlled Folder Access status came back unreadable.' };
  // 0 = Disabled, 1 = Enabled, 2 = Audit mode.
  return {
    available: true,
    mode: v,
    enabled: v === 1,
    label: v === 1 ? 'Enabled — Windows blocks untrusted apps from changing files in Documents, Pictures, Desktop and other protected folders.'
      : v === 2 ? 'Audit mode — Windows logs blocked attempts but does not block them.'
      : 'Disabled — Windows is not guarding your folders against ransomware-style changes.',
  };
}

async function setControlledFolderAccess(enable) {
  if (process.platform !== 'win32') return { ok: false, error: 'Controlled Folder Access is a Windows feature.' };
  const val = enable ? 1 : 0;
  const { err, stderr } = await execFileP('powershell', ['-NoProfile', '-Command', `Set-MpPreference -EnableControlledFolderAccess ${val}`], 30000);
  if (err) return { ok: false, error: (stderr || 'Failed to change Controlled Folder Access. You may need to run BamBoost as administrator.').trim() };
  return { ok: true, enabled: enable };
}

module.exports = { drivers, pendingUpdates, bootTime, bootHistory, controlledFolderAccess, setControlledFolderAccess, formatDriverDate };
