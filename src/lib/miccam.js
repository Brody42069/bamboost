'use strict';
/**
 * miccam.js — Mic / Camera Guard with history.
 *
 * A live indicator plus a full log of every app that accessed your mic
 * or camera, with one-click block.
 *
 * Real data (Windows): the ConsentStore keeps, per app, the last time it
 * used the capability — registry values LastUsedTimeStart / LastUsedTimeStop
 * under HKCU\...\CapabilityAccessManager\ConsentStore\<capability>\<app>.
 * Those FILETIME values are real access history. Block is the real
 * Windows permission toggle (same registry value Windows Settings writes).
 *
 * Catch, stated honestly: Windows doesn't log every access perfectly.
 * Where the record is incomplete, the UI says "access may have happened
 * — Windows doesn't log this one" instead of inventing a log entry.
 */

const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

function filetimeToDate(ftLow, ftHigh) {
  try {
    const ft = BigInt(ftHigh) * 4294967296n + BigInt(ftLow);
    if (ft === 0n) return null;
    const ms = Number((ft - 116444736000000000n) / 10000n);
    const d = new Date(ms);
    return isNaN(d.getTime()) ? null : d;
  } catch (e) { return null; }
}

// Only these exact words are ever a capability. Anything else is
// refused before it can reach the PowerShell command — a crafted value
// containing a quote could otherwise break out of the quoted string and
// run its own commands. 'location' is a real ConsentStore capability
// too, so it is allowed for a future caller; today only the first two
// are used.
const ALLOWED_CAPABILITIES = ['microphone', 'webcam', 'location'];

async function accessHistory(capability) {
  if (!ALLOWED_CAPABILITIES.includes(capability)) {
    return { available: false, reason: `Unknown capability "${String(capability).slice(0, 50)}" — only microphone, webcam and location are allowed.` };
  }
  if (process.platform !== 'win32') return { available: false, reason: 'Mic/camera access history is a Windows feature.' };
  const base = `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\${capability}`;
  const ps = `
$base = '${base}'
$out = @()
foreach ($k in (Get-ChildItem "Registry::$base" -ErrorAction SilentlyContinue)) {
  $name = $k.PSChildName
  if ($name -eq 'NonPackaged') { continue }
  $vals = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
  $start = $null; $stop = $null
  if ($vals.LastUsedTimeStart) { $start = [DateTime]::FromFileTime($vals.LastUsedTimeStart).ToString('o') }
  if ($vals.LastUsedTimeStop) { $stop = [DateTime]::FromFileTime($vals.LastUsedTimeStop).ToString('o') }
  $out += @{ App = $name; Value = $vals.Value; LastStart = $start; LastStop = $stop }
}
$out | ConvertTo-Json -Depth 2 -Compress
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 30000);
  if (err) return { available: false, reason: `Could not read ${capability} access history.` };
  try {
    let arr = JSON.parse(stdout);
    if (!arr) return { available: true, capability, apps: [] };
    if (!Array.isArray(arr)) arr = [arr];
    return {
      available: true, capability,
      apps: arr.map((a) => ({
        name: a.App,
        allowed: a.Value === 'Allow',
        lastStart: a.LastStart || null,
        lastStop: a.LastStop || null,
        used: !!(a.LastStart || a.LastStop),
      })),
      note: 'Windows logs the last use per app. It does not log every single access — an app with no timestamp may still have used the device; Windows just didn\'t record it.',
    };
  } catch (e) {
    return { available: false, reason: 'Access history came back unreadable.' };
  }
}

async function allHistory() {
  const [mic, cam] = await Promise.all([accessHistory('microphone'), accessHistory('webcam')]);
  return { microphone: mic, webcam: cam };
}

module.exports = { accessHistory, allHistory, ALLOWED_CAPABILITIES };
