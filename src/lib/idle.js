'use strict';
/**
 * idle.js — "only scan when it won't bother you" checks.
 *
 * A scheduled scan may run ONLY when ALL of these are true:
 *   1. The machine is idle (no keyboard/mouse input for 5+ minutes).
 *   2. No fullscreen app or game is in the foreground.
 *   3. The PC is NOT on battery power.
 *
 * Windows: last-input via user32 GetLastInputInfo, fullscreen via
 * GetForegroundWindow + GetWindowRect vs the primary screen size.
 * Linux: falls back to "not idle" honestly — BamBoost will not claim
 * to know the idle state when it cannot measure it.
 */

const { execFile } = require('child_process');
const si = require('systeminformation');
const { timedSi } = require('./telemetry');

function execFileP(file, args) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: 15000 }, (err, stdout) => {
      resolve({ err, stdout: stdout || '' });
    });
  });
}

const IDLE_THRESHOLD_MS = 5 * 60 * 1000; // 5 minutes without input

async function windowsIdleInfo() {
  const ps = `
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class U {
  [StructLayout(LayoutKind.Sequential)] public struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }
  [DllImport("user32.dll")] public static extern bool GetLastInputInfo(ref LASTINPUTINFO p);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
  [DllImport("user32.dll")] public static extern int GetSystemMetrics(int n);
}
'@;
$li = New-Object U+LASTINPUTINFO; $li.cbSize = 8
[U]::GetLastInputInfo([ref]$li) | Out-Null
$tick = [Environment]::TickCount
$idleMs = ($tick - $li.dwTime) -band 0xFFFFFFFF
$hwnd = [U]::GetForegroundWindow()
$r = New-Object U+RECT
[U]::GetWindowRect($hwnd, [ref]$r) | Out-Null
$sw = [U]::GetSystemMetrics(0); $sh = [U]::GetSystemMetrics(1)
$fs = ($r.Left -le 0 -and $r.Top -le 0 -and $r.Right -ge $sw -and $r.Bottom -ge $sh)
@{ idleMs = $idleMs; fullscreen = $fs } | ConvertTo-Json
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps]);
  if (err) return { available: false, reason: 'Could not read input/fullscreen state.' };
  try {
    const j = JSON.parse(stdout);
    return { available: true, idleMs: j.idleMs, fullscreen: !!j.fullscreen };
  } catch (e) {
    return { available: false, reason: 'Idle state returned unreadable data.' };
  }
}

async function onBattery() {
  try {
    const bat = await timedSi(si.battery());
    if (!bat.hasBattery) return { onBattery: false, hasBattery: false };
    return { onBattery: !bat.isCharging && !bat.acConnected, hasBattery: true, percent: bat.percent };
  } catch (e) {
    // M31: a failed battery read is UNKNOWN, not "plugged in". The old
    // code returned onBattery: false here, so the scan gate treated an
    // unreadable battery as plugged-in and ran scans on battery (fail-
    // open). Unknown battery state now blocks the scan (fail closed).
    return { onBattery: null, hasBattery: null, unknown: true, reason: 'Battery state could not be read: ' + e.message };
  }
}

/** Returns { ok, reasons[] } — ok only when a scan is allowed right now. */
async function scanAllowed() {
  const reasons = [];
  if (process.platform !== 'win32') {
    return { ok: false, reasons: ['Idle detection is only implemented on Windows.'] };
  }
  const [idle, batt] = await Promise.all([windowsIdleInfo(), onBattery()]);
  if (!idle.available) {
    reasons.push(idle.reason);
  } else {
    if (idle.idleMs < IDLE_THRESHOLD_MS) reasons.push(`Last input ${Math.round(idle.idleMs / 1000)}s ago — need 5 minutes idle.`);
    if (idle.fullscreen) reasons.push('A fullscreen app or game is in the foreground.');
  }
  if (batt.unknown) reasons.push(batt.reason || 'Battery state could not be read — scans wait until it can be checked.');
  else if (batt.hasBattery && batt.onBattery) reasons.push(`On battery power (${batt.percent}%). Scans wait until plugged in.`);
  return { ok: reasons.length === 0, reasons };
}

module.exports = { scanAllowed, windowsIdleInfo, onBattery, IDLE_THRESHOLD_MS };
