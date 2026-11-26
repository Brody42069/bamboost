'use strict';
/**
 * usage.js — App usage insights.
 *
 * Real usage data, with the source labelled on every number:
 *   - UserAssist registry (HKCU ...\Explorer\UserAssist\<guid>\Count):
 *     Windows records launch counts and last-run times for apps launched
 *     from Explorer. Values are ROT13-encoded; the count binary holds a
 *     run count and a FILETIME last-execution.
 *   - Prefetch (*.pf in C:\Windows\Prefetch): last run time per
 *     executable, from the file itself.
 *
 * "You haven't opened this in 90 days" only appears when a real
 * last-run time exists and is older than 90 days. Apps with no data
 * say "usage unknown" — never a guess.
 */

const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

function rot13(s) {
  return s.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function filetimeToDate(ftLow, ftHigh) {
  // FILETIME: 100ns ticks since 1601-01-01.
  try {
    const ft = BigInt(ftHigh) * 4294967296n + BigInt(ftLow);
    if (ft === 0n) return null;
    const ms = Number((ft - 116444736000000000n) / 10000n);
    const d = new Date(ms);
    return isNaN(d.getTime()) ? null : d;
  } catch (e) { return null; }
}

async function userAssist() {
  if (process.platform !== 'win32') return { available: false, reason: 'Usage tracking (UserAssist) is a Windows feature.' };
  const ps = `
$base = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist'
$out = @()
foreach ($guid in (Get-ChildItem $base -ErrorAction SilentlyContinue)) {
  $countKey = Join-Path $guid.PSPath 'Count'
  foreach ($v in (Get-Item $countKey -ErrorAction SilentlyContinue).Property) {
    $bytes = (Get-ItemProperty $countKey -Name $v -ErrorAction SilentlyContinue).$v
    if ($null -eq $bytes -or $bytes.Length -lt 72) { continue }
    $runs = [BitConverter]::ToInt32($bytes, 4)
    $ftLow = [BitConverter]::ToUInt32($bytes, 60)
    $ftHigh = [BitConverter]::ToUInt32($bytes, 64)
    $out += @{ Name = $v; Runs = $runs; FtLow = $ftLow; FtHigh = $ftHigh }
  }
}
$out | ConvertTo-Json -Depth 2 -Compress
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 30000);
  if (err) return { available: false, reason: 'Could not read UserAssist data.' };
  try {
    let arr = JSON.parse(stdout);
    if (!arr) return { available: true, apps: [] };
    if (!Array.isArray(arr)) arr = [arr];
    const apps = arr
      .filter((a) => a.Runs > 0)
      .map((a) => {
        const decoded = rot13(a.Name);
        const lastRun = filetimeToDate(a.FtLow, a.FtHigh);
        // Name is usually a path like C:\...\app.exe — keep the file name.
        const base = decoded.split('\\').pop() || decoded;
        return { name: base, path: decoded, runs: a.Runs, lastRun: lastRun ? lastRun.toISOString() : null, source: 'UserAssist' };
      })
      .sort((a, b) => (b.runs || 0) - (a.runs || 0));
    return { available: true, apps };
  } catch (e) {
    return { available: false, reason: 'UserAssist data came back unreadable.' };
  }
}

function prefetch() {
  if (process.platform !== 'win32') return { available: false, reason: 'Prefetch is a Windows feature.' };
  const dir = 'C:\\Windows\\Prefetch';
  let files = [];
  try { files = fs.readdirSync(dir).filter((f) => f.toLowerCase().endsWith('.pf')); } catch (e) {
    return { available: false, reason: 'Prefetch folder could not be read (admin rights may be needed).' };
  }
  const apps = files.map((f) => {
    const full = path.join(dir, f);
    let lastRun = null;
    try {
      // Prefetch v26+ last-run FILETIMEs live at offset 0x80 (8 bytes each).
      const buf = fs.readFileSync(full);
      if (buf.length >= 0x88) {
        const low = buf.readUInt32LE(0x80);
        const high = buf.readUInt32LE(0x84);
        const d = filetimeToDate(low, high);
        if (d) lastRun = d.toISOString();
      }
      if (!lastRun) lastRun = fs.statSync(full).mtime.toISOString();
    } catch (e) { /* unreadable entry */ }
    const name = f.replace(/-[0-9A-F]+\.pf$/i, '').replace(/\.pf$/i, '');
    return { name, runs: null, lastRun, source: 'Prefetch' };
  });
  return { available: true, apps };
}

module.exports = { userAssist, prefetch };
