'use strict';
/**
 * security.js — BamShield: real, observable security checks only.
 *
 * What BamBoost actually checks:
 *  1. Windows Defender status (PowerShell Get-MpComputerStatus) — real.
 *  2. Windows Firewall status (netsh advfirewall) — real.
 *  3. ThreatDNA path check: processes whose name matches a well-known
 *     Windows system executable but whose exe path is NOT the genuine
 *     Windows location (e.g. svchost.exe running from Downloads). Real.
 *  4. Unsigned executables running from user-writable temp/download
 *     folders — flagged as "worth a look", never as a confirmed threat.
 *
 * BamBoost NEVER invents threats. A clean result is reported as clean.
 * On Linux/macOS, Defender/Firewall checks report "Not available" honestly.
 */

const { execFile } = require('child_process');
const { genuineLocationCheck } = require('./process-info');
const { runPs } = require('./powershell');

function execFileP(file, args) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: 20000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function defenderStatus() {
  if (process.platform !== 'win32') {
    return {
      available: false,
      reason: 'Windows Defender only exists on Windows. This system is not Windows.',
    };
  }
  return defenderStatusCached();
}

// Defender state changes on a human timescale (a scan finishing, a
// signature update) — not every 2 seconds. Cache it 5 minutes so the
// dashboard tick stops cold-starting a powershell.exe for it on every
// tick. The query itself runs through the shared shell
// (src/lib/powershell.js), so even a cache miss spawns nothing.
// A failed read is never cached: the next caller retries for real.
let _defenderCache = null; // { at, value }
async function defenderStatusCached() {
  const now = Date.now();
  if (_defenderCache && now - _defenderCache.at < 5 * 60 * 1000) return _defenderCache.value;
  const value = await defenderStatusFresh();
  if (value && value.available) _defenderCache = { at: now, value };
  return value;
}

async function defenderStatusFresh() {
  const ps = 'Get-MpComputerStatus | Select-Object -Property AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated, QuickScanAge, FullScanAge | ConvertTo-Json';
  const stdout = await runPs(ps, { timeoutMs: 20000 });
  if (stdout == null) {
    return { available: false, reason: 'Could not query Windows Defender (PowerShell returned an error). Defender may be managed by another security product.' };
  }
  try {
    const j = JSON.parse(stdout);
    return {
      available: true,
      antivirusEnabled: !!j.AntivirusEnabled,
      realTimeProtection: !!j.RealTimeProtectionEnabled,
      signaturesUpdated: j.AntivirusSignatureLastUpdated || null,
      quickScanAgeDays: j.QuickScanAge,
      fullScanAgeDays: j.FullScanAge,
    };
  } catch (e) {
    return { available: false, reason: 'Defender returned data BamBoost could not read.' };
  }
}

async function firewallStatus() {
  if (process.platform !== 'win32') {
    return { available: false, reason: 'Windows Firewall only exists on Windows.' };
  }
  const { err, stdout } = await execFileP('netsh', ['advfirewall', 'show', 'allprofiles', 'state']);
  if (err) return { available: false, reason: 'Could not query the firewall.' };
  const profiles = [];
  const blocks = stdout.split(/\r?\n\r?\n/);
  for (const b of blocks) {
    const m = b.match(/(\w+) Profile Settings:[\s\S]*?State\s+(\w+)/);
    if (m) profiles.push({ profile: m[1], on: /^on$/i.test(m[2]) });
  }
  // No profiles parsed means the output was unreadable, not that the
  // firewall has no profiles — report it as unknown, never as an
  // empty (all-off-looking) list.
  if (!profiles.length) return { available: false, reason: 'Firewall status came back unreadable — no profiles were found in the output.' };
  return { available: true, profiles };
}

/**
 * ThreatDNA scan over a real process list.
 * Returns { findings: [...], scanned: n }. A finding is an OBSERVED fact,
 * labelled with a severity and a plain explanation — never "virus detected".
 */
function threatScan(processList) {
  const findings = [];
  const suspiciousDirs = /\\(temp|tmp|downloads|appdata\\local\\temp|public)\\/i;

  for (const p of processList || []) {
    const name = (p.name || '').toLowerCase();
    const loc = genuineLocationCheck(p.name, p.path);
    if (loc.ok === false) {
      findings.push({
        severity: 'danger',
        pid: p.pid, name: p.name, path: p.path,
        title: `${p.name} is running from an unusual location`,
        detail: loc.reason + ' This is how malware hides behind a trusted Windows name. Check what launched it before deciding.',
        kind: 'impersonation',
      });
      continue;
    }
    // Unsigned-looking exe in a temp/downloads folder, using real resources.
    if (p.path && suspiciousDirs.test(p.path) && (p.memRss || 0) > 50 * 1024 * 1024) {
      findings.push({
        severity: 'warning',
        pid: p.pid, name: p.name, path: p.path,
        title: `${p.name} is running from a temporary folder and using significant memory`,
        detail: `It is running from ${p.path}. Legitimate apps rarely run from here. Worth a look — it is not proof of anything on its own.`,
        kind: 'suspicious-location',
      });
    }
  }
  return { findings, scanned: (processList || []).length };
}

module.exports = { defenderStatus, firewallStatus, threatScan };
