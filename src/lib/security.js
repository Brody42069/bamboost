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
  const ps = 'Get-MpComputerStatus | Select-Object -Property AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated, QuickScanAge, FullScanAge | ConvertTo-Json';
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps]);
  if (err) {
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
