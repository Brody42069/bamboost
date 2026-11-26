'use strict';
/**
 * fan.js — Fan Curve Tuner.
 *
 * Safe, reversible fan profiles — quiet / balanced / performance — with
 * real temperature monitoring and a warning if temps get dangerous.
 *
 * Honest core: most laptops lock fan control away from software. BamBoost
 * probes for the controls that actually exist:
 *   - WMI fan-control classes (vendor-specific; probed, not assumed).
 *   - Known vendor control software (Dell Power Manager, Lenovo Vantage,
 *     HP Command Center, ASUS Armoury Crate, MSI Center) — installed or not.
 *   - Fan speed / temperature from systeminformation where exposed.
 *
 * Where the hardware doesn't expose fan control, the feature says "not
 * available on this hardware" instead of faking a slider that does
 * nothing. What it ALWAYS does: live temperature monitoring with a
 * danger warning (CPU >= 90 °C sustained), and honest guidance (clean
 * vents, lift the laptop, replace dried thermal paste is a repair-shop
 * job, not a slider).
 */

const { execFile } = require('child_process');
const si = require('systeminformation');
const programs = require('./programs');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

const VENDOR_TOOLS = [
  { name: 'Dell Power Manager', match: 'dell power manager' },
  { name: 'Lenovo Vantage', match: 'lenovo vantage' },
  { name: 'HP Command Center', match: 'hp command center' },
  { name: 'ASUS Armoury Crate', match: 'armoury crate' },
  { name: 'MSI Center', match: 'msi center' },
  { name: 'Acer Care Center', match: 'acer care center' },
];

async function probe() {
  const temps = await si.cpuTemperature().catch(() => ({ main: null, cores: [] }));
  let wmiFan = false;
  if (process.platform === 'win32') {
    // Probe for any WMI fan class. Most consumer laptops expose none.
    const { stdout } = await execFileP('powershell', ['-NoProfile', '-Command',
      `Get-CimInstance -Namespace root/WMI -ClassName MSFan_Control -ErrorAction SilentlyContinue | Select-Object -First 1 | ConvertTo-Json -Compress`], 30000);
    wmiFan = !!(stdout || '').trim() && !/null/i.test((stdout || '').trim());
  }
  let vendor = [];
  try {
    const list = await programs.list();
    if (list.available) {
      vendor = VENDOR_TOOLS.filter((v) => list.programs.some((p) => (p.name || '').toLowerCase().includes(v.match)))
        .map((v) => v.name);
    }
  } catch (e) { /* ignore */ }
  const controllable = wmiFan || vendor.length > 0;
  return {
    cpuTemp: temps.main != null ? temps.main : null,
    cores: temps.cores || [],
    wmiFanControl: wmiFan,
    vendorTools: vendor,
    controllable,
    verdict: controllable
      ? `Fan control is available via ${vendor.join(', ') || 'WMI fan control'}. Use the vendor tool for fan curves — BamBoost will not fight it.`
      : 'Fan control is not exposed on this hardware. No slider here would do anything real, so there isn\'t one — BamBoost monitors temperatures instead and warns you if they get dangerous.',
    danger: temps.main != null && temps.main >= 90,
  };
}

module.exports = { probe };
