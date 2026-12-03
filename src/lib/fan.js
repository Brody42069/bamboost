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
 *
 * "Sustained" means the CPU has read >= 90 °C continuously for at
 * least 60 seconds (M29): one instant spike — a brief boost, a sensor
 * glitch — is not danger. The probe is called on demand (fan page,
 * temp history), so the window is tracked across calls in module state;
 * a reading below 90 °C, or no reading at all, resets it.
 */

const { runPs } = require('./powershell');
const si = require('systeminformation');
const { timedSi } = require('./telemetry');
const programs = require('./programs');

const VENDOR_TOOLS = [
  { name: 'Dell Power Manager', match: 'dell power manager' },
  { name: 'Lenovo Vantage', match: 'lenovo vantage' },
  { name: 'HP Command Center', match: 'hp command center' },
  { name: 'ASUS Armoury Crate', match: 'armoury crate' },
  { name: 'MSI Center', match: 'msi center' },
  { name: 'Acer Care Center', match: 'acer care center' },
];

// M29: when the CPU first read >= 90 °C (null = not hot right now).
// Danger needs 60 s of continuous heat, not one spike.
const DANGER_SUSTAINED_MS = 60 * 1000;
let hotSince = null;

// Whether any WMI fan class exists never changes while the app runs,
// so probe it once per session instead of cold-starting a
// powershell.exe on every fan-page visit.
let _wmiFanCache = null; // null = not probed yet

async function probe() {
  const temps = await timedSi(si.cpuTemperature()).catch(() => ({ main: null, cores: [] }));
  const hot = temps.main != null && temps.main >= 90;
  const now = Date.now();
  if (hot) {
    if (hotSince == null) hotSince = now;
  } else {
    hotSince = null;
  }
  const hotForSec = hotSince != null ? Math.round((now - hotSince) / 1000) : 0;
  const danger = hot && hotSince != null && (now - hotSince) >= DANGER_SUSTAINED_MS;
  let wmiFan = false;
  if (process.platform === 'win32') {
    // Probe for any WMI fan class. Most consumer laptops expose none.
    // Runs through the shared shell (src/lib/powershell.js) and is
    // cached for the session — a fan class cannot appear or disappear
    // at runtime.
    if (_wmiFanCache == null) {
      const stdout = await runPs(`Get-CimInstance -Namespace root/WMI -ClassName MSFan_Control -ErrorAction SilentlyContinue | Select-Object -First 1 | ConvertTo-Json -Compress`, { timeoutMs: 10000 });
      _wmiFanCache = !!(stdout || '').trim() && !/null/i.test((stdout || '').trim());
    }
    wmiFan = _wmiFanCache;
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
    danger,
    // Hot right now, but not yet sustained — the UI can say so honestly
    // instead of either crying wolf or staying silent.
    hotNow: hot,
    hotForSec,
  };
}

module.exports = { probe, DANGER_SUSTAINED_MS, _resetHotSince: () => { hotSince = null; } };
