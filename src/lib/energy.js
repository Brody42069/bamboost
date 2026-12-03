'use strict';
/**
 * energy.js — Energy Report.
 *
 * Shows what actually drains your battery — per app, per day.
 *
 * Real data (Windows): `powercfg /batteryreport` writes an XML/HTML
 * report with real battery usage per app over the last days. BamBoost
 * parses the XML version directly (no browser needed) and ranks apps by
 * energy used. It also reads the current power plan and the battery
 * wear numbers from systeminformation.
 *
 * Catch: the battery report only covers the last 3 days of history and
 * only counts battery (not plugged-in) use. The feature says so — the
 * numbers are real, the window is limited.
 */

const { execFile } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const os = require('os');
const si = require('systeminformation');
const { timedSi } = require('./telemetry');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 60000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function batteryReport() {
  if (process.platform !== 'win32') return { available: false, reason: 'The battery report is a Windows feature (powercfg).' };
  // M42: the old code always wrote to the same temp file, so two runs
  // could clash or overwrite each other. Each run now gets its own
  // unique file (timestamp + random suffix) and the file is removed
  // after it is read, so nothing is left behind in the temp folder.
  const out = path.join(os.tmpdir(), `bamboost-battery-report-${Date.now()}-${crypto.randomBytes(4).toString('hex')}.xml`);
  const { err } = await execFileP('powercfg', ['/batteryreport', '/output', out, '/xml']);
  if (err) return { available: false, reason: 'powercfg could not generate a battery report.' };
  let xml;
  try { xml = fs.readFileSync(out, 'utf8'); } catch (e) { return { available: false, reason: 'Battery report file could not be read.' }; }
  finally { try { fs.unlinkSync(out); } catch (e) { /* best-effort cleanup */ } }
  // Parse <EnergyConsumption> entries: <Process Name="..." Energy="..."/> (mWh)
  const perApp = new Map();
  const re = /<[^>]*Name="([^"]+)"[^>]*Energy="(\d+)"[^>]*>/g;
  let m;
  while ((m = re.exec(xml))) {
    const name = m[1], energy = parseInt(m[2], 10);
    perApp.set(name, (perApp.get(name) || 0) + energy);
  }
  const ranked = [...perApp.entries()]
    .map(([name, mwh]) => ({ name, mwh }))
    .sort((a, b) => b.mwh - a.mwh)
    .slice(0, 15);
  // Battery wear from systeminformation.
  let battery = null;
  try {
    const b = await timedSi(si.battery());
    battery = { hasBattery: b.hasBattery, percent: b.percent, maxCapacity: b.maxCapacity, designedCapacity: b.designedCapacity, cycleCount: b.cycleCount };
  } catch (e) { /* ignore */ }
  return {
    available: true,
    apps: ranked,
    battery,
    note: 'Covers battery-powered use over the last 3 days (that is how far the Windows battery report reaches). Plugged-in use is not counted — Windows does not track it.',
  };
}

module.exports = { batteryReport };
