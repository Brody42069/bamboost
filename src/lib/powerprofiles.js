'use strict';
/**
 * powerprofiles.js — Per-App Power Profiles.
 *
 * Lets you set a power plan per app — e.g. games get High Performance,
 * browsers get Power Saver when on battery.
 *
 * Real mechanism (Windows): `powercfg /setactive <GUID>` switches the
 * system power plan. BamBoost watches the foreground process and, when
 * a watched app is in front, switches to its assigned plan; when it
 * leaves the foreground, BamBoost switches back to the plan that was
 * active before. Only the plan changes — never a process.
 *
 * Plans are listed from the real system (`powercfg /list`). If the
 * machine is a desktop with no battery, the feature says the benefit is
 * mostly for laptops.
 */

const { execFile } = require('child_process');

/** A Windows power-plan GUID: 8-4-4-4-12 hex digits. */
const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function listPlans() {
  if (process.platform !== 'win32') return { available: false, reason: 'Power plans are a Windows feature.' };
  const { err, stdout } = await execFileP('powercfg', ['/list']);
  if (err) return { available: false, reason: 'Could not list power plans.' };
  const plans = [];
  const re = /Power Scheme GUID: ([0-9a-f-]+) \(([^)]+)\)(\s*\*)?/gi;
  let m;
  while ((m = re.exec(stdout || ''))) {
    plans.push({ guid: m[1], name: m[2], active: !!m[3] });
  }
  return { available: true, plans };
}

async function setActive(guid) {
  // M39: validate the GUID first — powercfg rejects a bad one with a
  // generic error, so a bad string now gets a plain answer naming the
  // GUID instead of a cryptic tool failure. (Checked before the platform
  // guard: a bad GUID is bad on any platform.)
  if (typeof guid !== 'string' || !GUID_RE.test(guid)) {
    return { ok: false, error: `That is not a valid power-plan GUID: ${String(guid)}. Pick a plan from the list instead of typing one.` };
  }
  if (process.platform !== 'win32') return { ok: false, error: 'Windows only.' };
  const { err } = await execFileP('powercfg', ['/setactive', guid]);
  if (err) return { ok: false, error: 'Could not switch power plan.' };
  return { ok: true };
}

async function activePlan() {
  const { available, plans } = await listPlans();
  if (!available) return null;
  return plans.find((p) => p.active) || null;
}

module.exports = { listPlans, setActive, activePlan };
