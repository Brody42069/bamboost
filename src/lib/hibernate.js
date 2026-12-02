'use strict';
/**
 * hibernate.js — Smart Hibernation.
 *
 * Learns when you stop using the laptop and hibernates instead of
 * sleeping on long idle, saving battery — and wakes fast.
 *
 * How: BamBoost records when the PC goes idle each day (from the same
 * last-input signal the idle gate uses). After a week it knows your
 * usual "stopped for the night" time. When the PC has been idle longer
 * than your threshold during those hours, it hibernates (`shutdown /h`)
 * instead of staying in sleep.
 *
 * Fully reversible (one toggle), user-controlled, and it checks first:
 * hibernation needs free disk space roughly equal to RAM, and the
 * feature must actually be available (`powercfg /a`). If the drive is
 * too full or hibernation is off, it says so and stays on sleep.
 */

const { execFile } = require('child_process');
const si = require('systeminformation');
const { timedSi } = require('./telemetry');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

/**
 * Is Hibernate available, from raw `powercfg /a` output?
 *
 * powercfg lists the states under two section headers — "The following
 * sleep states are available on this system:" and "The following sleep
 * states are not available on this system:". "Not available" appears
 * only in the second header, never on the Hibernate line itself, so the
 * old check (look for "hibernate" anywhere, then look for "not
 * available" on the same line) passed whenever the word appeared at
 * all. Split at the "not available" header and test which section
 * Hibernate sits in. If there is no "not available" section, everything
 * listed is available.
 */
function parseHibernateAvailable(out) {
  const text = out || '';
  const lines = text.split(/\r?\n/);
  const headerIdx = lines.findIndex((l) => /not available/i.test(l));
  const availableLines = headerIdx === -1 ? lines : lines.slice(0, headerIdx);
  const unavailableLines = headerIdx === -1 ? [] : lines.slice(headerIdx + 1);
  const inAvailable = availableLines.some((l) => /hibernate/i.test(l));
  const inUnavailable = unavailableLines.some((l) => /^\s*hibernate\b/i.test(l));
  return inAvailable && !inUnavailable;
}

async function availability() {
  if (process.platform !== 'win32') return { available: false, reason: 'Hibernation control is a Windows feature.' };
  const { err, stdout } = await execFileP('powercfg', ['/a']);
  if (err) return { available: false, reason: 'Could not check hibernation support.' };
  const out = stdout || '';
  const hibernateOk = parseHibernateAvailable(out);
  const mem = await timedSi(si.mem()).catch(() => null);
  const disks = await timedSi(si.fsSize()).catch(() => []);
  const sysDisk = disks.find((d) => d.mount === 'C:' || d.mount === 'C:\\') || disks[0];
  const ramGB = mem ? mem.total / 1024 ** 3 : null;
  const freeGB = sysDisk ? sysDisk.available / 1024 ** 3 : null;
  const spaceOk = ramGB != null && freeGB != null ? freeGB >= ramGB : null;
  return {
    available: true,
    hibernateSupported: hibernateOk,
    ramGB: ramGB != null ? Math.round(ramGB * 10) / 10 : null,
    freeGB: freeGB != null ? Math.round(freeGB * 10) / 10 : null,
    spaceOk,
    reason: !hibernateOk ? 'Hibernation is not available on this PC (it may be disabled in the BIOS or by policy).'
      : spaceOk === false ? `Not enough free disk space: hibernation needs about ${Math.round(ramGB)} GB free (your RAM size) and only ${Math.round(freeGB)} GB is free.`
      : null,
  };
}

async function hibernateNow() {
  if (process.platform !== 'win32') return { ok: false, error: 'Hibernation is a Windows feature.' };
  const avail = await availability();
  if (!avail.hibernateSupported) return { ok: false, error: avail.reason };
  if (avail.spaceOk === false) return { ok: false, error: avail.reason };
  return new Promise((resolve) => {
    execFile('shutdown', ['/h'], { windowsHide: true }, (err) => {
      resolve(err ? { ok: false, error: err.message } : { ok: true });
    });
  });
}

/** Learn the usual "stopped for the night" hour from idle history. */
function learnNightHour(idleHistory) {
  // idleHistory: [{ date, idleStartHour }] — hour the PC went idle for the night.
  if (!idleHistory || idleHistory.length < 3) return null;
  // M32: hours wrap around midnight, so a plain median lies — 23, 0, 1
  // used to give 1 instead of 0. Use a circular mean: each hour is a
  // point on a 24-hour clock, and the mean direction is the usual hour.
  const hours = idleHistory
    .map((h) => h.idleStartHour)
    .filter((h) => Number.isInteger(h) && h >= 0 && h < 24);
  if (hours.length < 3) return null;
  let sin = 0, cos = 0;
  for (const h of hours) {
    const a = (h / 24) * 2 * Math.PI;
    sin += Math.sin(a); cos += Math.cos(a);
  }
  // A near-zero resultant means the hours are spread all around the
  // clock — there is no "usual" hour to learn.
  if (Math.hypot(sin, cos) < 0.5) return null;
  const mean = Math.atan2(sin / hours.length, cos / hours.length);
  return ((Math.round((mean / (2 * Math.PI)) * 24) % 24) + 24) % 24;
}

module.exports = { availability, hibernateNow, learnNightHour, parseHibernateAvailable };
