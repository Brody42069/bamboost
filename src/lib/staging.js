'use strict';
/**
 * staging.js — Startup staging.
 *
 * The problem: ten apps all launching at login makes boot feel slow.
 * The honest fix: delay the non-essential ones so Windows finishes
 * booting first, then they start one by one.
 *
 * How it works (no admin rights needed, no scheduled tasks):
 *   1. The user picks a startup app and a delay (30–60s).
 *   2. BamBoost disables that app's normal startup entry (with the
 *      usual recorded backup) and records the app in its staged list.
 *   3. BamBoost itself runs at startup (only if the user enables
 *      "Run BamBoost at startup"). On launch it waits the configured
 *      delay, then launches each staged app.
 *   4. The measured boot-time improvement shows up on the Performance
 *      page from the real event-log boot durations, before vs after.
 *
 * If BamBoost is not set to run at startup, staged apps simply do not
 * launch — BamBoost says so on the page instead of pretending otherwise.
 */

const { execFile } = require('child_process');
const path = require('path');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 15000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

function launch(command) {
  // command: { path, args } — launched detached, BamBoost does not wait.
  // execFile without a callback emits an async 'error' event if the exe
  // is missing or moved; with no listener that event is unhandled and
  // crashes the main process — at login, since staged launches run
  // automatically at sign-in. So the result waits for the spawn itself:
  // 'spawn' means the program really started, 'error' means it did not,
  // and that resolves { ok: false } instead of crashing. (Resolving
  // immediately after execFile returns would be wrong — the error only
  // arrives on the next tick, after an ok:true had already been sent.)
  // stdio is ignored so a chatty child can never block on a full pipe
  // while BamBoost has already let go of it.
  return new Promise((resolve) => {
    let child;
    try {
      if (!command || typeof command.path !== 'string' || !command.path) {
        resolve({ ok: false, error: 'No program path to launch.' });
        return;
      }
      child = execFile(command.path, command.args || [], { windowsHide: true, detached: true, stdio: 'ignore' });
    } catch (e) {
      resolve({ ok: false, error: e.message });
      return;
    }
    // Kept attached for the child's whole life: a later error must never
    // become an unhandled 'error' event either. resolve() is a no-op
    // once the promise has settled.
    child.on('error', (e) => resolve({ ok: false, error: e.message }));
    child.once('spawn', () => {
      child.unref();
      resolve({ ok: true });
    });
  });
}

/**
 * The delay for one staged app, in seconds. 0 is a real delay ("launch
 * immediately"), not "no value given" — only a missing/invalid value
 * falls back to 45.
 */
function delaySecFor(app) {
  const d = app && app.delaySec != null ? Number(app.delaySec) : 45;
  if (!Number.isFinite(d) || d < 0) return 45;
  return d;
}

/** Run the staged launches for this boot. Returns a log of what happened. */
async function runStaged(stagedApps, log) {
  const results = [];
  const timers = [];
  for (const app of stagedApps) {
    const delaySec = delaySecFor(app);
    const delayMs = delaySec * 1000;
    timers.push(new Promise((resolve) => {
      setTimeout(async () => {
        const res = await launch({ path: app.command, args: app.args || [] });
        const entry = { name: app.name, delaySec, ok: res.ok, error: res.error || null, at: new Date().toISOString() };
        results.push(entry);
        if (log) log(entry);
        resolve(entry);
      }, delayMs);
    }));
  }
  await Promise.all(timers);
  return results;
}

/** Is BamBoost itself set to run at startup? (HKCU Run key) */
async function bamboostAutoStart() {
  if (process.platform !== 'win32') return { available: false, reason: 'Startup entries are managed differently on this system.' };
  const { stdout } = await execFileP('reg', ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', '/v', 'BamBoost']);
  return { available: true, enabled: /BamBoost\s+REG_SZ/i.test(stdout) };
}

async function setBamboostAutoStart(enable, exePath) {
  if (process.platform !== 'win32') return { ok: false, error: 'Startup entries are managed differently on this system.' };
  if (enable) {
    const target = exePath || process.execPath;
    const { err, stderr } = await execFileP('reg', ['add', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', '/v', 'BamBoost', '/t', 'REG_SZ', '/d', `"${target}"`, '/f']);
    if (err) return { ok: false, error: (stderr || 'Failed to add the startup entry.').trim() };
    return { ok: true, enabled: true };
  }
  const { err, stderr } = await execFileP('reg', ['delete', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', '/v', 'BamBoost', '/f']);
  if (err) return { ok: false, error: (stderr || 'Failed to remove the startup entry.').trim() };
  return { ok: true, enabled: false };
}

module.exports = { runStaged, launch, delaySecFor, bamboostAutoStart, setBamboostAutoStart };
