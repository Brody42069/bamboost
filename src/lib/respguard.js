'use strict';
/**
 * respguard.js — ProBalance-style responsiveness guard.
 *
 * An always-on watcher that samples every 5 seconds (slower when the
 * window is hidden and the machine idle — see main.js startRespGuard,
 * up to 60 s in the deep tier). The instant a BACKGROUND process hogs
 * the CPU, it lowers that process's priority so the PC stays smooth;
 * when the process calms down, its priority is restored. On by
 * default, logged, one toggle in Control Centre.
 *
 * Safety rules (the same as Boost Mode):
 *  - Never touches protected system processes, the foreground app, or
 *    browsers/games/launchers.
 *  - Only lowers to Below Normal — the process keeps running, it just gets
 *    CPU time after everything else. Nothing is suspended or killed.
 *  - A process must hog the CPU for 2 consecutive samples before acting
 *    (no flapping on a one-second spike). A sample below the hog line
 *    breaks the streak — two busy moments hours apart are not consecutive.
 *  - The process's original priority is recorded before lowering, and
 *    restore puts that exact priority back — never a guessed Normal.
 *  - If a restore fails, the entry is kept and retried on the next calm
 *    sample; a process is never forgotten while it is still slowed down.
 *  - Every action is logged with the numbers, and the UI shows the log.
 */

const { execFile } = require('child_process');
const { isProtected } = require('./process-info');

const NEVER_GUARD = /^(steam|discord|chrome|firefox|msedge|opera|brave|epicgameslauncher|battle\.net|origin|ubisoft|valorant|valorant-win64-shipping|fortnite|fortniteclient-win64-shipping|minecraft|bamboost|electron|explorer|dwm)\.exe$/i;
const HOG_CPU = 60;      // % CPU sustained = hogging
const CALM_CPU = 20;     // % CPU = calm again
const SAMPLES_TO_ACT = 2;
// Adaptive polling (perf sprint, 2026-12-02): samples can now be up
// to 60 s apart when the window is hidden and the machine idle. Two
// hog samples only count as ONE sustained hog if they are close
// together in time — a process hogging for a moment, quiet for an
// hour, then hogging again is two separate moments, not a streak.
// At the normal 5 s cadence this window never bites (5 s << 180 s),
// so behaviour while the window is visible is unchanged.
const STREAK_WINDOW_MS = 3 * 60 * 1000;

const hot = new Map(); // pid -> { count, name, lowered, originalPriority, restoreFailedLogged }

function execFileP(file, args) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: 10000 }, (err) => resolve(!err));
  });
}

function execFileOut(file, args) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: 10000 }, (err, stdout) => resolve({ err, stdout: stdout || '' }));
  });
}

/** The process's current priority: Windows priority number, or Linux nice value. Null when it cannot be read. */
async function currentPriority(pid) {
  if (process.platform === 'win32') {
    const { err, stdout } = await execFileOut('wmic', ['process', 'where', `processid=${pid}`, 'get', 'priority']);
    if (err) return null;
    const m = /\b(\d+)\b/.exec((stdout || '').replace(/priority/i, ''));
    return m ? parseInt(m[1], 10) : null;
  }
  const { err, stdout } = await execFileOut('ps', ['-o', 'ni=', '-p', String(pid)]);
  if (err) return null;
  const n = parseInt((stdout || '').trim(), 10);
  return Number.isFinite(n) ? n : null;
}

async function lowerPriority(pid) {
  if (process.platform === 'win32') {
    return execFileP('wmic', ['process', 'where', `processid=${pid}`, 'call', 'setpriority', '16384']);
  }
  return execFileP('renice', ['-n', '10', '-p', String(pid)]);
}

/**
 * Restore a process's priority. `original` is the value recorded by
 * currentPriority() before lowering (Windows priority number, or Linux
 * nice value). When it could not be read, Normal (32) / nice 0 is the
 * documented fallback — the only guess in this module, and it is labelled
 * as one in the log entry.
 */
async function restorePriority(pid, original) {
  if (process.platform === 'win32') {
    const prio = Number.isFinite(original) ? original : 32;
    return execFileP('wmic', ['process', 'where', `processid=${pid}`, 'call', 'setpriority', String(prio)]);
  }
  const nice = Number.isFinite(original) ? original : 0;
  return execFileP('renice', ['-n', String(nice), '-p', String(pid)]);
}

/**
 * One tick. processList: [{ pid, name, cpu }]. foregroundNames: lowercased
 * exe names currently in front. Returns the actions taken this tick.
 */
async function tick(store, processList, foregroundNames) {
  const actions = [];
  const lowered = new Set();
  const seen = new Set();
  for (const p of processList || []) {
    if (!p.pid || p.pid <= 4) continue;
    seen.add(p.pid);
    if (isProtected(p.name)) continue;
    if (NEVER_GUARD.test(p.name || '')) continue;
    if ((foregroundNames || []).includes((p.name || '').toLowerCase())) continue;
    const cpu = p.cpu || 0;
    if (cpu >= HOG_CPU) {
      const entry = hot.get(p.pid) || { count: 0, name: p.name, lowered: false, originalPriority: undefined, lastHogAt: 0 };
      // A hog sample only extends the streak if the previous hog
      // sample was recent — see STREAK_WINDOW_MS above.
      if (entry.lastHogAt && Date.now() - entry.lastHogAt > STREAK_WINDOW_MS) entry.count = 0;
      entry.count += 1;
      entry.lastHogAt = Date.now();
      entry.name = p.name;
      hot.set(p.pid, entry);
      if (entry.count >= SAMPLES_TO_ACT && !entry.lowered) {
        // Record the original priority BEFORE lowering — restore puts
        // this exact value back, not a guessed Normal.
        if (entry.originalPriority === undefined) entry.originalPriority = await currentPriority(p.pid);
        const ok = await lowerPriority(p.pid);
        if (ok) {
          entry.lowered = true;
          const act = { ts: new Date().toISOString(), pid: p.pid, name: p.name, action: 'lowered', cpu: Math.round(cpu), originalPriority: entry.originalPriority != null ? entry.originalPriority : null };
          store.data.respLog.unshift(act);
          store.data.respLog = store.data.respLog.slice(0, 100);
          store.save();
          actions.push(act);
        }
      }
    } else if (cpu <= CALM_CPU) {
      const entry = hot.get(p.pid);
      if (entry && entry.lowered) {
        const ok = await restorePriority(p.pid, entry.originalPriority);
        if (ok) {
          const act = { ts: new Date().toISOString(), pid: p.pid, name: p.name, action: 'restored', cpu: Math.round(cpu), originalPriority: entry.originalPriority != null ? entry.originalPriority : null, restoredTo: entry.originalPriority != null ? entry.originalPriority : (process.platform === 'win32' ? 32 : 0), restoredToFallback: entry.originalPriority == null };
          store.data.respLog.unshift(act);
          store.data.respLog = store.data.respLog.slice(0, 100);
          store.save();
          actions.push(act);
          hot.delete(p.pid);
        } else {
          // Restore failed: KEEP the entry so the next calm sample
          // retries. Forgetting it here used to leave the process
          // slowed down forever with no retry and no record.
          if (!entry.restoreFailedLogged) {
            entry.restoreFailedLogged = true;
            const act = { ts: new Date().toISOString(), pid: p.pid, name: p.name, action: 'restore-failed', cpu: Math.round(cpu), detail: 'Priority could not be restored — the process is still slowed down and BamBoost will retry while it stays calm.' };
            store.data.respLog.unshift(act);
            store.data.respLog = store.data.respLog.slice(0, 100);
            store.save();
            actions.push(act);
          }
        }
      } else {
        hot.delete(p.pid);
      }
    } else {
      // Mid-range CPU (between CALM_CPU and HOG_CPU): neither a hog
      // sample nor a calm one. The streak is broken — two spikes hours
      // apart must not count as consecutive.
      const entry = hot.get(p.pid);
      if (entry) { entry.count = 0; entry.restoreFailedLogged = false; }
    }
    if (hot.get(p.pid) && hot.get(p.pid).lowered) lowered.add(p.pid);
  }
  // Processes that vanished: forget them.
  for (const pid of [...hot.keys()]) {
    if (!seen.has(pid)) hot.delete(pid);
  }
  return actions;
}

function log(store) {
  return store.data.respLog || [];
}

module.exports = { tick, log, HOG_CPU, CALM_CPU, STREAK_WINDOW_MS, currentPriority, lowerPriority, restorePriority };
