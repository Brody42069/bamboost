'use strict';
/**
 * gaming.js — Boost Mode (real actions only).
 *
 * What Boost Mode actually does:
 *  1. Takes a "before" snapshot (CPU %, memory used).
 *  2. For every running user process that is NOT protected and NOT a
 *     browser/game the user is actively using, it LOWERS the process
 *     priority to Below Normal (Windows) or nice +10 (Linux). Lowering
 *     priority is safe and reversible — the process keeps running, it
 *     just gets CPU time after the game.
 *  3. On Windows it also tries to SUSPEND the process first via
 *     PowerShell + NtSuspendProcess (P/Invoke). Suspension is only
 *     attempted for processes the user explicitly allows (non-protected,
 *     non-browser, non-game). If suspension fails, priority lowering is
 *     the fallback, and the UI says exactly which method was used.
 *  4. Restore reverses everything: resumes suspended processes and
 *     restores original priorities (recorded before any change — a
 *     process that was High comes back High, not Normal).
 *
 * BamBoost NEVER suspends or deprioritises protected system processes,
 * the foreground game, or the browser the user is playing in.
 */

const { execFile } = require('child_process');
const { isProtected } = require('./process-info');

function execFileP(file, args) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: 20000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

// Apps that are obviously the user's game / browser / launcher — never touch.
const NEVER_TOUCH = /^(steam|discord|chrome|firefox|msedge|opera|brave|epicgameslauncher|battle\.net|origin|ubisoft|valorant|valorant-win64-shipping|fortnite|fortniteclient-win64-shipping|minecraft|bamboost|electron)\.exe$/i;

function pickTargets(processList, foregroundNames) {
  const targets = [];
  for (const p of processList || []) {
    if (!p.pid || p.pid <= 4) continue;
    if (isProtected(p.name)) continue;
    if (NEVER_TOUCH.test(p.name || '')) continue;
    if ((foregroundNames || []).includes((p.name || '').toLowerCase())) continue;
    if ((p.cpu || 0) < 0.1 && (p.memRss || 0) < 100 * 1024 * 1024) continue; // idle + tiny = not worth touching
    targets.push(p);
  }
  // Cap the list: boosting 40 background apps is pointless.
  return targets.slice(0, 25);
}

async function suspendWindows(pid) {
  // NtSuspendProcess via PowerShell P/Invoke. Returns { ok, method } on
  // success, { ok: false, error } on failure — the same shape as the
  // Linux path, because every caller checks `.ok` (a bare boolean
  // made every Windows suspend look failed: `true.ok` is undefined).
  const ps = `
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class Nt { [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h); [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(int a, bool b, int c); }
'@;
$h = [Nt]::OpenProcess(0x0800, $false, ${pid});
if ($h -eq [IntPtr]::Zero) { exit 2 }
$r = [Nt]::NtSuspendProcess($h);
exit $r
`;
  const { err } = await execFileP('powershell', ['-NoProfile', '-Command', ps]);
  return err ? { ok: false, error: err.message } : { ok: true, method: 'NtSuspendProcess' };
}

async function resumeWindows(pid) {
  const ps = `
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class Nt { [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr h); [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(int a, bool b, int c); }
'@;
$h = [Nt]::OpenProcess(0x0800, $false, ${pid});
if ($h -eq [IntPtr]::Zero) { exit 2 }
$r = [Nt]::NtResumeProcess($h);
exit $r
`;
  const { err } = await execFileP('powershell', ['-NoProfile', '-Command', ps]);
  return err ? { ok: false, error: err.message } : { ok: true, method: 'NtResumeProcess' };
}

async function lowerPriority(pid) {
  if (process.platform === 'win32') {
    // 16384 = Below Normal (wmic process where processid=X call setpriority 16384)
    const { err } = await execFileP('wmic', ['process', 'where', `processid=${pid}`, 'call', 'setpriority', '16384']);
    return !err;
  }
  const { err } = await execFileP('renice', ['-n', '10', '-p', String(pid)]);
  return !err;
}

async function restorePriority(pid, original) {
  // I25: restore the priority that was recorded BEFORE the change, not
  // a blanket Normal. `original` is a Windows PriorityClass name
  // ('High', 'AboveNormal', …) or a Linux nice value (number).
  // Callers that never recorded one (old saved sessions) fall back to
  // the old behaviour: Normal on Windows, nice 0 on Linux.
  if (process.platform === 'win32') {
    if (typeof original === 'string' && VALID_PRIORITY_CLASSES.has(original)) {
      const { err } = await execFileP('powershell', ['-NoProfile', '-Command',
        `(Get-Process -Id ${pid} -ErrorAction Stop).PriorityClass = '${original}'`]);
      return !err;
    }
    const { err } = await execFileP('wmic', ['process', 'where', `processid=${pid}`, 'call', 'setpriority', '32']);
    return !err;
  }
  const nice = Number.isInteger(original) ? original : 0;
  const { err } = await execFileP('renice', ['-n', String(nice), '-p', String(pid)]);
  return !err;
}

/**
 * Read a process's current priority BEFORE changing it, so it can be
 * restored exactly. Windows: PriorityClass name. Linux: nice value.
 * Returns { ok, priority } or { ok: false, error }.
 */
const VALID_PRIORITY_CLASSES = new Set(['Idle', 'BelowNormal', 'Normal', 'AboveNormal', 'High', 'RealTime']);
async function getPriority(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return { ok: false, error: 'Invalid pid.' };
  if (process.platform === 'win32') {
    const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command',
      `(Get-Process -Id ${pid} -ErrorAction Stop).PriorityClass`]);
    if (err) return { ok: false, error: `Could not read priority for PID ${pid}.` };
    const name = (stdout || '').trim();
    if (!VALID_PRIORITY_CLASSES.has(name)) return { ok: false, error: `Unknown priority class "${name}" for PID ${pid}.` };
    return { ok: true, priority: name };
  }
  const { err, stdout } = await execFileP('ps', ['-o', 'ni=', '-p', String(pid)]);
  if (err) return { ok: false, error: `Could not read nice value for PID ${pid}.` };
  const nice = parseInt((stdout || '').trim(), 10);
  if (!Number.isInteger(nice)) return { ok: false, error: `Unreadable nice value for PID ${pid}.` };
  return { ok: true, priority: nice };
}

async function startBoost(processList, foregroundNames) {
  const targets = pickTargets(processList, foregroundNames);
  const results = [];
  for (const p of targets) {
    let method = 'none';
    // I25: record the priority BEFORE changing it, so stopBoost can put
    // it back exactly (a High process must not come back as Normal).
    // Only read it when we are about to lower the priority — suspending
    // does not change priority, so a failed read there costs nothing.
    let originalPriority = null;
    if (process.platform === 'win32') {
      if ((await suspendWindows(p.pid)).ok) method = 'suspended';
      else {
        const before = await getPriority(p.pid);
        if (before.ok) originalPriority = before.priority;
        if (await lowerPriority(p.pid)) method = 'priority-lowered';
      }
    } else {
      const before = await getPriority(p.pid);
      if (before.ok) originalPriority = before.priority;
      if (await lowerPriority(p.pid)) method = 'priority-lowered';
    }
    results.push({
      pid: p.pid, name: p.name,
      memMB: Math.round((p.memRss || 0) / 1024 / 1024),
      method, originalPriority,
    });
  }
  return { targets: results, count: results.filter((r) => r.method !== 'none').length };
}

async function stopBoost(paused) {
  const restored = [];
  for (const p of paused || []) {
    let ok = false;
    if (p.method === 'suspended' && process.platform === 'win32') {
      ok = (await resumeWindows(p.pid)).ok;
    } else if (p.method === 'priority-lowered') {
      // I25: restore the recorded original priority (falls back to
      // Normal / nice 0 only for sessions saved before it was recorded).
      ok = await restorePriority(p.pid, p.originalPriority);
    }
    restored.push({ pid: p.pid, name: p.name, restored: ok, note: ok ? '' : 'Process may have already exited.' });
  }
  return restored;
}

/** Suspend one process by pid. Returns { ok, method } — method says exactly what was done. */
async function suspendOne(pid) {
  if (process.platform === 'win32') return suspendWindows(pid);
  const { execFile } = require('child_process');
  return new Promise((resolve) => {
    execFile('kill', ['-STOP', String(pid)], (err) => {
      resolve(err ? { ok: false, error: err.message } : { ok: true, method: 'SIGSTOP' });
    });
  });
}

/** Resume one suspended process by pid. */
async function resumeOne(pid) {
  if (process.platform === 'win32') return resumeWindows(pid);
  const { execFile } = require('child_process');
  return new Promise((resolve) => {
    execFile('kill', ['-CONT', String(pid)], (err) => {
      resolve(err ? { ok: false, error: err.message } : { ok: true, method: 'SIGCONT' });
    });
  });
}

module.exports = { startBoost, stopBoost, pickTargets, suspendOne, resumeOne, lowerPriority, restorePriority, getPriority, VALID_PRIORITY_CLASSES };
