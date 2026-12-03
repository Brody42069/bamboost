'use strict';
/**
 * powershell.js — ONE long-lived powershell.exe for BamBoost's own
 * hot-path queries (foreground window, Defender status, memory
 * counters, …).
 *
 * WHY THIS EXISTS — the performance bug reported 2026-11-27: BamBoost
 * was cold-starting a fresh powershell.exe for every one of those
 * queries, dozens of times a minute (the 2-second dashboard tick alone
 * fired ~25 of them), and each cold start costs real CPU on an 8 GB
 * laptop. Task Manager showed three powershell.exe processes at once
 * while BamBoost itself sat at ~6% CPU. This module keeps a single
 * powershell alive for the whole session and queues commands into it,
 * so the hot path spawns ZERO new processes after warm-up.
 *
 * PROTOCOL — commands run strictly one at a time (a single stdin
 * stream cannot interleave). Each command is wrapped in unique
 * BEGIN/END marker lines; the output between them is the result.
 * A command that does not answer within its timeout resolves null
 * (the caller reports "unknown", never a made-up value) and the shell
 * is killed and respawned, so a hung query can never wedge the queue.
 *
 * RULES for scripts sent through runPs:
 *   - Never send `exit` — it would kill the shared shell. Scripts
 *     that used `exit <code>` to signal a result must print the code
 *     instead (the on-demand suspend/resume scripts still use the old
 *     one-shot path for exactly this reason).
 *   - Never rely on Add-Type defining a type twice: guard every
 *     Add-Type with `if (-not ([System.Management.Automation.
 *     PSTypeName]'<Name>').Type) { ... }` so the first call defines
 *     it and later calls reuse it.
 *   - Keep scripts short and single-purpose; long scans belong on the
 *     one-shot path, not in the shared queue.
 *
 * FALLBACK — if the shell cannot be started (or dies and cannot be
 * respawned), runPs falls back to a single one-shot powershell.exe,
 * exactly as the old code did. Features keep working; they just cost
 * one spawn each, as before.
 *
 * On non-Windows platforms runPs resolves null immediately — every
 * caller already treats that as "not available".
 */

const { spawn, execFile } = require('child_process');
const crypto = require('crypto');
const os = require('os');

const MARK = '__BAM_PS__';
const SHELL_ARGS = ['-NoProfile', '-NoLogo', '-InputFormat', 'Text', '-NoExit', '-Command', '-'];

let child = null;          // the persistent powershell child, or null
let queue = Promise.resolve(); // serialises commands, one at a time
let pending = null;        // { id, resolve, timer } for the running command
let stdoutBuf = '';
let startCount = 0;        // shells started this session (diagnostics/tests)

function failPending() {
  if (!pending) return;
  const p = pending;
  pending = null;
  clearTimeout(p.timer);
  p.resolve(null);
}

function onStdout(data) {
  stdoutBuf += data.toString('utf8');
  if (!pending) return;
  const begin = stdoutBuf.indexOf(`${MARK}BEGIN:${pending.id}`);
  if (begin === -1) return;
  const end = stdoutBuf.indexOf(`${MARK}END:${pending.id}`, begin);
  if (end === -1) return;
  const out = stdoutBuf.slice(begin + `${MARK}BEGIN:${pending.id}`.length, end);
  // Drop everything up to (and including) the END marker line — the
  // next command starts from a clean buffer.
  const endLine = stdoutBuf.indexOf('\n', end);
  stdoutBuf = endLine === -1 ? '' : stdoutBuf.slice(endLine + 1);
  const p = pending;
  pending = null;
  clearTimeout(p.timer);
  p.resolve(out);
}

function spawnShell() {
  const c = spawn('powershell', SHELL_ARGS, { windowsHide: true, stdio: 'pipe' });
  if (!c.pid) return null; // spawn failed synchronously (no powershell here)
  startCount += 1;
  // UTF-8 output once, up front: PowerShell 5.1 otherwise emits
  // non-ASCII (e.g. process names) in the system code page. An
  // assignment prints nothing, and anything it did print would sit
  // before the first BEGIN marker, where the parser ignores it.
  try { c.stdin.write('[Console]::OutputEncoding = [System.Text.Encoding]::UTF8' + os.EOL); } catch (e) { /* shell already gone */ }
  c.stdout.on('data', onStdout);
  c.stderr.on('data', () => { /* drain so a chatty stderr can never block the shell */ });
  const dead = () => {
    if (child === c) {
      child = null;
      failPending();
    }
  };
  c.on('error', dead);
  c.on('close', dead);
  return c;
}

// Synchronous on purpose: child_process.spawn() returns immediately,
// so there is no in-flight spawn to dedupe — and no promise that can
// go stale. (An earlier version tracked the spawn in a promise whose
// `finally` cleared it before the assignment overwrote it, so after a
// timeout kill ensureShell kept returning the dead shell instead of
// respawning. That bug is what scripts/verify-perf-spawns.mjs Part 3
// now guards against.)
function ensureShell() {
  if (child) return child;
  const c = spawnShell();
  if (c) child = c;
  return child;
}

function killShell() {
  const c = child;
  child = null;
  if (c) {
    try { c.kill(); } catch (e) { /* already dead */ }
  }
}

function runOne(script, timeoutMs) {
  return new Promise((resolve) => {
    const id = crypto.randomBytes(6).toString('hex');
    const timer = setTimeout(() => {
      // Hung command: never wedge the queue. Kill the shell (a fresh
      // one is spawned on the next call) and report "unknown".
      if (pending && pending.id === id) {
        pending = null;
        killShell();
        stdoutBuf = '';
        resolve(null);
      }
    }, timeoutMs);
    pending = { id, resolve, timer };
    const write = `${os.EOL}echo ${MARK}BEGIN:${id}${os.EOL}${script}${os.EOL}echo ${MARK}END:${id}${os.EOL}`;
    try {
      child.stdin.write(write);
    } catch (e) {
      failPending();
    }
  });
}

function oneShot(script, timeoutMs) {
  return new Promise((resolve) => {
    execFile('powershell', ['-NoProfile', '-Command', script],
      { windowsHide: true, timeout: timeoutMs }, (err, stdout) => {
        resolve(err ? null : (stdout || ''));
      });
  });
}

/**
 * Run a PowerShell snippet through the shared shell.
 * Returns the stdout between the markers, or null when the shell is
 * unavailable, the command timed out, or the platform is not Windows.
 * Never throws.
 */
function runPs(script, opts) {
  const timeoutMs = (opts && opts.timeoutMs) || 15000;
  if (process.platform !== 'win32') return Promise.resolve(null);
  if (typeof script !== 'string' || !script.trim()) return Promise.resolve(null);
  const run = queue.then(async () => {
    const shell = await ensureShell();
    if (!shell) return oneShot(script, timeoutMs);
    return runOne(script, timeoutMs);
  }).catch(() => null);
  // Keep the queue alive for the next command even if this one failed.
  queue = run.catch(() => {});
  return run;
}

/** Stop the shared shell (app shutdown). Never throws. */
function stop() {
  killShell();
  queue = Promise.resolve();
  pending = null;
  stdoutBuf = '';
}

module.exports = {
  runPs,
  stop,
  // Diagnostics (used by scripts/verify-perf-spawns.mjs):
  _debug: {
    get startCount() { return startCount; },
    get alive() { return !!child; },
  },
};
