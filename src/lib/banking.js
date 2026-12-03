'use strict';
/**
 * banking.js — Safe Banking Mode.
 *
 * One click opens the bank in a hardened browser session:
 *  - A fresh, throwaway browser profile (temp user-data dir) — no
 *    extensions, no saved logins, no history carried over.
 *  - Private/incognito mode, extensions disabled.
 *  - Clipboard Guardian is switched on for the session (wallet-address
 *    swapping is a banking risk too).
 *  - A plain warning: close screen-sharing apps (Teams, Zoom, OBS) before
 *    typing banking details — BamBoost cannot verify what they capture,
 *    and it says so instead of pretending otherwise.
 *  - End = the browser process for that throwaway profile is killed and
 *    the temp profile is deleted. Nothing lingers.
 *
 * Honest limit: this is a hardened session, not a virtual desktop. A full
 * isolated banking desktop (like Kaspersky Safe Money / Bitdefender
 * Safepay) needs a verified Windows mechanism BamBoost does not have yet
 * — the UI says exactly that.
 */

const { execFile, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 10000 }, (err, stdout) => {
      resolve({ err, stdout: stdout || '' });
    });
  });
}

async function findBrowser() {
  if (process.platform !== 'win32') return { available: false, reason: 'Safe Banking Mode is a Windows feature (Edge/Chrome launch flags).' };
  const candidates = [
    { name: 'Microsoft Edge', exe: 'msedge.exe' },
    { name: 'Google Chrome', exe: 'chrome.exe' },
  ];
  for (const c of candidates) {
    const { stdout } = await execFileP('where', [c.exe]);
    const first = (stdout || '').split(/\r?\n/).map((s) => s.trim()).find(Boolean);
    if (first) return { available: true, name: c.name, exe: first };
  }
  return { available: false, reason: 'No Edge or Chrome install was found — Safe Banking Mode needs one of them.' };
}

async function start(store, url) {
  const browser = await findBrowser();
  if (!browser.available) return { ok: false, error: browser.reason };
  const profileDir = path.join(os.tmpdir(), 'bamboost-banking-' + Date.now());
  try { fs.mkdirSync(profileDir, { recursive: true }); } catch (e) { /* exists */ }
  const target = (url && /^https?:\/\//i.test(url)) ? url : 'https://www.google.com/search?q=my+bank';
  // --incognito + --disable-extensions + a throwaway profile = hardened session.
  const args = [`--user-data-dir=${profileDir}`, '--incognito', '--disable-extensions', '--no-first-run', target];
  const child = spawn(browser.exe, args, { detached: true, stdio: 'ignore', windowsHide: true });
  // A missing/gone browser exe fires 'error' asynchronously — without a
  // listener that is an unhandled error and can crash the main process.
  const spawnErr = await new Promise((resolve) => {
    child.once('error', (e) => resolve(e));
    child.once('spawn', () => resolve(null));
  });
  if (spawnErr) {
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch (e) { /* best-effort */ }
    return { ok: false, error: 'Could not start ' + browser.name + ': ' + spawnErr.message };
  }
  child.unref();
  const banking = {
    active: true, url: target, startedAt: new Date().toISOString(),
    pid: child.pid || null, profileDir, browser: browser.name,
  };
  store.data.banking = banking;
  store.save();
  store.addEvent('action', `Safe Banking Mode started (${browser.name})`,
    'Hardened session: throwaway profile, incognito, extensions off. Close screen-sharing apps before typing banking details — BamBoost cannot verify what they capture.', 'info');
  return { ok: true, banking };
}

/**
 * PowerShell that kills ONLY the browser processes running the given
 * throwaway profile (matched on the profile dir in the command line).
 * Exported so it can be checked without a live browser.
 */
function profileKillCommand(exe, profileDir) {
  const escaped = String(profileDir || '').replace(/'/g, "''").replace(/([*?\[\]])/g, '`$1');
  return `Get-CimInstance Win32_Process -Filter "Name='${exe}'" | Where-Object { $_.CommandLine -like '*${escaped}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`;
}

/**
 * N3: does this PID still belong to the banking session? A recorded PID
 * can be reused by an innocent program after the browser exits, so the
 * PID is never killed on trust alone. On Windows the process name must
 * match the banking browser AND its command line must contain the
 * throwaway profile dir; elsewhere the command line (/proc) must
 * contain the profile dir. Anything else — including "cannot tell" —
 * is a NO: the profile-based kill below still handles the real
 * session processes on Windows, and on other systems the session is
 * left alone rather than risking the wrong program.
 */
async function pidMatchesSession(pid, exe, profileDir) {
  if (!pid || !Number.isInteger(pid) || pid <= 0) return false;
  if (!profileDir) return false;
  if (process.platform === 'win32') {
    try {
      const ps = `Get-CimInstance Win32_Process -Filter "ProcessId=${pid}" | Select-Object Name,CommandLine | ConvertTo-Json -Compress`;
      const { stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 10000);
      const proc = JSON.parse(stdout || 'null');
      if (!proc) return false;
      return String(proc.Name || '').toLowerCase() === String(exe || '').toLowerCase()
        && String(proc.CommandLine || '').includes(profileDir);
    } catch (e) { return false; }
  }
  try {
    const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8');
    return cmdline.includes(profileDir);
  } catch (e) { return false; } // no /proc entry: gone, or cannot tell — never kill
}

async function end(store) {
  const banking = store.data.banking || {};
  if (!banking.active) return { ok: false, error: 'Safe Banking Mode is not running.' };
  // N3: kill the recorded PID only after proving it is still the
  // banking browser (see pidMatchesSession) — a reused PID must never
  // kill an innocent program.
  if (banking.pid) {
    const exe = banking.browser === 'Google Chrome' ? 'chrome.exe' : 'msedge.exe';
    if (await pidMatchesSession(banking.pid, exe, banking.profileDir)) {
      try { process.kill(banking.pid, 'SIGKILL'); } catch (e) { /* already closed */ }
    }
  }
  // Kill only the browser processes still using THIS throwaway profile —
  // never every Edge window the user has open.
  if (process.platform === 'win32' && banking.profileDir) {
    const exe = banking.browser === 'Google Chrome' ? 'chrome.exe' : 'msedge.exe';
    await execFileP('powershell', ['-NoProfile', '-Command', profileKillCommand(exe, banking.profileDir)], 15000);
  }
  // Delete the throwaway profile, then VERIFY it is actually gone before
  // saying so — a lingering browser process can hold the folder locked.
  let profileRemoved = true;
  try {
    if (banking.profileDir && fs.existsSync(banking.profileDir)) {
      fs.rmSync(banking.profileDir, { recursive: true, force: true });
    }
  } catch (e) { /* checked below */ }
  if (banking.profileDir && fs.existsSync(banking.profileDir)) profileRemoved = false;
  store.data.banking = { active: false, url: null, startedAt: null, pid: null, profileDir: null };
  store.save();
  if (profileRemoved) {
    store.addEvent('action', 'Safe Banking Mode ended', 'Browser session closed and the throwaway profile was deleted.', 'success');
    return { ok: true, profileRemoved: true };
  }
  store.addEvent('threat', 'Safe Banking Mode ended, but the throwaway profile is still on disk',
    'The browser processes for this session were closed, but the throwaway profile folder could not be deleted — a browser process may still be holding it. Close the browser fully and delete the folder by hand, or end the session again.', 'warning');
  return { ok: true, profileRemoved: false, warning: 'The throwaway profile folder could not be deleted — it may still be locked by a browser process.' };
}

function status(store) {
  const b = store.data.banking || {};
  return {
    available: process.platform === 'win32',
    active: !!b.active,
    url: b.url || null,
    startedAt: b.startedAt || null,
    browser: b.browser || null,
    limit: 'Hardened session, not a virtual desktop. A full isolated banking desktop needs a verified Windows mechanism BamBoost does not have yet.',
  };
}

module.exports = { start, end, status, findBrowser, profileKillCommand, pidMatchesSession };
