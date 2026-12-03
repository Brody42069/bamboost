'use strict';
/**
 * profiledoctor.js — Browser Profile Doctor.
 *
 * Browser acting up? Most of the time it's one of three things:
 *   1. The cache / cookies are corrupted.
 *   2. The profile folder has ballooned (multi-GB cache).
 *   3. An extension broke it.
 *
 * This module sizes each browser's profile folder for real, lists the
 * biggest subfolders (Cache, Code Cache, GPUCache, Service Worker),
 * and offers a repair ladder, in order of safety:
 *   - Clear cache only (keeps logins, history, bookmarks).
 *   - Clear cookies (warns: you will be logged out everywhere).
 *   - Full profile reset (last resort, with a backup first — never
 *     without one).
 *
 * Each step names the folder it touches and requires confirmation.
 * Browser must be closed for a file-level clear; the feature checks
 * that and says so instead of deleting files out from under a running
 * browser.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFile, spawnSync } = require('child_process');

function dirSize(dir) {
  let bytes = 0, files = 0, partial = false;
  const stack = [dir];
  while (stack.length && files < 20000) {
    const cur = stack.pop();
    let entries;
    try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
      // The cap is checked per file, not just per directory: a single
      // folder with 20,001 files used to count them all anyway, because
      // the while-condition was only re-checked after the whole folder.
      if (files >= 20000) { partial = true; break; }
      const full = path.join(cur, e.name);
      try {
        if (e.isDirectory()) stack.push(full);
        else if (e.isFile()) { bytes += fs.statSync(full).size; files += 1; }
      } catch (err) {}
    }
  }
  // If folders are still queued, the total is a lower bound, not the
  // real size — flag it (partial: true) instead of silently undercounting.
  if (stack.length > 0) partial = true;
  return { bytes, files, partial };
}

/** Browsers this module knows how to spot running, by profile folder. */
const BROWSER_EXES = {
  Chrome: ['chrome.exe', 'chrome'],
  Edge: ['msedge.exe', 'msedge'],
  Firefox: ['firefox.exe', 'firefox'],
};

function browserForRoot(root) {
  const r = (root || '').toLowerCase();
  if (r.includes('firefox') || r.includes('mozilla')) return 'Firefox';
  if (r.includes('edge')) return 'Edge';
  if (r.includes('chrome')) return 'Chrome';
  return null; // unknown folder — check every known browser, to be safe
}

/** Is a process with this exact exe/name running? null = could not check. */
function isProcessRunning(exe) {
  const esc = exe.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (process.platform === 'win32') {
    const res = spawnSync('tasklist', ['/FI', `IMAGENAME eq ${exe}`, '/NH'], { windowsHide: true, timeout: 10000, encoding: 'utf8' });
    if (res.error) return null;
    return new RegExp(esc, 'i').test(res.stdout || '');
  }
  let res = spawnSync('pgrep', ['-x', exe], { timeout: 10000 });
  if (!res.error && res.status != null) return res.status === 0;
  res = spawnSync('ps', ['-eo', 'comm='], { timeout: 10000, encoding: 'utf8' });
  if (res.error || res.status !== 0) return null;
  return (res.stdout || '').split('\n').some((line) => line.trim().toLowerCase() === exe.toLowerCase());
}

/** Which of the given browser (or all known browsers) are running now? */
function runningBrowsers(browser) {
  const names = browser ? [browser] : Object.keys(BROWSER_EXES);
  const running = [];
  let unknown = false;
  for (const name of names) {
    for (const exe of BROWSER_EXES[name]) {
      const r = isProcessRunning(exe);
      if (r === true) { running.push(name); break; }
      if (r === null) unknown = true;
    }
  }
  return { running, unknown };
}

/** How many lines of prefs.js to scan at most — a real prefs.js is small; the cap keeps a pathological file from stalling the weekly check. */
const PREFS_MAX_LINES = 50000;
/** A valid Firefox preference line: user_pref("name", value); */
const VALID_PREF_RE = /^\s*user_pref\(\s*"((?:[^"\\]|\\.)*)"\s*,.*\)\s*;\s*$/;

/**
 * Read a Firefox prefs.js and report what is actually in it — the
 * evidence for (or against) corruption, not a verdict by itself.
 * Returns { exists, ok, empty, truncated, validPrefLines,
 *   malformedPrefLines, totalLines, error }.
 *
 * What counts as evidence, and what does NOT:
 *   - empty (0 bytes): a healthy profile always has preference lines.
 *   - truncated: the file does not end with a newline AND its last
 *     line is a user_pref( line that never closes — the write was cut
 *     off mid-preference. A file that merely lacks a trailing newline
 *     after a COMPLETE final line is not flagged.
 *   - no valid user_pref( lines in a non-empty file: a healthy
 *     prefs.js is nothing but user_pref lines; a file with none of
 *     them is wiped or not a prefs.js at all.
 *   - malformed lines on their own are NOT flagged: a file with valid
 *     lines plus a stray malformed one is reported in the data, never
 *     treated as damage — a healthy file must never be flagged on one
 *     odd line. A line that is not a user_pref( at all (a comment, a
 *     blank line) is ignored, not counted as malformed.
 * A file that cannot be read at all reports ok: false + error — the
 * caller says "could not be read", never "damaged".
 */
function checkPrefsJs(filePath) {
  const none = { exists: false, ok: false, empty: false, truncated: false, validPrefLines: 0, malformedPrefLines: 0, totalLines: 0, error: null };
  let stat = null;
  try { stat = fs.statSync(filePath); } catch (e) { stat = null; }
  if (!stat || !stat.isFile()) return none;
  let text;
  try { text = fs.readFileSync(filePath, 'utf8'); } catch (e) {
    return { ...none, exists: true, error: e.message };
  }
  const endsWithNewline = text.endsWith('\n');
  const lines = text.split('\n');
  // A trailing newline makes the last split element '' — not a line.
  if (lines.length && lines[lines.length - 1] === '') lines.pop();
  let valid = 0, malformed = 0;
  for (const line of lines.slice(0, PREFS_MAX_LINES)) {
    if (!line.trim()) continue;
    if (VALID_PREF_RE.test(line)) valid += 1;
    else if (/^\s*user_pref\(/.test(line)) malformed += 1;
  }
  const lastLine = lines.length ? lines[lines.length - 1] : '';
  const truncated = !endsWithNewline && /^\s*user_pref\(/.test(lastLine) && !VALID_PREF_RE.test(lastLine);
  return {
    exists: true, ok: true,
    empty: text.length === 0,
    truncated,
    validPrefLines: valid,
    malformedPrefLines: malformed,
    totalLines: lines.length,
    error: null,
  };
}

function profileDirs() {
  const home = os.homedir();
  const local = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const roaming = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const candidates = [];
  if (process.platform === 'win32') {
    candidates.push(
      { browser: 'Chrome', root: path.join(local, 'Google', 'Chrome', 'User Data') },
      { browser: 'Edge', root: path.join(local, 'Microsoft', 'Edge', 'User Data') },
      { browser: 'Firefox', root: path.join(roaming, 'Mozilla', 'Firefox', 'Profiles') },
    );
  } else {
    candidates.push(
      { browser: 'Chrome', root: path.join(home, '.config', 'google-chrome') },
      { browser: 'Firefox', root: path.join(home, '.mozilla', 'firefox') },
    );
  }
  return candidates.filter((c) => { try { return fs.statSync(c.root).isDirectory(); } catch (e) { return false; } });
}

function profileSummary() {
  const profiles = [];
  for (const c of profileDirs()) {
    const total = dirSize(c.root);
    const big = [];
    // Cache folders only. 'Storage' is deliberately NOT listed here: it
    // holds site data (IndexedDB, local storage), not cache, and the
    // clear-cache dialog promises logins are kept — counting or clearing
    // it as cache would break that promise.
    const cacheNames = ['Cache', 'Code Cache', 'GPUCache', 'Service Worker'];
    let children = [];
    try { children = fs.readdirSync(c.root, { withFileTypes: true }).filter((e) => e.isDirectory()); } catch (e) {}
    // Chrome/Edge: profiles are "Default", "Profile 1"...; Firefox: *.default*
    for (const child of children) {
      const childPath = path.join(c.root, child.name);
      const childSize = dirSize(childPath);
      if (childSize.bytes < 10 * 1024 * 1024) continue;
      const sub = [];
      for (const cn of cacheNames) {
        const sp = path.join(childPath, cn);
        try {
          if (fs.statSync(sp).isDirectory()) { const s = dirSize(sp); sub.push({ name: cn, bytes: s.bytes, partial: s.partial }); }
        } catch (e) {}
      }
      big.push({ name: child.name, bytes: childSize.bytes, partial: childSize.partial, cacheParts: sub.sort((a, b) => b.bytes - a.bytes) });
    }
    profiles.push({ browser: c.browser, root: c.root, totalBytes: total.bytes, totalFiles: total.files, totalPartial: total.partial, profiles: big.sort((a, b) => b.bytes - a.bytes) });
  }
  return profiles;
}

/** Clear cache folders only. Returns bytes freed. Browser must be closed first. */
function clearCache(browserRoot, subProfile) {
  // Cache folders only — 'Storage' is site data (IndexedDB, local
  // storage), not cache, and the dialog promises logins are kept. It is
  // deliberately NOT cleared here, and no separate Storage-deleting
  // action was added: wiping site data needs its own warned step.
  const cacheNames = ['Cache', 'Code Cache', 'GPUCache', 'Service Worker'];
  // The browser must be closed first: deleting files out from under a
  // running browser races its own writes. Refuse (and delete nothing)
  // while it is running, or while the check itself cannot be run.
  const browser = browserForRoot(browserRoot);
  const check = runningBrowsers(browser);
  if (check.running.length) {
    const name = check.running.join(', ');
    return { ok: false, freed: 0, removed: 0, errors: [name + ' is still running — close it first, then clear the cache. Nothing was deleted.'], browserRunning: name, partial: false };
  }
  if (check.unknown) {
    return { ok: false, freed: 0, removed: 0, errors: ['Could not check whether the browser is running — nothing was deleted. Close the browser and try again.'], browserRunning: null, partial: false };
  }
  const base = subProfile ? path.join(browserRoot, subProfile) : browserRoot;
  let freed = 0, removed = 0, errors = [], partial = false;
  for (const cn of cacheNames) {
    const dir = path.join(base, cn);
    try {
      if (!fs.statSync(dir).isDirectory()) continue;
      const { bytes, partial: p } = dirSize(dir);
      if (p) partial = true;
      fs.rmSync(dir, { recursive: true, force: true });
      freed += bytes; removed += 1;
    } catch (e) { errors.push(`${cn}: ${e.message}`); }
  }
  // partial: true means a measured folder stopped at the 20,000-file
  // cap, so `freed` is a lower bound, not the exact total.
  return { ok: true, freed, removed, errors, partial };
}

module.exports = { profileSummary, clearCache, dirSize, runningBrowsers, browserForRoot, checkPrefsJs, PREFS_MAX_LINES };
