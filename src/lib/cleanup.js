'use strict';
/**
 * cleanup.js — honest disk cleanup.
 *
 * Scans REAL locations and computes REAL sizes before anything is deleted:
 *  - User %TEMP% (Windows) / /tmp + ~/.cache (Linux)
 *  - Recycle Bin ($Recycle.Bin per drive / ~/.local/share/Trash)
 *  - Browser caches: Chrome, Edge, Firefox (profile Cache dirs)
 *  - Windows Update leftovers: C:\Windows\SoftwareDistribution\Download
 *  - Delivery Optimization: C:\Windows\SoftwareDistribution\DeliveryOptimization
 *
 * The UI lists every item with its real size. The user ticks what to
 * remove, confirms, and only then does BamBoost delete — and reports the
 * bytes actually freed afterwards. Nothing is ever deleted silently.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');

const MAX_WALK_FILES = 20000; // safety cap per location

function dirSize(dir, budget) {
  // Returns { bytes, files, truncated } — walks synchronously, skips
  // symlinks and unreadable entries. Stops early at the file cap.
  let bytes = 0, files = 0, truncated = false;
  const stack = [dir];
  while (stack.length && files < (budget || MAX_WALK_FILES)) {
    const cur = stack.pop();
    let entries;
    try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
      if (files >= (budget || MAX_WALK_FILES)) { truncated = true; break; }
      const full = path.join(cur, e.name);
      try {
        if (e.isSymbolicLink()) continue;
        if (e.isDirectory()) { stack.push(full); continue; }
        if (e.isFile()) { bytes += fs.statSync(full).size; files += 1; }
      } catch (err) { /* unreadable — skip */ }
    }
  }
  // M27: the cap can be hit exactly as the outer loop ends — the last
  // file in the last directory entry reaches the cap, the while
  // condition exits, and the flag was never set even though folders on
  // the stack were never walked. Unwalked work means an undercount, so
  // the flag is set from the stack, not only from the inner break.
  if (!truncated && files >= (budget || MAX_WALK_FILES) && stack.length) truncated = true;
  return { bytes, files, truncated };
}

function locations() {
  const home = os.homedir();
  const locs = [];
  if (process.platform === 'win32') {
    const temp = process.env.TEMP || path.join(home, 'AppData', 'Local', 'Temp');
    const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    const windir = process.env.SystemRoot || 'C:\\Windows';
    locs.push(
      { id: 'temp', name: 'Temporary files (%TEMP%)', dir: temp, desc: 'Leftover files apps were supposed to clean up. Safe to remove — Windows recreates what it needs.' },
      { id: 'recycle', name: 'Recycle Bin', dir: null, desc: 'Files you deleted but are still held in the Recycle Bin.', recycle: true },
      { id: 'chrome-cache', name: 'Chrome cache', chromium: path.join(localAppData, 'Google', 'Chrome', 'User Data'), desc: 'Cached web files, all profiles. Clearing signs you out of nothing — it just re-downloads pages.' },
      { id: 'edge-cache', name: 'Edge cache', chromium: path.join(localAppData, 'Microsoft', 'Edge', 'User Data'), desc: 'Cached web files for Microsoft Edge, all profiles.' },
      { id: 'firefox-cache', name: 'Firefox cache', dir: null, desc: 'Firefox profile caches (all profiles under AppData\\Roaming\\Mozilla\\Firefox\\Profiles).', firefox: true },
      { id: 'wu-download', name: 'Windows Update leftovers', dir: path.join(windir, 'SoftwareDistribution', 'Download'), desc: 'Downloaded update files Windows already installed. Safe once updates are done.' },
      { id: 'delivery-opt', name: 'Delivery Optimization files', dir: path.join(windir, 'SoftwareDistribution', 'DeliveryOptimization'), desc: 'Files Windows uses to share updates with other PCs on your network.' },
    );
  } else {
    locs.push(
      { id: 'temp', name: 'Temporary files (/tmp)', dir: '/tmp', desc: 'Leftover temporary files.' },
      { id: 'cache', name: 'User cache (~/.cache)', dir: path.join(home, '.cache'), desc: 'Cached data from apps and browsers. Safe to remove — apps rebuild it.' },
      { id: 'trash', name: 'Trash', dir: path.join(home, '.local', 'share', 'Trash', 'files'), desc: 'Files in the Trash.' },
    );
  }
  return locs;
}

function recycleBinSize() {
  // Sum $Recycle.Bin on each fixed drive (Windows) — real files, real sizes.
  if (process.platform !== 'win32') return { bytes: 0, files: 0, dirs: [] };
  const dirs = [];
  for (const letter of 'CDEFGHIJKLMNOPQRSTUVWXYZ') {
    const d = `${letter}:\\$Recycle.Bin`;
    try { if (fs.statSync(d).isDirectory()) dirs.push(d); } catch (e) { /* no such drive */ }
  }
  let bytes = 0, files = 0;
  for (const d of dirs) {
    const r = dirSize(d, 20000);
    bytes += r.bytes; files += r.files;
  }
  return { bytes, files, dirs };
}

function firefoxCacheSize() {
  if (process.platform !== 'win32') return { bytes: 0, files: 0 };
  const base = path.join(os.homedir(), 'AppData', 'Roaming', 'Mozilla', 'Firefox', 'Profiles');
  let bytes = 0, files = 0;
  try {
    for (const prof of fs.readdirSync(base)) {
      const cache2 = path.join(base, prof, 'cache2');
      try { if (fs.statSync(cache2).isDirectory()) { const r = dirSize(cache2, 10000); bytes += r.bytes; files += r.files; } } catch (e) {}
    }
  } catch (e) { /* no Firefox profiles */ }
  return { bytes, files };
}

// M27: Chrome/Edge cache used to cover only the Default profile. Every
// profile under User Data (Default, Profile 1, Profile 2, Guest
// Profile, ...) has its own Cache dir — sum them all, like Firefox.
// N31: each profile also keeps a 'Code Cache' and a 'GPUCache' beside
// 'Cache' — the old code missed both, so the reported size still
// understated the real browser cache.
function chromiumCacheDirs(userDataDir) {
  const dirs = [];
  const CACHE_SUBDIRS = ['Cache', 'Code Cache', 'GPUCache'];
  try {
    for (const prof of fs.readdirSync(userDataDir, { withFileTypes: true })) {
      if (!prof.isDirectory()) continue;
      for (const sub of CACHE_SUBDIRS) {
        const cache = path.join(userDataDir, prof.name, sub);
        try { if (fs.statSync(cache).isDirectory()) dirs.push(cache); } catch (e) { /* no cache here */ }
      }
    }
  } catch (e) { /* no User Data dir */ }
  return dirs;
}

function chromiumCacheSize(userDataDir) {
  let bytes = 0, files = 0;
  for (const d of chromiumCacheDirs(userDataDir)) {
    const r = dirSize(d, 10000);
    bytes += r.bytes; files += r.files;
  }
  return { bytes, files };
}

function scan() {
  const items = [];
  for (const loc of locations()) {
    let r = { bytes: 0, files: 0 };
    if (loc.recycle) r = recycleBinSize();
    else if (loc.firefox) r = firefoxCacheSize();
    else if (loc.chromium) r = chromiumCacheSize(loc.chromium);
    else if (loc.dir) {
      try { if (fs.statSync(loc.dir).isDirectory()) r = dirSize(loc.dir); } catch (e) { r = { bytes: 0, files: 0 }; }
    }
    items.push({ id: loc.id, name: loc.name, desc: loc.desc, bytes: r.bytes, files: r.files, dir: loc.dir || null });
  }
  return items;
}

function deleteItems(ids) {
  // ids: array of location ids the user ticked and confirmed.
  let freed = 0, deletedFiles = 0, errors = [];
  // Remove a folder's contents (keep the folder itself); count bytes
  // and files only AFTER each delete succeeds (I21).
  function deleteContents(dir, locName) {
    let f = 0, n = 0;
    for (const name of fs.readdirSync(dir)) {
      const full = path.join(dir, name);
      try {
        const st = fs.statSync(full);
        if (st.isDirectory()) {
          const before = dirSize(full, 20000);
          fs.rmSync(full, { recursive: true, force: true });
          f += before.bytes; n += before.files;
        } else {
          fs.rmSync(full, { force: true });
          f += st.size; n += 1;
        }
      } catch (e) { errors.push(`${locName}: ${name} — ${e.message}`); }
    }
    return { freed: f, deletedFiles: n };
  }
  for (const loc of locations()) {
    if (!ids.includes(loc.id)) continue;
    try {
      if (loc.recycle) {
        // Empty each $Recycle.Bin (or Trash) by removing its contents.
        const targets = process.platform === 'win32'
          ? recycleBinSize().dirs
          : [path.join(os.homedir(), '.local', 'share', 'Trash', 'files')];
        for (const d of targets) {
          for (const name of fs.readdirSync(d)) {
            const full = path.join(d, name);
            // I21: only count bytes/files AFTER the delete succeeds.
            // A delete that throws (in use, no permission) counts nothing.
            try {
              const before = dirSize(full, 20000);
              fs.rmSync(full, { recursive: true, force: true });
              freed += before.bytes; deletedFiles += before.files;
            } catch (e) { errors.push(`${loc.name}: ${name} — ${e.message}`); }
          }
        }
      } else if (loc.firefox) {
        const base = path.join(os.homedir(), 'AppData', 'Roaming', 'Mozilla', 'Firefox', 'Profiles');
        for (const prof of fs.readdirSync(base)) {
          const cache2 = path.join(base, prof, 'cache2');
          try {
            const before = dirSize(cache2, 10000);
            fs.rmSync(cache2, { recursive: true, force: true });
            freed += before.bytes; deletedFiles += before.files;
          } catch (e) { errors.push(`${loc.name}: ${prof} — ${e.message}`); }
        }
      } else if (loc.chromium) {
        // M27: clear every profile's Cache, not just Default's.
        for (const cacheDir of chromiumCacheDirs(loc.chromium)) {
          const r = deleteContents(cacheDir, loc.name);
          freed += r.freed; deletedFiles += r.deletedFiles;
        }
      } else if (loc.dir) {
        // Remove contents, keep the folder itself.
        const r = deleteContents(loc.dir, loc.name);
        freed += r.freed; deletedFiles += r.deletedFiles;
      }
    } catch (e) {
      errors.push(`${loc.name}: ${e.message}`);
    }
  }
  return { freed, deletedFiles, errors };
}

module.exports = { scan, deleteItems, locations, dirSize, chromiumCacheDirs, chromiumCacheSize };
