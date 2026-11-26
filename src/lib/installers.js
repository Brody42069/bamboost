'use strict';
/**
 * installers.js — Old Installer Cleaner.
 *
 * Finds forgotten .exe / .msi installers sitting in Downloads (and
 * Desktop), shows size and age, one-click remove.
 *
 * Why: Downloads is where gigabytes go to be forgotten. It's the easiest
 * honest win on a full drive. Lists real sizes and dates; deletes only
 * what the user ticks, with confirmation.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');

// What the last scan actually found: resolved path -> { size, dir }.
// deleteFiles() only ever deletes a path from this set. A path that was
// never scanned — a system file, a shortcut, a file from another folder,
// or one swapped in after the scan — is refused, never deleted.
let lastScan = null;

function normPath(p) {
  const r = path.resolve(p);
  return process.platform === 'win32' ? r.toLowerCase() : r;
}

function scan() {
  const home = os.homedir();
  const dirs = [path.join(home, 'Downloads'), path.join(home, 'Desktop')]
    .filter((d) => { try { return fs.statSync(d).isDirectory(); } catch (e) { return false; } });
  const items = [];
  for (const dir of dirs) {
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
      if (!e.isFile()) continue;
      const ext = path.extname(e.name).toLowerCase();
      if (ext !== '.exe' && ext !== '.msi') continue;
      const full = path.join(dir, e.name);
      try {
        const st = fs.statSync(full);
        items.push({
          path: full, name: e.name, size: st.size,
          modifiedAt: st.mtime.toISOString(),
          ageDays: Math.floor((Date.now() - st.mtime.getTime()) / 86400000),
          dir,
        });
      } catch (err) { /* skip */ }
    }
  }
  items.sort((a, b) => b.size - a.size);
  lastScan = {
    dirs: new Set(dirs.map((d) => normPath(d))),
    files: new Map(items.map((it) => [normPath(it.path), { size: it.size, dir: normPath(it.dir) }])),
  };
  return items;
}

function deleteFiles(paths) {
  let freed = 0, deleted = 0, errors = [];
  if (!lastScan) {
    return { freed: 0, deleted: 0, errors: ['No installer scan has run in this session — scan first, then delete only the installers it found. Nothing was deleted.'] };
  }
  for (const p of paths) {
    try {
      if (typeof p !== 'string' || !p) { errors.push(`${p}: not a file path.`); continue; }
      const resolved = normPath(p);
      // Re-check against the scan that found it: an installer (.exe/.msi)
      // from the scan, in Downloads or Desktop, the exact file the scan
      // saw (same size — a path swapped in after the scan is refused),
      // a real file and not a shortcut/symlink.
      const found = lastScan.files.get(resolved);
      if (!found) { errors.push(`${p}: refused — this installer was not found by the last scan.`); continue; }
      const ext = path.extname(p).toLowerCase();
      if (ext !== '.exe' && ext !== '.msi') { errors.push(`${p}: refused — not an installer file.`); continue; }
      if (!lastScan.dirs.has(path.dirname(resolved))) { errors.push(`${p}: refused — outside the scanned folders (Downloads, Desktop).`); continue; }
      const lst = fs.lstatSync(p);
      if (lst.isSymbolicLink() || !lst.isFile()) { errors.push(`${p}: refused — not a real file.`); continue; }
      if (lst.size !== found.size) { errors.push(`${p}: refused — the file changed since the scan; re-scan before deleting it.`); continue; }
      fs.rmSync(p, { force: true });
      freed += lst.size; deleted += 1;
    } catch (e) { errors.push(`${p}: ${e.message}`); }
  }
  return { freed, deleted, errors };
}

module.exports = { scan, deleteFiles };
