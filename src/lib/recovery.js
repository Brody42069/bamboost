'use strict';
/**
 * recovery.js — File Recovery Helper.
 *
 * Finds recently deleted files in the Recycle Bin and shadow copies, and
 * restores them in one click.
 *
 * How (Windows): each deleted file lives in $Recycle.Bin as a pair:
 *   - $R<id> — the file itself.
 *   - $I<id> — a small metadata file: the ORIGINAL path (UTF-16) and the
 *     deletion time (FILETIME). BamBoost parses it directly — no guessing.
 * Restore = move the $R file back to its original path. That's the real
 * Windows mechanism, done by hand so BamBoost can show exactly what it
 * is doing.
 *
 * Catch: if the file was permanently deleted (Shift+Delete, or the bin
 * was emptied) and no shadow copy exists, it's gone. The feature says so
 * instead of offering false hope. Shadow-copy versions are offered where
 * they exist (see behavioral.js).
 */

const fs = require('fs');
const path = require('path');
const os = require('os');

/**
 * Where a Recycle Bin restore may put a file, and where it must not.
 * A planted $I/$R pair (any process can write to $Recycle.Bin) used to
 * make one click write an attacker file to any path — Startup, System32.
 * Now the original path is classified first:
 *  - a system or Startup location: refused outright, no override —
 *    checked FIRST, because on real Windows Startup lives under the
 *    user's home folder (%APPDATA% under %USERPROFILE%), so a
 *    home-first check would let a planted restore into Startup;
 *  - inside the user's home folder: fine, restore straight away;
 *  - anywhere else (another drive, a shared folder): not refused, but
 *    the caller must confirm (restore() returns needsConfirm unless
 *    opts.confirm is true) — the UI asks the user before it happens.
 * `ctx` is injectable so the rules can be tested off Windows; live code
 * passes nothing and the real Windows locations are used.
 */
function classifyRestorePath(originalPath, ctx) {
  const home = path.resolve((ctx && ctx.home) || os.homedir());
  const dest = path.resolve(originalPath || '');
  // Windows paths are case-insensitive; everywhere else they are exact.
  const norm = process.platform === 'win32' ? (s) => s.toLowerCase() : (s) => s;
  const isUnder = (dir) => {
    const d = norm(path.resolve(dir));
    const s = norm(dest);
    return s === d || s.startsWith(d + path.sep);
  };
  // Dangerous locations are checked BEFORE the home allow-list: on real
  // Windows Startup lives under home (%APPDATA% under %USERPROFILE%),
  // so a home-first check would let a planted restore into Startup.
  const winDir = (ctx && ctx.winDir) || process.env.SystemRoot || process.env.windir || null;
  const progFiles = ((ctx && ctx.programFiles) || [process.env.ProgramFiles, process.env['ProgramFiles(x86)']]).filter(Boolean);
  const startup = ((ctx && ctx.startupDirs) || [
    process.env.APPDATA ? path.join(process.env.APPDATA, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup') : null,
    process.env.ProgramData ? path.join(process.env.ProgramData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'StartUp') : null,
  ]).filter(Boolean);
  const recycleBin = (ctx && ctx.recycleBin) || recycleBinDirs();
  const dangerous = [];
  if (winDir) dangerous.push(['Windows folder', winDir]);
  for (const pf of progFiles) dangerous.push(['Program Files', pf]);
  for (const s of startup) dangerous.push(['Startup folder', s]);
  // N29: the Recycle Bin entry used to be context-only with no
  // fallback, and restore() passes no context — so a bin path
  // classified as "needs confirm" instead of refused. The bin roots
  // are now derived the same way recycleBinDirs() does when no context
  // supplies them, so the live restore path refuses them too.
  for (const b of (Array.isArray(recycleBin) ? recycleBin : [recycleBin])) dangerous.push(['Recycle Bin itself', b]);
  for (const [label, dir] of dangerous) {
    if (isUnder(dir)) {
      return { ok: false, error: `Restore refused: the original location is inside the ${label} (${dir}). A file restored there could run at login or replace a system file.` };
    }
  }
  if (isUnder(home)) return { ok: true };
  return { ok: false, needsConfirm: true, reason: `The original location (${dest}) is outside your home folder. Check it is somewhere you expect before restoring.` };
}

function filetimeToDate(ft) {
  try {
    if (ft === 0n) return null;
    const ms = Number((ft - 116444736000000000n) / 10000n);
    const d = new Date(ms);
    return isNaN(d.getTime()) ? null : d;
  } catch (e) { return null; }
}

function parseIFile(buf) {
  // $I file format: 8-byte header, 8-byte FILETIME, 4-byte path length
  // (chars), then the original path as UTF-16LE.
  if (buf.length < 20) return null;
  const ft = buf.readBigUInt64LE(8);
  const pathLen = buf.readUInt32LE(16);
  const pathBytes = buf.slice(20, 20 + pathLen * 2);
  const originalPath = pathBytes.toString('utf16le').replace(/\0+$/, '');
  return { deletedAt: filetimeToDate(ft), originalPath };
}

function recycleBinDirs() {
  if (process.platform !== 'win32') {
    return [path.join(os.homedir(), '.local', 'share', 'Trash', 'files')];
  }
  const dirs = [];
  for (const letter of 'CDEFGHIJKLMNOPQRSTUVWXYZ') {
    const d = `${letter}:\\$Recycle.Bin`;
    try { if (fs.statSync(d).isDirectory()) dirs.push(d); } catch (e) {}
  }
  return dirs;
}

function list() {
  // Non-Windows (Linux): the Trash is ~/.local/share/Trash — deleted
  // files sit directly in Trash/files and their metadata in
  // Trash/info/<name>.trashinfo (original Path + DeletionDate). The old
  // code looked for Windows-style $I files in the Trash folder, so it
  // always returned empty on Linux (M14).
  if (process.platform !== 'win32') return listLinuxTrash();
  const items = [];
  for (const binRoot of recycleBinDirs()) {
    let users = [];
    try { users = fs.readdirSync(binRoot); } catch (e) { continue; }
    for (const user of users) {
      const userDir = path.join(binRoot, user);
      let entries = [];
      try { entries = fs.readdirSync(userDir); } catch (e) { continue; }
      for (const name of entries) {
        if (!name.startsWith('$I')) continue;
        const id = name.slice(2);
        const iPath = path.join(userDir, name);
        const rPath = path.join(userDir, '$R' + id);
        try {
          const meta = parseIFile(fs.readFileSync(iPath));
          if (!meta || !meta.originalPath) continue;
          let size = 0, isDir = false;
          try {
            const st = fs.statSync(rPath);
            size = st.size; isDir = st.isDirectory();
            if (isDir) size = dirSize(rPath);
          } catch (e) { continue; } // $R file gone — skip
          items.push({
            id, originalPath: meta.originalPath, deletedAt: meta.deletedAt ? meta.deletedAt.toISOString() : null,
            size, isDir, recyclePath: rPath, bin: binRoot,
          });
        } catch (e) { /* unreadable entry — skip */ }
      }
    }
  }
  items.sort((a, b) => new Date(b.deletedAt || 0) - new Date(a.deletedAt || 0));
  return items;
}

/** Parse a freedesktop .trashinfo file: Path=<url-encoded original path>, DeletionDate=<ISO>. */
function parseTrashInfo(text) {
  if (typeof text !== 'string') return null;
  let originalPath = null, deletedAt = null;
  for (const line of text.split(/\r?\n/)) {
    const mPath = /^Path=(.*)$/.exec(line.trim());
    if (mPath) { try { originalPath = decodeURIComponent(mPath[1]); } catch (e) { originalPath = mPath[1]; } }
    const mDate = /^DeletionDate=(.*)$/.exec(line.trim());
    if (mDate) { const d = new Date(mDate[1].trim()); if (!isNaN(d.getTime())) deletedAt = d; }
  }
  if (!originalPath) return null;
  return { originalPath, deletedAt };
}

function listLinuxTrash() {
  const trashRoot = path.join(os.homedir(), '.local', 'share', 'Trash');
  const filesDir = path.join(trashRoot, 'files');
  const infoDir = path.join(trashRoot, 'info');
  const items = [];
  let names = [];
  try { names = fs.readdirSync(filesDir); } catch (e) { return items; }
  for (const name of names) {
    const rPath = path.join(filesDir, name);
    const infoPath = path.join(infoDir, name + '.trashinfo');
    let meta = null;
    try { meta = parseTrashInfo(fs.readFileSync(infoPath, 'utf8')); } catch (e) { /* no metadata */ }
    if (!meta) continue; // without the original path there is nothing honest to restore to
    let size = 0, isDir = false;
    try {
      const st = fs.statSync(rPath);
      size = st.size; isDir = st.isDirectory();
      if (isDir) size = dirSize(rPath);
    } catch (e) { continue; } // trashed file gone — skip
    items.push({
      id: name, originalPath: meta.originalPath,
      deletedAt: meta.deletedAt ? meta.deletedAt.toISOString() : null,
      size, isDir, recyclePath: rPath, bin: filesDir, trashinfoPath: infoPath,
    });
  }
  items.sort((a, b) => new Date(b.deletedAt || 0) - new Date(a.deletedAt || 0));
  return items;
}

function dirSize(dir) {
  let bytes = 0;
  const stack = [dir];
  let count = 0;
  while (stack.length && count < 5000) {
    const cur = stack.pop();
    let entries;
    try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
      const full = path.join(cur, e.name);
      try {
        if (e.isDirectory()) stack.push(full);
        else if (e.isFile()) { bytes += fs.statSync(full).size; count += 1; }
      } catch (err) {}
    }
  }
  return bytes;
}

function restore(item, opts) {
  // Move the $R file back to its original path. The original path comes
  // from the $I metadata file, which any process can plant — so it is
  // classified first: system/Startup locations are refused outright, a
  // location outside the user's home folder needs an explicit confirm
  // (opts.confirm), and only a normal user-folder path restores
  // straight away. If something is already there with the same name,
  // don't overwrite — keep adding a number until the name is free.
  try {
    if (!item || typeof item.originalPath !== 'string' || typeof item.recyclePath !== 'string') {
      return { ok: false, error: 'Not a valid Recycle Bin item.' };
    }
    // The $R file must really be inside a Recycle Bin / Trash folder —
    // a crafted item must not be able to move an arbitrary file.
    const recyclePath = path.resolve(item.recyclePath);
    const inBin = recycleBinDirs().some((binRoot) => {
      const b = path.resolve(binRoot);
      return recyclePath === b || recyclePath.startsWith(b + path.sep);
    });
    if (!inBin) return { ok: false, error: 'The file to restore is not inside a Recycle Bin folder.' };
    const check = classifyRestorePath(item.originalPath);
    if (!check.ok && !check.needsConfirm) return { ok: false, error: check.error };
    if (check.needsConfirm && !(opts && opts.confirm === true)) {
      return { ok: false, needsConfirm: true, reason: check.reason };
    }
    let dest = path.resolve(item.originalPath);
    const ext = path.extname(dest);
    const base = dest.slice(0, dest.length - ext.length);
    let n = 0;
    while (fs.existsSync(dest)) {
      n += 1;
      if (n > 100) return { ok: false, error: 'Could not find a free name to restore to — too many files with that name already exist.' };
      dest = n === 1 ? `${base} (restored)${ext}` : `${base} (restored ${n})${ext}`;
    }
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.renameSync(item.recyclePath, dest);
    // Clean up the metadata file for this item: the $I file on Windows,
    // the .trashinfo file on Linux (M14).
    const iPath = path.join(path.dirname(item.recyclePath), '$I' + item.id);
    try { fs.unlinkSync(iPath); } catch (e) {}
    if (item.trashinfoPath) { try { fs.unlinkSync(item.trashinfoPath); } catch (e) {} }
    return { ok: true, restoredTo: dest };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

module.exports = { list, restore, parseIFile, classifyRestorePath };
