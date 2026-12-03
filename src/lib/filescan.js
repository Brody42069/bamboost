'use strict';
/**
 * filescan.js — big-file and duplicate finder.
 *
 * The user picks a folder (default: their home folder). BamBoost walks it
 * and reports:
 *   - Files over 100 MB, largest first, with real paths and sizes.
 *   - Duplicates: files grouped by size first; only same-size candidates
 *     get hashed (SHA-256, streamed), so a 1 TB drive doesn't mean
 *     hashing every file.
 *
 * Safety: skips symlinks, skips Windows system folders (C:\Windows,
 * C:\Program Files, C:\Program Files (x86)) unless the user explicitly
 * picks them, and never deletes anything without a confirmation step.
 * Deletion is per-file, chosen by the user.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const BIG_FILE_BYTES = 100 * 1024 * 1024; // 100 MB
const MAX_FILES = 200000;
const MAX_HASH_BYTES = 512 * 1024 * 1024; // don't hash single files >512MB for duplicates

function defaultSkipDirs() {
  if (process.platform !== 'win32') return new Set(['/proc', '/sys', '/dev']);
  return new Set([
    'c:\\windows', 'c:\\program files', 'c:\\program files (x86)',
    'c:\\programdata\\microsoft',
  ]);
}

function walk(root, onFile, opts) {
  const skip = opts && opts.skip ? opts.skip : defaultSkipDirs();
  const stack = [root];
  let count = 0;
  const rootLower = root.toLowerCase();
  const skipRoot = [...skip].some((s) => rootLower === s || rootLower.startsWith(s + path.sep));
  while (stack.length && count < MAX_FILES) {
    const cur = stack.pop();
    let entries;
    try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
      if (count >= MAX_FILES) break;
      const full = path.join(cur, e.name);
      try {
        if (e.isSymbolicLink()) continue;
        if (e.isDirectory()) {
          if (!skipRoot && skip.has(full.toLowerCase())) continue;
          stack.push(full);
          continue;
        }
        if (e.isFile()) {
          count += 1;
          onFile(full, fs.statSync(full));
        }
      } catch (err) { /* unreadable — skip */ }
    }
  }
  return { scanned: count, capped: count >= MAX_FILES };
}

function hashFile(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath, { highWaterMark: 1024 * 1024 });
    stream.on('data', (d) => hash.update(d));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

/**
 * Scan a folder. onProgress({scanned}) is called periodically.
 * Returns { bigFiles, duplicates, scanned, capped }.
 * duplicates: [{ size, hash, files: [paths...] }] — groups of 2+.
 */
async function scan(root, onProgress) {
  const bigFiles = [];
  const bySize = new Map(); // size -> [paths]
  let lastReport = 0;
  let scanned = 0; // walk count (M4): progress used to report how many
  // BIG files were found instead of how many files were walked.
  const res = walk(root, (full, st) => {
    scanned += 1;
    if (st.size >= BIG_FILE_BYTES) bigFiles.push({ path: full, size: st.size });
    if (st.size > 0) {
      const arr = bySize.get(st.size) || [];
      arr.push(full);
      bySize.set(st.size, arr);
    }
    if (onProgress && Date.now() - lastReport > 500) {
      lastReport = Date.now();
      onProgress({ scanned });
    }
  });
  bigFiles.sort((a, b) => b.size - a.size);

  // Duplicates: only hash groups with 2+ same-size files.
  const duplicates = [];
  for (const [size, files] of bySize) {
    if (files.length < 2) continue;
    const byHash = new Map();
    for (const f of files) {
      if (size > MAX_HASH_BYTES) continue; // too big to hash quickly — skip honestly
      try {
        const h = await hashFile(f);
        const arr = byHash.get(h) || [];
        arr.push(f);
        byHash.set(h, arr);
      } catch (e) { /* unreadable mid-scan — skip */ }
    }
    for (const [hash, group] of byHash) {
      if (group.length > 1) duplicates.push({ size, hash, files: group });
    }
  }
  duplicates.sort((a, b) => b.size * b.files.length - a.size * a.files.length);
  return { bigFiles: bigFiles.slice(0, 200), duplicates: duplicates.slice(0, 100), scanned: res.scanned, capped: res.capped, root };
}

/**
 * Delete files permanently (rmSync — no Recycle Bin, no undo).
 *
 * CALLER-MUST-CONFIRM RULE (M15): this function deletes with no
 * confirmation of its own, so safety used to depend entirely on the
 * caller remembering to ask. It no longer does: the caller MUST pass
 * { confirmed: true } — the flag is only ever passed after the user
 * confirmed in a dialog (see main.js filescan:delete). Without it the
 * call is refused and nothing is deleted.
 */
function deleteFiles(paths, opts) {
  if (!opts || opts.confirmed !== true) {
    return { freed: 0, deleted: 0, errors: ['Refused: deleteFiles requires { confirmed: true } — the caller must confirm with the user first.'] };
  }
  let freed = 0, deleted = 0, errors = [];
  for (const p of paths) {
    try {
      const st = fs.statSync(p);
      if (!st.isFile()) { errors.push(`${p}: not a file anymore`); continue; }
      fs.rmSync(p, { force: true });
      freed += st.size; deleted += 1;
    } catch (e) {
      errors.push(`${p}: ${e.message}`);
    }
  }
  return { freed, deleted, errors };
}

module.exports = { scan, deleteFiles, BIG_FILE_BYTES };
