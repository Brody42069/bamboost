'use strict';
/**
 * photos.js — Duplicate Photo Finder.
 *
 * Finds near-duplicate photos using perceptual hashing — not just
 * identical files, but the same shot taken three times.
 *
 * How: each image is decoded with Electron's nativeImage (no extra
 * dependencies), shrunk to 8×8, converted to grayscale, and hashed by
 * whether each pixel is above or below the average brightness (an
 * "average hash"). Two photos with a Hamming distance of 5 or less are
 * near-duplicates. Groups are shown side by side with sizes, and
 * deletion only happens for files the user picks.
 *
 * Catch, stated honestly: perceptual hashing can false-positive on
 * genuinely similar photos (burst shots of the same scene). That's why
 * you always pick — it never auto-deletes.
 */

const fs = require('fs');
const path = require('path');
const { nativeImage } = require('electron');

const IMAGE_EXTS = new Set(['.jpg', '.jpeg', '.png', '.webp', '.bmp', '.gif']);

// What the last scan actually found: resolved path -> size at scan time.
// deleteFiles() only ever deletes a path from this set. A path that was
// never scanned — a system file, a shortcut, a file from another folder,
// or one swapped in after the scan — is refused, never deleted.
let lastScan = null;

function normPath(p) {
  const r = path.resolve(p);
  return process.platform === 'win32' ? r.toLowerCase() : r;
}

function walkImages(root, maxFiles) {
  const out = [];
  const cap = maxFiles || 5000;
  const stack = [root];
  // The cap can be hit mid-directory: the remaining entries in that
  // directory's listing are never visited, even if the stack is empty
  // — so the "hit the cap with work left" flag is tracked separately
  // instead of trusting stack.length alone (which under-reported).
  let hitCapWithWorkLeft = false;
  while (stack.length && out.length < cap) {
    const cur = stack.pop();
    let entries;
    try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
      if (out.length >= cap) { hitCapWithWorkLeft = true; break; }
      const full = path.join(cur, e.name);
      try {
        if (e.isSymbolicLink()) continue;
        if (e.isDirectory()) { stack.push(full); continue; }
        if (e.isFile() && IMAGE_EXTS.has(path.extname(e.name).toLowerCase())) {
          out.push(full);
        }
      } catch (err) { /* skip */ }
    }
  }
  // M49: the walk silently stopped at the cap and the scan reported the
  // count as if the whole tree was scanned. `truncated` says honestly
  // whether folders were still unwalked when the cap was hit.
  return { files: out, truncated: hitCapWithWorkLeft || (out.length >= cap && stack.length > 0) };
}

function ahash(filePath) {
  try {
    const img = nativeImage.createFromPath(filePath);
    if (img.isEmpty()) return null;
    const small = img.resize({ width: 8, height: 8 });
    const bitmap = small.toBitmap(); // BGRA, 8*8*4 bytes
    const gray = [];
    for (let i = 0; i < 64; i++) {
      const b = bitmap[i * 4], g = bitmap[i * 4 + 1], r = bitmap[i * 4 + 2];
      gray.push(0.299 * r + 0.587 * g + 0.114 * b);
    }
    const avg = gray.reduce((a, b) => a + b, 0) / 64;
    let hash = 0n;
    for (let i = 0; i < 64; i++) {
      if (gray[i] > avg) hash |= (1n << BigInt(63 - i));
    }
    return hash;
  } catch (e) { return null; }
}

function hamming(a, b) {
  let x = a ^ b, n = 0;
  while (x) { n += Number(x & 1n); x >>= 1n; }
  return n;
}

/**
 * Group 64-bit average-hashes into near-duplicate groups (Hamming
 * distance <= 5). M49: the old code compared EVERY pair (~12.5M
 * comparisons for 5,000 files) on the main process. Hashes are grouped
 * before comparing: identical hashes union immediately, then the
 * remaining distinct hashes are bucketed by 6 blocks of the 64-bit
 * hash (11/11/11/11/10/10 bits) — two hashes within distance 5 must
 * share at least one whole block (pigeonhole: 5 differing bits spread
 * over 6 blocks leaves one block untouched) — so only pairs sharing a
 * bucket are ever compared. Returns groups of indices (length > 1).
 * Exported so the grouping can be unit-tested without Electron.
 */
function groupNearDuplicates(hashes) {
  const parent = hashes.map((_, i) => i);
  const find = (x) => { while (parent[x] !== x) { parent[x] = parent[parent[x]]; x = parent[x]; } return x; };
  const union = (a, b) => { const ra = find(a), rb = find(b); if (ra !== rb) parent[ra] = rb; };
  // Identical hashes are duplicates (distance 0) — union at once.
  const byHash = new Map();
  for (let i = 0; i < hashes.length; i++) {
    const k = hashes[i].toString();
    if (byHash.has(k)) union(byHash.get(k), i);
    else byHash.set(k, i);
  }
  // One representative per distinct hash, bucketed by hash blocks.
  const reps = [...byHash.values()];
  const BLOCKS = [[0, 11], [11, 11], [22, 11], [33, 11], [44, 10], [54, 10]];
  const buckets = new Map();
  for (const i of reps) {
    const h = hashes[i];
    for (let b = 0; b < BLOCKS.length; b++) {
      const [off, len] = BLOCKS[b];
      const key = b + ':' + ((h >> BigInt(off)) & ((1n << BigInt(len)) - 1n)).toString();
      if (!buckets.has(key)) buckets.set(key, []);
      buckets.get(key).push(i);
    }
  }
  const seenPairs = new Set();
  for (const members of buckets.values()) {
    for (let a = 0; a < members.length; a++) {
      for (let b = a + 1; b < members.length; b++) {
        const i = members[a], j = members[b];
        const pk = i < j ? i + ':' + j : j + ':' + i;
        if (seenPairs.has(pk)) continue;
        seenPairs.add(pk);
        if (hamming(hashes[i], hashes[j]) <= 5) union(i, j);
      }
    }
  }
  const groups = new Map();
  for (let i = 0; i < hashes.length; i++) {
    const r = find(i);
    if (!groups.has(r)) groups.set(r, []);
    groups.get(r).push(i);
  }
  return [...groups.values()].filter((g) => g.length > 1);
}

function findDuplicates(root, onProgress) {
  const { files, truncated } = walkImages(root, 5000);
  const hashed = [];
  for (let i = 0; i < files.length; i++) {
    const h = ahash(files[i]);
    if (h == null) continue;
    let size = 0;
    try { size = fs.statSync(files[i]).size; } catch (e) {}
    hashed.push({ path: files[i], hash: h, size });
    if (onProgress && i % 50 === 0) onProgress({ done: i, total: files.length });
  }
  const groups = groupNearDuplicates(hashed.map((h) => h.hash))
    .map((idxs) => idxs.map((i) => hashed[i]));
  const dupes = groups
    .map((g) => ({ files: g.sort((a, b) => b.size - a.size), totalBytes: g.reduce((a, f) => a + f.size, 0) }))
    .sort((a, b) => b.totalBytes - a.totalBytes);
  lastScan = { root: normPath(root), files: new Map(hashed.map((f) => [normPath(f.path), f.size])) };
  return { scanned: files.length, hashed: hashed.length, groups: dupes, root, capped: truncated };
}

function deleteFiles(paths) {
  let freed = 0, deleted = 0, errors = [];
  if (!lastScan) {
    return { freed: 0, deleted: 0, errors: ['No photo scan has run in this session — run Find Duplicates first, then delete only the photos it found. Nothing was deleted.'] };
  }
  for (const p of paths) {
    try {
      if (typeof p !== 'string' || !p) { errors.push(`${p}: not a file path.`); continue; }
      const resolved = normPath(p);
      // Re-check against the scan that found it: right type, right
      // folder (under the scanned root), the exact file the scan saw
      // (same size — a path swapped in after the scan is refused),
      // a real file and not a shortcut/symlink.
      if (!lastScan.files.has(resolved)) { errors.push(`${p}: refused — this photo was not found by the last scan.`); continue; }
      if (!IMAGE_EXTS.has(path.extname(p).toLowerCase())) { errors.push(`${p}: refused — not an image file.`); continue; }
      if (!resolved.startsWith(lastScan.root + path.sep) && resolved !== lastScan.root) { errors.push(`${p}: refused — outside the scanned folder.`); continue; }
      const lst = fs.lstatSync(p);
      if (lst.isSymbolicLink() || !lst.isFile()) { errors.push(`${p}: refused — not a real file.`); continue; }
      if (lst.size !== lastScan.files.get(resolved)) { errors.push(`${p}: refused — the file changed since the scan; re-scan before deleting it.`); continue; }
      fs.rmSync(p, { force: true });
      freed += lst.size; deleted += 1;
    } catch (e) { errors.push(`${p}: ${e.message}`); }
  }
  return { freed, deleted, errors };
}

module.exports = { findDuplicates, deleteFiles, groupNearDuplicates, walkImages, IMAGE_EXTS };
