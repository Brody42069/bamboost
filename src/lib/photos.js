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
  const stack = [root];
  while (stack.length && out.length < (maxFiles || 5000)) {
    const cur = stack.pop();
    let entries;
    try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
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
  return out;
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

function findDuplicates(root, onProgress) {
  const files = walkImages(root, 5000);
  const hashed = [];
  for (let i = 0; i < files.length; i++) {
    const h = ahash(files[i]);
    if (h == null) continue;
    let size = 0;
    try { size = fs.statSync(files[i]).size; } catch (e) {}
    hashed.push({ path: files[i], hash: h, size });
    if (onProgress && i % 50 === 0) onProgress({ done: i, total: files.length });
  }
  // Group: union-find over pairs with Hamming distance <= 5.
  const parent = hashed.map((_, i) => i);
  const find = (x) => { while (parent[x] !== x) { parent[x] = parent[parent[x]]; x = parent[x]; } return x; };
  const union = (a, b) => { const ra = find(a), rb = find(b); if (ra !== rb) parent[ra] = rb; };
  for (let i = 0; i < hashed.length; i++) {
    for (let j = i + 1; j < hashed.length; j++) {
      if (hamming(hashed[i].hash, hashed[j].hash) <= 5) union(i, j);
    }
  }
  const groups = new Map();
  for (let i = 0; i < hashed.length; i++) {
    const r = find(i);
    if (!groups.has(r)) groups.set(r, []);
    groups.get(r).push(hashed[i]);
  }
  const dupes = [...groups.values()].filter((g) => g.length > 1)
    .map((g) => ({ files: g.sort((a, b) => b.size - a.size), totalBytes: g.reduce((a, f) => a + f.size, 0) }))
    .sort((a, b) => b.totalBytes - a.totalBytes);
  lastScan = { root: normPath(root), files: new Map(hashed.map((f) => [normPath(f.path), f.size])) };
  return { scanned: files.length, hashed: hashed.length, groups: dupes, root };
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

module.exports = { findDuplicates, deleteFiles, IMAGE_EXTS };
