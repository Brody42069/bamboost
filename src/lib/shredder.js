'use strict';
/**
 * shredder.js — File shredder (secure delete).
 *
 * Deleting a file does not erase it — the data stays on disk until
 * something overwrites it. Shredding overwrites the file's bytes before
 * deleting it, so the content cannot be recovered with undelete tools.
 *
 * How it works: 3 passes of random bytes (crypto.randomBytes, the same
 * quality of randomness Windows uses for keys), then unlink. The UI
 * always confirms first, shows bytes shredded, and records it in the
 * log. Shredding is for files the user picks — BamBoost never shreds
 * anything on its own, and it never touches system files.
 *
 * Enforced in code (not just claimed): symlinks are refused outright,
 * the Windows folder, drive roots and BamBoost's own data folder are
 * refused — the one exception is the quarantine vault inside the data
 * folder, which the vault-shred feature legitimately empties. The pass
 * count is validated: an invalid value falls back to 3 and the log
 * records what actually ran, never what was asked for.
 *
 * Honest limit: on SSDs, wear-levelling means the drive itself may keep
 * old copies of the data in blocks the OS cannot see. Shredding makes
 * recovery far harder, but on an SSD it is not a mathematical guarantee
 * — and BamBoost says so in the UI.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PASSES = 3;

/** A pass count is only believed if it is a positive integer. */
function validPasses(passes) {
  return Number.isInteger(passes) && passes > 0 ? passes : PASSES;
}

/**
 * Refusal reason for a path, or null if it may be shredded.
 * `store` is needed to know BamBoost's own data folder.
 */
function deniedReason(filePath, store) {
  let resolved;
  try { resolved = path.resolve(filePath); } catch (e) { return 'Refused: this path cannot be resolved.'; }
  if (process.platform === 'win32') {
    const sysRoot = (process.env.SystemRoot || 'C:\\Windows').toLowerCase();
    const lower = resolved.toLowerCase();
    if (lower === sysRoot || lower.startsWith(sysRoot + path.sep)) {
      return 'Refused: this is inside the Windows system folder.';
    }
  }
  if (resolved === path.parse(resolved).root) return 'Refused: this is a drive root.';
  if (store && store.file) {
    const dataDir = path.dirname(store.file);
    const vaultDir = path.join(dataDir, 'quarantine');
    const inData = resolved === dataDir || resolved.startsWith(dataDir + path.sep);
    const inVault = resolved === vaultDir || resolved.startsWith(vaultDir + path.sep);
    if (inData && !inVault) return 'Refused: this is inside BamBoost\'s own data folder.';
  }
  return null;
}

function shredFile(filePath, passes, store) {
  // lstat, not stat: a symlink must be refused, never followed — its
  // target's bytes must never be overwritten through the link.
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink()) return { ok: false, error: 'Refused: this is a shortcut (symlink), not a real file. Shred the real file itself if that is what you mean.' };
  if (!st.isFile()) return { ok: false, error: 'Not a file.' };
  const denied = deniedReason(filePath, store);
  if (denied) return { ok: false, error: denied };
  const n = validPasses(passes);
  const size = st.size;
  const fd = fs.openSync(filePath, 'r+');
  try {
    const chunk = 1024 * 1024;
    for (let p = 0; p < n; p++) {
      let written = 0;
      while (written < size) {
        const len = Math.min(chunk, size - written);
        const buf = crypto.randomBytes(len);
        fs.writeSync(fd, buf, 0, len, written);
        written += len;
      }
      fs.fsyncSync(fd);
    }
  } finally {
    fs.closeSync(fd);
  }
  fs.unlinkSync(filePath);
  return { ok: true, bytes: size, passes: n };
}

/** Shred a list of files. Returns per-file results + totals. */
function shred(store, paths, passes) {
  const results = [];
  let bytes = 0;
  let count = 0;
  const n = validPasses(passes);
  for (const p of paths || []) {
    try {
      const r = shredFile(p, n, store);
      if (r.ok) { bytes += r.bytes; count += 1; results.push({ file: p, ok: true, bytes: r.bytes }); }
      else results.push({ file: p, ok: false, error: r.error });
    } catch (e) {
      results.push({ file: p, ok: false, error: e.message });
    }
  }
  const log = store.data.shredderLog || [];
  log.unshift({ ts: new Date().toISOString(), files: count, bytes, passes: n });
  store.data.shredderLog = log.slice(0, 50);
  store.save();
  if (count) {
    store.addEvent('action', `File shredder: ${count} file(s) securely deleted (${Math.round(bytes / 1024 / 1024 * 10) / 10} MB, ${n} passes)`,
      'Overwritten with random bytes, then deleted. On SSDs, wear-levelling means this is much harder to recover, not a mathematical guarantee.', 'success');
  }
  return { ok: true, shredded: count, bytes, results };
}

/**
 * N21: shred a quarantine vault (vault files + their .json sidecar
 * notes). The files go FIRST, then only the notes whose file actually
 * shredded. The old caller shredded everything in one readdir-order
 * pass, so a note could go before its file — and if that file's shred
 * then failed (a link, which shredding refuses), the file was left
 * present with no record of where it came from. A note whose file
 * failed to shred is KEPT, so the file keeps its record and can be
 * restored; an orphan note (no vault file beside it) is shredded,
 * since its file is already gone.
 */
function shredVault(store, files, passes) {
  const vaultFiles = (files || []).filter((f) => !f.endsWith('.json'));
  const sidecars = (files || []).filter((f) => f.endsWith('.json'));
  const first = shred(store, vaultFiles, passes);
  const shreddedOk = new Set((first.results || []).filter((r) => r.ok).map((r) => r.file));
  const notesToShred = sidecars.filter((s) => {
    const base = s.slice(0, -'.json'.length);
    return !vaultFiles.includes(base) || shreddedOk.has(base);
  });
  const second = notesToShred.length ? shred(store, notesToShred, passes) : { ok: true, shredded: 0, bytes: 0, results: [] };
  return { ok: true, shredded: first.shredded + second.shredded, bytes: first.bytes + second.bytes, results: [...(first.results || []), ...(second.results || [])] };
}

function log(store) {
  return store.data.shredderLog || [];
}

module.exports = { shred, shredFile, shredVault, log, PASSES };
