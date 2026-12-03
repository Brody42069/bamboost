'use strict';
/**
 * remediation.js — Ransomware auto-remediation copies.
 *
 * BamBoost keeps its own backup copies of files in the protected folders
 * (Documents / Pictures / Desktop), so an attack can be rolled back even
 * when Windows shadow copies don't exist — which is exactly when
 * ransomware deletes them first.
 *
 * How it works (honestly):
 *  - Copy-on-first-change: when BamBoost first notices a protected file
 *    change, it copies the file into its vault — once per file per day,
 *    so a file edited 50 times doesn't fill the vault with 50 copies.
 *    The copy is the version BamBoost saw when it noticed the change, so
 *    the very first change to a file may already be in the copy — the
 *    vault protects against the SECOND change onwards, and against
 *    ransomware encrypting everything after that first touch. A true
 *    pre-change copy needs a filesystem filter driver, which BamBoost
 *    does not have — and the UI says exactly that.
 *  - Rolling cap: default 2 GB (user-set). When the vault passes the cap,
 *    the oldest copies are deleted first. The vault size is always shown.
 *  - Restore: copies the vault versions back over the current files, one
 *    click, with a Time Machine event recording what was restored.
 *    Restore is PER FILE (Brody's decision, 2026-11-25: one-by-one
 *    review — keep in quarantine / fix (restore) / get rid of it — not
 *    restore-all). Each file's original path is validated: it must sit
 *    inside a protected folder (Documents / Pictures / Desktop), a
 *    current file that is newer than the vault copy is never silently
 *    overwritten (the caller is told to confirm), and the current
 *    version is backed up before any overwrite. The old restoreAll()
 *    is kept for compatibility but now runs the same per-file checks
 *    and SKIPS anything unsafe or unconfirmed instead of restoring it.
 *  - Limits, stated plainly: files over 50 MB are not copied (too big to
 *    snapshot on every change); a file changed before BamBoost ever saw it
 *    has no copy to restore from.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const MAX_FILE_BYTES = 50 * 1024 * 1024; // 50 MB per file

/** Folders a vault copy may ever be restored into. Nothing else. */
function protectedRoots() {
  const home = os.homedir();
  return ['Documents', 'Pictures', 'Desktop'].map((d) => path.join(home, d));
}

function isInsideProtected(filePath) {
  if (typeof filePath !== 'string' || !path.isAbsolute(filePath)) return false;
  const resolved = path.resolve(filePath);
  const cmp = process.platform === 'win32' ? (s) => s.toLowerCase() : (s) => s;
  return protectedRoots().some((root) => {
    const r = cmp(path.resolve(root));
    return cmp(resolved) === r || cmp(resolved).startsWith(r + path.sep);
  });
}

/** A vault entry name must be a plain filename — no separators, no traversal. */
function safeVaultName(name) {
  if (typeof name !== 'string' || !name || name === '.' || name === '..') return null;
  if (name.includes('/') || name.includes('\\')) return null;
  return path.basename(name) === name ? name : null;
}

function sha256FileSync(filePath) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(1024 * 1024);
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) hash.update(buf.subarray(0, n));
  } finally { fs.closeSync(fd); }
  return hash.digest('hex');
}

function readMeta(vault, name) {
  try {
    const meta = JSON.parse(fs.readFileSync(path.join(vault, name + '.json'), 'utf8'));
    if (!meta || typeof meta.original !== 'string') return null;
    return meta;
  } catch (e) { return null; }
}

/**
 * Full info on one vault entry — everything the one-by-one review UI
 * needs to show the file (what it is, when it arrived) and decide.
 * `currentNewer` is true when the file at the original path was changed
 * after the vault copy was taken: restoring would replace a newer file
 * with an older copy, so the UI must confirm first.
 */
function vaultEntry(store, userDataDir, name) {
  const vault = vaultDir(userDataDir);
  const full = path.join(vault, name);
  let st;
  try { st = fs.statSync(full); if (!st.isFile()) return null; } catch (e) { return null; }
  const meta = readMeta(vault, name);
  let hash = null;
  try { hash = sha256FileSync(full); } catch (e) { /* unreadable — hash stays null */ }
  let current = null;
  if (meta) {
    try {
      const cst = fs.statSync(meta.original);
      current = { exists: true, size: cst.size, mtime: new Date(cst.mtimeMs).toISOString(), mtimeMs: cst.mtimeMs };
    } catch (e) { current = { exists: false }; }
  }
  const copyTakenAt = meta && meta.at ? Date.parse(meta.at) : null;
  // N19: a sidecar with no `at` field used to make copyTakenAt null,
  // which made currentNewer false — so a restore could overwrite a
  // newer live file without asking. Fall back to the sidecar file's own
  // date (it is written the moment the copy is taken, so its mtime is
  // the copy time); if even that cannot be read, the copy time is
  // unknown and the check asks instead of assuming the copy is newer.
  let copyTime = (copyTakenAt != null && !isNaN(copyTakenAt)) ? copyTakenAt : null;
  let sidecarMtime = null;
  if (copyTime == null && meta) {
    try { sidecarMtime = fs.statSync(path.join(vault, name + '.json')).mtimeMs; } catch (e) { /* no sidecar stat */ }
    if (sidecarMtime != null) copyTime = sidecarMtime;
  }
  const copyTimeUnknown = copyTime == null;
  return {
    vaultName: name,
    original: meta ? meta.original : null,
    originalValid: !!meta && isInsideProtected(meta.original),
    // N19: quarantinedAt shows the sidecar mtime when `at` is missing
    // OR unparseable — never a raw garbage string, never "unknown time".
    quarantinedAt: meta ? ((copyTakenAt != null && !isNaN(copyTakenAt)) ? meta.at : (sidecarMtime != null ? new Date(sidecarMtime).toISOString() : null)) : null, // when BamBoost took the copy
    vaultSize: st.size,
    vaultMtime: new Date(st.mtimeMs).toISOString(),
    size: meta ? meta.size : null,
    hash,
    current,
    currentNewer: !!(current && current.exists && (copyTimeUnknown || current.mtimeMs > copyTime)),
    hasMeta: !!meta,
  };
}

/** Every vault entry with its full info, newest copy first. */
function listVault(store, userDataDir) {
  const vault = vaultDir(userDataDir);
  let names = [];
  try {
    names = fs.readdirSync(vault, { withFileTypes: true })
      .filter((f) => f.isFile() && !f.name.endsWith('.json'))
      .map((f) => f.name);
  } catch (e) { return []; }
  return names
    .map((n) => vaultEntry(store, userDataDir, n))
    .filter(Boolean)
    .sort((a, b) => new Date(b.quarantinedAt || 0) - new Date(a.quarantinedAt || 0));
}

function backupDir(userDataDir) {
  return path.join(userDataDir, 'remediation-backups');
}

function vaultDir(userDataDir) {
  return path.join(userDataDir, 'remediation-vault');
}

function vaultSizeMB(dir) {
  let total = 0;
  let count = 0;
  try {
    for (const f of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!f.isFile()) continue;
      try { total += fs.statSync(path.join(dir, f.name)).size; count += 1; } catch (e) { /* gone */ }
    }
  } catch (e) { /* vault does not exist yet */ }
  return { mb: Math.round(total / 1024 / 1024 * 10) / 10, count };
}

/** Copy a file into the vault if it isn't already copied today. */
function snapshotFile(store, userDataDir, filePath) {
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile() || st.size === 0 || st.size > MAX_FILE_BYTES) return { ok: false, reason: st.size > MAX_FILE_BYTES ? 'too large to snapshot (>50 MB)' : 'not a file' };
    const vault = vaultDir(userDataDir);
    fs.mkdirSync(vault, { recursive: true });
    const hash = crypto.createHash('sha256').update(filePath).digest('hex').slice(0, 16);
    const day = new Date().toISOString().slice(0, 10);
    const name = `${day}-${hash}-${path.basename(filePath)}`;
    const dest = path.join(vault, name);
    if (fs.existsSync(dest)) return { ok: true, already: true };
    fs.copyFileSync(filePath, dest);
    // Keep the original path alongside, in a sidecar, so restore knows where it goes.
    fs.writeFileSync(dest + '.json', JSON.stringify({ original: filePath, at: new Date().toISOString(), size: st.size }), 'utf8');
    const rem = store.data.remediation || {};
    rem.copies = (rem.copies || 0) + 1;
    rem.lastCopy = new Date().toISOString();
    store.data.remediation = rem;
    store.save();
    prune(store, userDataDir);
    return { ok: true, dest };
  } catch (e) {
    return { ok: false, reason: e.message };
  }
}

/** Delete oldest copies until the vault is under the cap. */
function prune(store, userDataDir) {
  try {
    const vault = vaultDir(userDataDir);
    const capMB = ((store.data.remediation || {}).capGB || 2) * 1024;
    let { mb } = vaultSizeMB(vault);
    if (mb <= capMB) return { pruned: 0 };
    const files = fs.readdirSync(vault, { withFileTypes: true })
      .filter((f) => f.isFile() && !f.name.endsWith('.json'))
      .map((f) => ({ name: f.name, at: fs.statSync(path.join(vault, f.name)).mtimeMs }))
      .sort((a, b) => a.at - b.at);
    let pruned = 0;
    for (const f of files) {
      if (mb <= capMB) break;
      try {
        const sz = fs.statSync(path.join(vault, f.name)).size;
        fs.unlinkSync(path.join(vault, f.name));
        try { fs.unlinkSync(path.join(vault, f.name + '.json')); } catch (e) { /* no sidecar */ }
        mb -= sz / 1024 / 1024;
        pruned += 1;
      } catch (e) { /* gone */ }
    }
    return { pruned };
  } catch (e) { return { pruned: 0 }; }
}

function status(store, userDataDir) {
  const vault = vaultDir(userDataDir);
  const { mb, count } = vaultSizeMB(vault);
  const rem = store.data.remediation || {};
  return {
    available: true,
    enabled: store.data.settings ? store.data.settings.remediationCopies !== false : true,
    capGB: rem.capGB || 2,
    vaultMB: mb,
    copies: count,
    lastCopy: rem.lastCopy || null,
    vault,
  };
}

function setCap(store, capGB) {
  const rem = store.data.remediation || {};
  rem.capGB = Math.max(0.5, Math.min(20, Number(capGB) || 2));
  store.data.remediation = rem;
  store.save();
  return rem.capGB;
}

/**
 * Restore ONE vault copy to its original location (Brody's decision:
 * one-by-one review, not restore-all). Checks, in order:
 *  1. the sidecar must exist and name a path inside a protected folder
 *     (Documents / Pictures / Desktop) — a planted or stale sidecar
 *     can never write a file anywhere else;
 *  2. if the current file is newer than the vault copy, restore refuses
 *     unless opts.force is true — the caller (the review UI) confirms
 *     with the user first, and the result carries needsConfirm: true;
 *  3. if a current file exists, it is backed up into
 *     <userData>/remediation-backups/ BEFORE it is overwritten, so a
 *     restore can itself be undone.
 * Returns { ok, path, backupPath } or { ok: false, error } /
 * { ok: false, needsConfirm: true, reason, current }.
 */
function restoreOne(store, userDataDir, vaultName, opts) {
  const name = safeVaultName(vaultName);
  if (!name) return { ok: false, error: 'Not a valid vault entry name.' };
  const vault = vaultDir(userDataDir);
  const full = path.join(vault, name);
  const entry = vaultEntry(store, userDataDir, name);
  if (!entry) return { ok: false, error: 'No such file in the vault.' };
  if (!entry.hasMeta) return { ok: false, error: 'No record of where this copy came from, so it cannot be restored safely.' };
  if (!entry.originalValid) {
    return { ok: false, error: `The recorded location (${entry.original}) is not inside a protected folder (Documents, Pictures, Desktop) — restore refused.` };
  }
  if (entry.currentNewer && !(opts && opts.force === true)) {
    return {
      ok: false, needsConfirm: true,
      reason: 'The file at the original location is newer than the vault copy. Restoring would replace it with the older copy.',
      current: entry.current, quarantinedAt: entry.quarantinedAt,
    };
  }
  let backupPath = null;
  try {
    if (entry.current && entry.current.exists) {
      const dir = backupDir(userDataDir);
      fs.mkdirSync(dir, { recursive: true });
      backupPath = path.join(dir, `${Date.now()}-${name}`);
      fs.copyFileSync(entry.original, backupPath);
    }
    fs.mkdirSync(path.dirname(entry.original), { recursive: true });
    fs.copyFileSync(full, entry.original);
  } catch (e) {
    return { ok: false, error: 'Could not restore the file: ' + e.message, backupPath };
  }
  store.addEvent('action', `Remediation restore: ${path.basename(entry.original)}`,
    `Restored from BamBoost's copy taken ${entry.quarantinedAt || 'at an unknown time'}.` +
    (backupPath ? ` The version that was there was backed up first (${backupPath}).` : ' Nothing was there to back up.'), 'success');
  return { ok: true, path: entry.original, backupPath };
}

/** Delete ONE vault copy (and its sidecar) for good. This is the review UI's "get rid of it". */
function deleteOne(store, userDataDir, vaultName) {
  const name = safeVaultName(vaultName);
  if (!name) return { ok: false, error: 'Not a valid vault entry name.' };
  const vault = vaultDir(userDataDir);
  const full = path.join(vault, name);
  if (!fs.existsSync(full)) return { ok: false, error: 'No such file in the vault.' };
  try {
    fs.unlinkSync(full);
    try { fs.unlinkSync(full + '.json'); } catch (e) { /* no sidecar */ }
  } catch (e) {
    return { ok: false, error: 'Could not delete the vault copy: ' + e.message };
  }
  store.addEvent('action', `Remediation vault: deleted ${name}`, 'The vault copy was deleted for good. The live file (if any) was not touched.', 'info');
  return { ok: true, vaultName: name };
}

/**
 * Keep ONE file in quarantine — the review UI's "keep it here". Records
 * the decision (with the file's info) in the store so the review screen
 * can show it as already reviewed instead of asking again.
 */
function keepOne(store, userDataDir, vaultName) {
  const name = safeVaultName(vaultName);
  if (!name) return { ok: false, error: 'Not a valid vault entry name.' };
  const entry = vaultEntry(store, userDataDir, name);
  if (!entry) return { ok: false, error: 'No such file in the vault.' };
  const rem = store.data.remediation || {};
  rem.reviewed = rem.reviewed || {};
  rem.reviewed[name] = { decision: 'keep', at: new Date().toISOString(), original: entry.original };
  store.data.remediation = rem;
  store.save();
  return { ok: true, vaultName: name, decision: 'keep' };
}

/**
 * Restore every vault copy — kept for compatibility, but now runs the
 * same per-file checks as restoreOne and SKIPS anything unsafe or
 * unconfirmed instead of restoring it. The review UI should call
 * restoreOne per file (Brody's decision); this is only a bulk path for
 * callers that already confirmed every entry.
 */
function restoreAll(store, userDataDir, opts) {
  const restored = [];
  const skipped = [];
  const failed = [];
  let entries = [];
  try { entries = listVault(store, userDataDir); } catch (e) { return { ok: false, error: 'Vault could not be read: ' + e.message }; }
  for (const entry of entries) {
    const res = restoreOne(store, userDataDir, entry.vaultName, opts);
    if (res.ok) restored.push(res.path);
    else if (res.needsConfirm) skipped.push(entry.vaultName + ': current file is newer — needs confirmation');
    else skipped.push(entry.vaultName + ': ' + (res.error || 'not restored'));
  }
  if (!entries.length) skipped.push('Nothing to restore — the vault is empty.');
  store.addEvent('action', `Remediation restore: ${restored.length} file(s) restored from BamBoost's copies`,
    restored.length ? restored.slice(0, 10).join('; ') + (restored.length > 10 ? ` (+${restored.length - 10} more)` : '') : 'Nothing to restore — the vault is empty.',
    restored.length ? 'success' : 'info');
  return { ok: true, restored: restored.length, restoredPaths: restored, skipped, failed };
}

module.exports = { snapshotFile, prune, status, setCap, restoreAll, restoreOne, deleteOne, keepOne, listVault, vaultEntry, isInsideProtected, vaultDir, MAX_FILE_BYTES };
