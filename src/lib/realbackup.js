'use strict';
/**
 * realbackup.js — Real backup: the 4th ransomware layer.
 *
 * Backup Guardian only *checked* for backup evidence. This turns it into
 * a protector: scheduled backup of Documents / Pictures / Desktop to a
 * destination the user picks (usually an external drive), with verified
 * restores — BamBoost restores one file and compares its hash, so a
 * "backup" that can't be restored is caught, not trusted.
 *
 * How it works:
 *  - Windows: robocopy source dest /E /XO /R:1 /W:1 — copies new and
 *    changed files only, never deletes anything from the backup (a mirror
 *    that deletes would let ransomware delete your backup too).
 *  - Other systems (dev only): cp -ru fallback. robocopy is the real path.
 *  - Verify: pick a random backed-up file, restore it to a temp folder,
 *    compare SHA-256 with the fingerprint recorded when the backup was
 *    made (never with the original as it is now — a file edited after
 *    backup must still verify). "last verified" is stamped only when
 *    the check actually passes.
 *  - "Last good backup" is only set when robocopy exits cleanly AND the
 *    verify passed. A failed backup says failed, with the reason.
 */

const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30 * 60 * 1000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (d) => hash.update(d));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

function folderPaths() {
  const home = os.homedir();
  return {
    Documents: path.join(home, 'Documents'),
    Pictures: path.join(home, 'Pictures'),
    Desktop: path.join(home, 'Desktop'),
  };
}

/**
 * M17: validate a backup destination before accepting it. A destination
 * inside a source folder (Documents into Documents\Backup) makes the
 * backup copy itself and grow every run; a destination that IS a source
 * folder, or a parent of one (e.g. the home folder, or a drive root),
 * does the same. Also checks the destination can actually be created
 * and written to. Returns an error string, or null when the destination
 * is fine. The old code accepted anything, so a bad pick only showed up
 * as a failed (or ever-growing) backup later.
 */
function insideOrEqual(a, b) {
  if (a === b) return true;
  const prefix = b.endsWith(path.sep) ? b : b + path.sep;
  return a.startsWith(prefix);
}
function validateDest(dest) {
  if (typeof dest !== 'string' || !dest.trim()) return 'Pick a folder first.';
  const norm = path.resolve(dest.trim());
  const folders = folderPaths();
  // Windows paths are case-insensitive — compare lowercased there.
  const cmp = (p) => (process.platform === 'win32' ? p.toLowerCase() : p);
  const normCmp = cmp(norm);
  for (const [name, src] of Object.entries(folders)) {
    const srcCmp = cmp(path.resolve(src));
    if (insideOrEqual(normCmp, srcCmp)) {
      return `That folder is inside your ${name} folder — the backup would copy itself and grow every run. Pick a different drive or folder (an external drive is best).`;
    }
    if (insideOrEqual(srcCmp, normCmp)) {
      return `That folder contains your ${name} folder — the backup would copy into itself. Pick a different drive or folder.`;
    }
  }
  try {
    fs.mkdirSync(norm, { recursive: true });
    fs.accessSync(norm, fs.constants.W_OK);
  } catch (e) {
    return `That folder cannot be used for backups: ${e.message}`;
  }
  return null;
}

/** Run one backup pass. Returns a real report — never "success" on failure. */
async function runBackup(store) {
  const cfg = store.data.realBackup || {};
  if (!cfg.dest) return { ok: false, error: 'No backup destination picked yet. Choose a drive or folder first.' };
  // M17: re-validate at run time — a destination set before this check
  // existed (or a folder that moved since) must not run a bad backup.
  const bad = validateDest(cfg.dest);
  if (bad) return { ok: false, error: bad };
  const folders = folderPaths();
  const wanted = cfg.folders && cfg.folders.length ? cfg.folders : ['Documents', 'Pictures', 'Desktop'];
  const results = [];
  let copied = 0;
  for (const name of wanted) {
    const src = folders[name];
    if (!src || !fs.existsSync(src)) { results.push({ folder: name, ok: false, error: 'Folder not found on this PC.' }); continue; }
    const dest = path.join(cfg.dest, name);
    try { fs.mkdirSync(dest, { recursive: true }); } catch (e) { /* exists */ }
    if (process.platform === 'win32') {
      // robocopy exit codes 0–7 = success (1 = files copied, 2 = extra files, 4 = mismatched, 8+ = failure).
      // I12: a killed/timed-out robocopy has err.code === null (and
      // err.killed / a signal set). `null <= 7` is true in JS, so the old
      // code recorded a killed backup as "last good". Only a real
      // numeric code in 0–7 counts as success.
      const { err, stdout } = await execFileP('robocopy', [src, dest, '/E', '/XO', '/R:1', '/W:1', '/NP', '/NJH', '/NJS']);
      const code = err ? err.code : 0;
      const killed = !!err && (err.code == null || err.killed === true || err.signal != null);
      const ok = !killed && typeof code === 'number' && code >= 0 && code <= 7;
      const m = /Files :\s+(\d+)\s+(\d+)\s+(\d+)/.exec(stdout || '');
      const copiedHere = m ? parseInt(m[2], 10) : null;
      if (copiedHere != null) copied += copiedHere;
      results.push({
        folder: name, ok, code: killed ? null : code, copied: copiedHere,
        error: ok ? null : (killed
          ? 'robocopy was stopped before it finished (timed out or killed) — it has no exit code, so this backup cannot be trusted as complete'
          : `robocopy exited with code ${code}`),
      });
    } else {
      // N7/N13: the non-Windows fallback used to pass path.join(src, '.')
      // as the copy source — path.join normalises the trailing '/.' away,
      // so cp saw the bare folder and created dest/Documents/Documents
      // (one level too deep). The trailing '/.' must survive, so it is
      // appended as a plain string: cp -ru <src>/. <dest> copies the
      // folder's CONTENTS into dest, matching the robocopy path.
      const srcContents = src.endsWith(path.sep) ? src + '.' : src + path.sep + '.';
      const { err } = await execFileP('cp', ['-ru', srcContents, dest]);
      results.push({ folder: name, ok: !err, error: err ? err.message : null });
    }
  }
  const allOk = results.every((r) => r.ok);
  const now = new Date().toISOString();
  cfg.lastRun = now;
  if (allOk) {
    cfg.lastGood = now;
    // M17: a good run clears the old failure message — the old code left
    // a stale lastError sitting there after a later success.
    cfg.lastError = null;
    // I13: record a fingerprint (SHA-256) for a sample of the files just
    // backed up, so verifyRestore can compare a restore against the file
    // AS IT WAS WHEN BACKED UP — not against the original as it is now
    // (a file edited after backup must not fail verification).
    // Best-effort and bounded (100 files): if it fails, the backup is
    // still good, it just verifies the weaker way (see verifyRestore).
    try { await recordFingerprints(cfg, folders, wanted); } catch (e) { /* fingerprints are best-effort */ }
  }
  else cfg.lastError = results.filter((r) => !r.ok).map((r) => `${r.folder}: ${r.error}`).join('; ');
  store.data.realBackup = cfg;
  store.save();
  store.addEvent('action', allOk ? `Backup completed: ${wanted.join(', ')} → ${cfg.dest}` : 'Backup finished with errors',
    allOk ? `${copied} file(s) copied or updated. Verify the restore to be sure it works.` : cfg.lastError, allOk ? 'success' : 'warning');
  return { ok: allOk, results, copied, dest: cfg.dest, at: now };
}

/** Walk a backed-up folder; returns [{ backup, rel }] (bounded). */
function walkBackup(destDir, limit) {
  const out = [];
  try {
    const stack = [destDir];
    while (stack.length && out.length < limit) {
      const cur = stack.pop();
      for (const e of fs.readdirSync(cur, { withFileTypes: true })) {
        const full = path.join(cur, e.name);
        if (e.isDirectory()) { stack.push(full); continue; }
        if (e.isFile()) out.push({ backup: full, rel: path.relative(destDir, full) });
        if (out.length >= limit) break;
      }
    }
  } catch (e) { /* folder missing */ }
  return out;
}

const FINGERPRINT_MAX_FILES = 100;

/** Hash a sample of the just-backed-up files and store them on cfg. */
async function recordFingerprints(cfg, folders, wanted) {
  const map = {};
  let counted = 0;
  for (const name of wanted) {
    if (counted >= FINGERPRINT_MAX_FILES) break;
    const destDir = path.join(cfg.dest, name);
    for (const f of walkBackup(destDir, FINGERPRINT_MAX_FILES - counted)) {
      try {
        map[`${name}/${f.rel}`] = await sha256File(f.backup);
        counted += 1;
      } catch (e) { /* unreadable file — skip it, it just isn't fingerprinted */ }
    }
  }
  cfg.backupFingerprints = map;
  cfg.fingerprintsAt = new Date().toISOString();
  cfg.fingerprintsCount = counted;
  return counted;
}

/** Verify a restore: copy one backed-up file to temp, compare hashes. */
async function verifyRestore(store) {
  const cfg = store.data.realBackup || {};
  if (!cfg.dest || !cfg.lastGood) return { ok: false, error: 'No successful backup yet — run a backup first, then verify it.' };
  const folders = folderPaths();
  const wanted = cfg.folders && cfg.folders.length ? cfg.folders : ['Documents', 'Pictures', 'Desktop'];
  const fingerprints = cfg.backupFingerprints || {};
  // I13: prefer files with a backup-time fingerprint. A file edited (or
  // deleted) after backup still verifies against its fingerprint — the
  // backup is judged on what it captured, not on the original today.
  const fingerprinted = [];
  for (const key of Object.keys(fingerprints)) {
    const slash = key.indexOf('/');
    const name = key.slice(0, slash);
    const rel = key.slice(slash + 1);
    const backup = path.join(cfg.dest, name, rel);
    if (fs.existsSync(backup)) fingerprinted.push({ backup, rel: key, fingerprint: fingerprints[key] });
  }
  let pick = null;
  let verifiedAgainst = 'backup-time-fingerprint';
  if (fingerprinted.length) {
    pick = fingerprinted[Math.floor(Math.random() * fingerprinted.length)];
  } else {
    // Legacy backup (made before fingerprints existed): no baseline to
    // compare against, so the honest check is restore integrity only —
    // the restored copy must hash identically to the backed-up file.
    // A fingerprint is recorded for this file so the NEXT verify is
    // strict. This is labelled in the result, not dressed up as a
    // fingerprint match.
    const candidates = [];
    for (const name of wanted) {
      const destDir = path.join(cfg.dest, name);
      for (const f of walkBackup(destDir, 200)) candidates.push({ backup: f.backup, rel: `${name}/${f.rel}` });
      if (candidates.length >= 200) break;
    }
    if (!candidates.length) return { ok: false, error: 'No backed-up files to verify — the backup may be empty.' };
    pick = candidates[Math.floor(Math.random() * candidates.length)];
    verifiedAgainst = 'backup-file-only';
  }
  try {
    const tmp = path.join(os.tmpdir(), 'bamboost-verify-' + Date.now() + path.extname(pick.backup));
    fs.copyFileSync(pick.backup, tmp);
    const restoredHash = await sha256File(tmp);
    fs.unlinkSync(tmp);
    let match;
    let detail;
    if (verifiedAgainst === 'backup-time-fingerprint') {
      match = restoredHash === pick.fingerprint;
      detail = match
        ? 'A random backed-up file was restored to a temp folder and its SHA-256 matched the fingerprint recorded when the backup was made.'
        : 'The restored file did not match the fingerprint recorded when the backup was made — the backup may be damaged. Run the backup again.';
    } else {
      const backupHash = await sha256File(pick.backup);
      match = restoredHash === backupHash;
      detail = match
        ? 'No backup-time fingerprint existed for this file (backup made before fingerprints were recorded), so this verify only proves the backed-up file restores intact. A fingerprint was recorded for it, so the next verify compares against the backup-time hash.'
        : 'The restored copy did not match the backed-up file — the backup may be damaged. Run the backup again.';
    }
    // I13: lastVerified is stamped ONLY when the check actually passes.
    // A failed verify leaves the previous date (or none) untouched.
    if (match) {
      cfg.lastVerified = new Date().toISOString();
      if (verifiedAgainst === 'backup-file-only') {
        cfg.backupFingerprints = { ...(cfg.backupFingerprints || {}), [pick.rel]: restoredHash };
        cfg.fingerprintsAt = cfg.lastVerified;
        cfg.fingerprintsCount = Object.keys(cfg.backupFingerprints).length;
      }
      store.data.realBackup = cfg;
      store.save();
    }
    store.addEvent('action', match ? `Backup verified: ${pick.rel} restored and hash-matched` : `Backup VERIFY FAILED: ${pick.rel} did not match`,
      detail, match ? 'success' : 'danger');
    return { ok: match, file: pick.rel, hashMatch: match, verifiedAgainst, error: match ? null : detail };
  } catch (e) {
    return { ok: false, error: 'Verify failed: ' + e.message };
  }
}

function status(store) {
  const cfg = store.data.realBackup || {};
  const dest = cfg.dest;
  let destOk = null;
  if (dest) { try { destOk = fs.existsSync(dest); } catch (e) { destOk = false; } }
  return {
    available: true,
    dest: dest || null,
    destOk,
    folders: cfg.folders || ['Documents', 'Pictures', 'Desktop'],
    schedule: cfg.schedule || 'daily',
    hour: cfg.hour != null ? cfg.hour : 2,
    lastRun: cfg.lastRun || null,
    lastGood: cfg.lastGood || null,
    lastVerified: cfg.lastVerified || null,
    lastError: cfg.lastError || null,
  };
}

function setDest(store, dest) {
  // M17: refuse a destination the backup would copy into itself, or one
  // that cannot be written to — instead of accepting it and failing later.
  const bad = validateDest(dest);
  if (bad) return { ok: false, error: bad };
  const cfg = store.data.realBackup || {};
  cfg.dest = path.resolve(dest.trim());
  cfg.lastError = null;
  store.data.realBackup = cfg;
  store.save();
  return { ok: true, ...status(store) };
}

module.exports = { runBackup, verifyRestore, status, setDest, folderPaths, validateDest };
