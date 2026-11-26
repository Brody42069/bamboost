'use strict';
/**
 * capsule.js — Driver Time Capsule.
 *
 * An automatic snapshot of your working drivers before any driver update,
 * with one-click rollback if the new driver breaks something.
 *
 * How it works (Windows, needs administrator rights):
 *   - Snapshot: `pnputil /export-driver * <capsule folder>` exports the
 *     whole driver store into a dated folder under userData.
 *   - Record: which driver changed and when is written to the capsule
 *     record (and a Time Machine event).
 *   - Restore: `pnputil /add-driver <folder>\*.inf /subdirs /install`
 *     reinstalls the snapshotted drivers.
 *
 * Some rollbacks need a restart — the feature says so before you click.
 * If pnputil fails (not admin, or the export errors), the error is shown
 * honestly instead of a fake "snapshot complete".
 */

const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 300000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

// Snapshot ids are timestamps plus a random suffix, e.g.
// 2026-11-25T06-55-41-a1b2c3. Two snapshots in the same second can no
// longer share one folder. The older format without the suffix
// (2026-11-25T06-55-41) is still accepted, so capsules made before this
// fix can still be restored. Nothing else is ever a valid id — in
// particular "..\" can never point pnputil at an arbitrary folder.
const NEW_ID_RE = /^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-[0-9a-f]{6}$/;
const OLD_ID_RE = /^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}$/;

function isValidCapsuleId(id) {
  return typeof id === 'string' && (NEW_ID_RE.test(id) || OLD_ID_RE.test(id));
}

/** A fresh id: timestamp plus a random suffix, so same-second snapshots cannot collide. */
function newCapsuleId() {
  return new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19) + '-' + crypto.randomBytes(3).toString('hex');
}

function capsuleDir(userDataDir, id) {
  return path.join(userDataDir, 'driver-capsules', id);
}

/** The capsule folder for this id, or null if the id is not a real snapshot name. */
function resolveCapsuleDir(userDataDir, id) {
  if (!isValidCapsuleId(id)) return null;
  const base = path.resolve(userDataDir, 'driver-capsules');
  const dir = path.resolve(capsuleDir(userDataDir, id));
  if (dir !== base && !dir.startsWith(base + path.sep)) return null;
  return dir;
}

async function snapshot(userDataDir, label) {
  if (process.platform !== 'win32') return { ok: false, error: 'Driver capsules use pnputil, a Windows tool.' };
  const id = newCapsuleId();
  const dir = capsuleDir(userDataDir, id);
  fs.mkdirSync(dir, { recursive: true });
  const { err, stdout, stderr } = await execFileP('pnputil', ['/export-driver', '*', dir], 300000);
  const out = (stdout + '\n' + stderr).trim();
  if (err) {
    return { ok: false, error: 'Driver export failed: ' + out.slice(-300) + ' (BamBoost may need to run as administrator.)' };
  }
  let count = 0;
  try {
    const walk = (d) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        if (e.isDirectory()) walk(path.join(d, e.name));
        else if (e.name.toLowerCase().endsWith('.inf')) count += 1;
      }
    };
    walk(dir);
  } catch (e) { /* count stays 0 */ }
  // A snapshot that saved zero driver files is not a snapshot — it
  // would "restore" nothing while claiming success. Fail it and clean
  // up the empty folder so it never shows up as a capsule.
  if (count === 0) {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* best-effort */ }
    return { ok: false, error: 'Driver export saved no driver files — no snapshot was recorded.' };
  }
  const record = {
    id, at: new Date().toISOString(), label: label || 'Manual snapshot',
    dir, drivers: count, bytes: dirSize(dir),
  };
  return { ok: true, record };
}

function dirSize(dir) {
  let bytes = 0;
  const walk = (d) => {
    try {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        if (e.isDirectory()) walk(path.join(d, e.name));
        else if (e.isFile()) { try { bytes += fs.statSync(path.join(d, e.name)).size; } catch (err) {} }
      }
    } catch (err) {}
  };
  walk(dir);
  return bytes;
}

async function restore(userDataDir, id) {
  // Validate the id before anything else (and before the platform
  // check): a renderer-supplied id must be an exact snapshot name, and
  // the folder must stay inside the snapshots area.
  const dir = resolveCapsuleDir(userDataDir, id);
  if (!dir) return { ok: false, error: `Refused: "${String(id).slice(0, 60)}" is not a driver capsule name.` };
  if (process.platform !== 'win32') return { ok: false, error: 'Driver capsules use pnputil, a Windows tool.' };
  if (!fs.existsSync(dir)) return { ok: false, error: 'That capsule folder no longer exists.' };
  const { err, stdout, stderr } = await execFileP('pnputil', ['/add-driver', path.join(dir, '*.inf'), '/subdirs', '/install'], 300000);
  const out = (stdout + '\n' + stderr).trim();
  if (err) {
    return { ok: false, error: 'Driver restore failed: ' + out.slice(-300) + ' (BamBoost may need to run as administrator.)' };
  }
  return { ok: true, output: out.slice(-800), note: 'Some driver changes only take effect after a restart. If something still misbehaves, restart and check again.' };
}

function list(userDataDir) {
  const base = path.join(userDataDir, 'driver-capsules');
  try {
    return fs.readdirSync(base).filter((d) => {
      if (!isValidCapsuleId(d)) return false;
      try { return fs.statSync(path.join(base, d)).isDirectory(); } catch (e) { return false; }
    });
  } catch (e) { return []; }
}

module.exports = { snapshot, restore, list, capsuleDir, isValidCapsuleId, newCapsuleId, resolveCapsuleDir };
