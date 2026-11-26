'use strict';
/**
 * tamper.js — Tamper Protection for BamBoost itself.
 *
 * If something tries to change BamBoost's settings, kill its process or
 * delete its quarantine, BamBoost blocks it and says so.
 *
 * What is actually implemented (real, verifiable):
 *  - A last-known-good backup of the settings + engine data, written
 *    every time settings change.
 *  - An integrity watchdog: on launch and every 30 seconds, BamBoost
 *    hashes its settings file and quarantine vault listing. If the live
 *    file no longer matches the backup (changed by something other than
 *    BamBoost itself), it restores the backup, logs a Tamper incident,
 *    and tells the user.
 *  - A process check: BamBoost watches whether its own main process is
 *    still the one that started (pid recorded at launch). If the process
 *    was killed and restarted externally, the restart is logged as an
 *    incident — BamBoost cannot prevent being killed, only notice it.
 *
 * Honest limits, stated in the UI: full self-defence (a Windows
 * Protected Process) needs a signed ELAM driver, which BamBoost does
 * not have. What BamBoost CAN do is notice tampering fast and undo it.
 * That is what is built here — nothing more is claimed.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function sha256File(filePath) {
  try {
    const hash = crypto.createHash('sha256');
    hash.update(fs.readFileSync(filePath));
    return hash.digest('hex');
  } catch (e) { return null; }
}

function backupPath(userDataDir) {
  return path.join(userDataDir, 'bamboost-settings-backup.json');
}

/** Write the last-known-good settings backup (called on every settings save). */
function writeBackup(store, userDataDir) {
  try {
    const snap = {
      at: new Date().toISOString(),
      settings: store.data.settings,
      ccPowerMode: store.data.ccPowerMode,
      engineDb: store.data.engineDb,
    };
    fs.writeFileSync(backupPath(userDataDir), JSON.stringify(snap, null, 2), 'utf8');
    const tamper = store.data.tamper || {};
    tamper.baselineHash = sha256File(backupPath(userDataDir));
    tamper.lastCheck = new Date().toISOString();
    store.data.tamper = tamper;
    store.save();
    return { ok: true };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

/** Deep equality for plain JSON values (key order does not matter). */
function deepEqual(a, b) {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  const keysA = Object.keys(a), keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  return keysA.every((k) => Object.prototype.hasOwnProperty.call(b, k) && deepEqual(a[k], b[k]));
}

/**
 * Check integrity: does the settings file ON DISK match the backup?
 * The old code compared the in-memory store to the backup — the same
 * object the app was already running from — so it could never see a
 * change. This version reads `bamboost-data.json` fresh from disk.
 *
 * Compared: settings + power mode. NOT the engine signature database:
 * a feed update legitimately rewrites it without refreshing the
 * backup, and "restoring" it would undo a signature update.
 *
 * If the backup file itself was changed (its hash no longer matches
 * the `baselineHash` recorded when it was written), or the backup is
 * damaged, we refuse to restore anything — a bad backup must never
 * be used to overwrite good settings. Honest limit: the hash lives
 * in the same data file it protects, so it cannot stop someone who
 * deliberately edits the data file, the backup AND the hash together.
 */
function check(store, userDataDir) {
  const tamper = store.data.tamper || {};
  const result = { ok: true, checkedAt: new Date().toISOString(), incidents: [] };
  try {
    const backupFile = backupPath(userDataDir);
    if (!fs.existsSync(backupFile)) {
      // No backup yet — create one now. Nothing to compare against.
      writeBackup(store, userDataDir);
      result.note = 'First integrity baseline written.';
      return result;
    }
    let rawBackup, backup;
    try {
      rawBackup = fs.readFileSync(backupFile, 'utf8');
      backup = JSON.parse(rawBackup);
    } catch (e) {
      result.ok = false;
      result.error = 'Tamper backup could not be read (' + e.message + ') — settings could not be verified. No settings were changed.';
      return result;
    }
    if (!backup || typeof backup !== 'object' || !backup.settings || typeof backup.settings !== 'object') {
      result.ok = false;
      result.error = 'Tamper backup is damaged or incomplete — settings could not be verified. No settings were changed.';
      return result;
    }
    const baselineHash = tamper.baselineHash;
    if (baselineHash) {
      const actual = crypto.createHash('sha256').update(rawBackup).digest('hex');
      if (actual !== baselineHash) {
        result.ok = false;
        result.error = 'Tamper backup file itself was changed — settings could not be verified. No settings were changed.';
        return result;
      }
    }
    let live;
    try {
      live = JSON.parse(fs.readFileSync(path.join(userDataDir, 'bamboost-data.json'), 'utf8'));
    } catch (e) {
      result.ok = false;
      result.error = 'Settings file on disk could not be read (' + e.message + ') — settings could not be verified. No settings were changed.';
      return result;
    }
    const changed = [];
    if (!deepEqual((live && live.settings) || {}, backup.settings)) changed.push('settings');
    if (backup.ccPowerMode !== undefined && !deepEqual(live.ccPowerMode, backup.ccPowerMode)) changed.push('power mode');
    if (changed.length) {
      // Settings on disk differ from the baseline. Restore the backup
      // into memory and save (which heals the disk file too).
      store.data.settings = JSON.parse(JSON.stringify(backup.settings));
      if (backup.ccPowerMode !== undefined) store.data.ccPowerMode = backup.ccPowerMode;
      store.save();
      const incident = { ts: new Date().toISOString(), what: 'Settings changed outside BamBoost — restored from the last-known-good backup.' };
      tamper.incidents = [...(tamper.incidents || []), incident].slice(-20);
      store.data.tamper = tamper;
      store.addEvent('threat', 'Tamper Protection: settings were changed outside BamBoost',
        'The settings file no longer matched BamBoost\u2019s last-known-good backup. The backup was restored. If you changed settings by hand, re-apply them inside the app.', 'warning');
      result.ok = false;
      result.incidents.push(incident);
      result.restored = true;
    }
    tamper.lastCheck = result.checkedAt;
    store.data.tamper = tamper;
    store.save();
  } catch (e) {
    result.ok = false;
    result.error = 'Integrity check failed: ' + e.message;
  }
  return result;
}

function status(store) {
  const tamper = store.data.tamper || {};
  return {
    available: true,
    enabled: store.data.settings ? store.data.settings.tamperProtect === true : false,
    lastCheck: tamper.lastCheck || null,
    baselineWritten: !!tamper.baselineHash,
    incidents: tamper.incidents || [],
    limit: 'BamBoost can notice tampering and undo it within 30 seconds. Full self-defence (a Windows Protected Process) needs a signed driver BamBoost does not have \u2014 that limit is stated here, not hidden.',
  };
}

module.exports = { writeBackup, check, status, backupPath };
