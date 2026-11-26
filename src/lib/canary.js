'use strict';
/**
 * canary.js — Canary files.
 *
 * Small decoy files planted in Documents, Pictures and Desktop that no
 * legitimate program ever touches. Each one is clearly named and its
 * contents say in plain words that it is a BamBoost tripwire — the user
 * is told about them when they are planted, and told not to delete them.
 *
 * The instant anything modifies, renames or deletes a canary, that is
 * ransomware by definition: legitimate software has no reason to touch
 * these files. False positives from normal apps are essentially zero —
 * and the UI explains exactly why.
 *
 * Response (only when the user has armed the canary — opt-in):
 *   1. Identify the heaviest disk writer (behavioral.js) as the suspect.
 *   2. If auto-kill is enabled (a separate toggle, off by default), kill
 *      the suspect immediately and log it. Otherwise alert and offer the
 *      kill button — the user decides.
 *   3. Offer rollback of touched files from shadow copies.
 *
 * Canaries are plain text files. They cost nothing, slow nothing down,
 * and are removed cleanly when the user disarms them.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');

const CANARY_NAME = 'BamBoost-Canary-DO-NOT-DELETE.txt';
const CANARY_CONTENT = `BamBoost Canary File — DO NOT DELETE, MOVE, RENAME OR EDIT THIS FILE.

This is a tripwire. It sits here so BamBoost can catch ransomware: no
legitimate program ever touches this file. If anything changes it,
BamBoost treats that as an attack, stops the responsible process, and
alerts you.

If you are reading this, the canary is doing its job. Leave it alone.
You can remove all canary files from BamBoost's Security page (Disarm).
Planted by BamBoost on: PLANTED_AT
`;

function canaryDirs() {
  const home = os.homedir();
  return [
    path.join(home, 'Documents'),
    path.join(home, 'Pictures'),
    path.join(home, 'Desktop'),
  ].filter((d) => { try { return fs.statSync(d).isDirectory(); } catch (e) { return false; } });
}

function canaryPath(dir) {
  return path.join(dir, CANARY_NAME);
}

function plant() {
  const planted = [], failed = [];
  const stamp = new Date().toISOString();
  for (const dir of canaryDirs()) {
    const fp = canaryPath(dir);
    try {
      if (!fs.existsSync(fp)) {
        fs.writeFileSync(fp, CANARY_CONTENT.replace('PLANTED_AT', stamp), { flag: 'wx' });
        planted.push(fp);
      } else {
        planted.push(fp); // already there — counts as planted
      }
    } catch (e) {
      failed.push({ file: fp, error: e.message });
    }
  }
  return { planted, failed };
}

/** Arm the canaries. Async so Control Centre can `.catch()` it — `plant()` itself is sync. */
async function arm() {
  return plant();
}

function disarm() {
  const removed = [], failed = [];
  for (const dir of canaryDirs()) {
    const fp = canaryPath(dir);
    try {
      if (fs.existsSync(fp)) { fs.unlinkSync(fp); removed.push(fp); }
    } catch (e) {
      failed.push({ file: fp, error: e.message });
    }
  }
  return { removed, failed };
}

function status() {
  const states = canaryDirs().map((dir) => {
    const fp = canaryPath(dir);
    let exists = false, mtime = null;
    try { const st = fs.statSync(fp); exists = st.isFile(); mtime = st.mtime.toISOString(); } catch (e) { /* missing */ }
    return { dir, file: fp, exists, mtime };
  });
  return { canaries: states, allPlanted: states.length > 0 && states.every((s) => s.exists) };
}

function isCanary(filePath) {
  return path.basename(filePath || '') === CANARY_NAME;
}

module.exports = { plant, disarm, arm, status, isCanary, CANARY_NAME, canaryDirs };
