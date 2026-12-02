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

// A canary is only ours if its contents match what BamBoost plants:
// the fixed template text plus a "Planted by BamBoost on: <ISO date>"
// stamp line (M9). Existence alone is not enough — a tampered file, or
// a foreign file reusing the name, used to read as a healthy canary,
// and disarm used to delete any file with the name whatever was in it.
function isOurCanaryText(text) {
  if (typeof text !== 'string') return false;
  const prefix = CANARY_CONTENT.split('PLANTED_AT')[0];
  if (!text.startsWith(prefix)) return false;
  // The prefix already ends with "Planted by BamBoost on: ", so what
  // is left must be just the ISO stamp (plus the trailing newline).
  const stamp = text.slice(prefix.length);
  const m = /^(\S+)\s*$/.exec(stamp);
  if (!m) return false;
  const d = new Date(m[1]);
  return !isNaN(d.getTime());
}

function readCanaryText(fp) {
  try { return fs.readFileSync(fp, 'utf8'); } catch (e) { return null; }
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
      } else if (isOurCanaryText(readCanaryText(fp))) {
        planted.push(fp); // already there, contents match — counts as planted
      } else {
        // A file with the canary name is there but it is not ours: do
        // not overwrite it and do not claim it as a canary.
        failed.push({ file: fp, error: 'A file with the canary name already exists here but is not a BamBoost canary — left untouched.' });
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
      if (fs.existsSync(fp)) {
        // Only remove a file BamBoost actually planted (M9): deleting
        // any file with the canary name could destroy a foreign file.
        if (!isOurCanaryText(readCanaryText(fp))) {
          failed.push({ file: fp, error: 'Not a BamBoost canary — left untouched.' });
          continue;
        }
        fs.unlinkSync(fp); removed.push(fp);
      }
    } catch (e) {
      failed.push({ file: fp, error: e.message });
    }
  }
  return { removed, failed };
}

function status() {
  const states = canaryDirs().map((dir) => {
    const fp = canaryPath(dir);
    let exists = false, mtime = null, intact = false, tampered = false;
    try {
      const st = fs.statSync(fp);
      exists = st.isFile(); mtime = st.mtime.toISOString();
      // Existence is not health (M9): a tampered canary used to read
      // as healthy. Intact means the contents still match what was
      // planted; a present-but-changed file is a trip, not a canary.
      if (exists) {
        intact = isOurCanaryText(readCanaryText(fp));
        tampered = !intact;
      }
    } catch (e) { /* missing */ }
    return { dir, file: fp, exists, mtime, intact, tampered };
  });
  return { canaries: states, allPlanted: states.length > 0 && states.every((s) => s.intact) };
}

function isCanary(filePath) {
  return path.basename(filePath || '') === CANARY_NAME;
}

module.exports = { plant, disarm, arm, status, isCanary, CANARY_NAME, canaryDirs };
