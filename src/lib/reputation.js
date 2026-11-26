'use strict';
/**
 * reputation.js — Download Reputation Check.
 *
 * Every download gets checked against a reputation database before you
 * run it — using only its hash, never the file itself.
 *
 * How it works (first version, no paid API needed):
 *   - The file's SHA-256 is computed LOCALLY (streamed, never uploaded).
 *   - The hash is looked up in a local known-bad list shipped with
 *     BamBoost, plus any hashes BamShield has recorded as seen-and-fine.
 *   - Known-bad: blocked with the reason. Known: BamBoost has seen this
 *     exact file before and it was fine.
 *   - Unknown: "nobody has seen this file before" — with what we DO know:
 *     where it came from (Downloads), its signature status, and its name.
 *
 * A hash lookup can't catch a file nobody has seen. The feature is honest
 * about that — unknown means unknown, not safe.
 *
 * The known-bad list contains the EICAR test file — the industry-standard
 * harmless test string every antivirus uses to test itself. Its hash is
 * computed from the literal test string at runtime, so it is correct by
 * construction (never a hash copied from memory). If BamBoost flags an
 * EICAR file, the reputation check is working.
 *
 * Verdicts are shared with BamShield's Downloads watcher: the watcher's
 * findings carry the reputation result.
 */

const fs = require('fs');
const crypto = require('crypto');

// The EICAR test string (68 bytes, published standard). Harmless by design.
const EICAR_STRING = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

function eicarHash() {
  return crypto.createHash('sha256').update(EICAR_STRING, 'ascii').digest('hex');
}

const KNOWN_BAD = [
  {
    sha256: eicarHash(),
    name: 'EICAR test file',
    reason: 'This is the EICAR test string — a harmless file every antivirus uses to test itself. If BamBoost flags it, the reputation check is working.',
  },
];

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath, { highWaterMark: 1024 * 1024 });
    stream.on('data', (d) => hash.update(d));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

/** Check a file. knownGoodHashes: Set of hashes previously seen-and-fine. */
async function check(filePath, knownGoodHashes) {
  let hash;
  try {
    hash = await sha256File(filePath);
  } catch (e) {
    return { ok: false, error: 'Could not read the file to hash it: ' + e.message };
  }
  const bad = KNOWN_BAD.find((b) => b.sha256 === hash);
  if (bad) {
    return { ok: true, verdict: 'bad', hash, name: bad.name, reason: bad.reason };
  }
  if (knownGoodHashes && knownGoodHashes.has(hash)) {
    return { ok: true, verdict: 'known', hash, reason: 'BamBoost has seen this exact file before and it was fine.' };
  }
  return {
    ok: true, verdict: 'unknown', hash,
    reason: 'Nobody has seen this exact file before — no reputation exists for it. That is itself a signal: brand-new malware also has no reputation. Check the signature and the source before running it.',
  };
}

module.exports = { sha256File, check, KNOWN_BAD, EICAR_STRING };
