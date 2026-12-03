'use strict';
/**
 * secrets.js — at-rest protection for the secrets in bamboost-data.json.
 *
 * Electron's safeStorage IS Windows DPAPI (CryptProtectData, user
 * scope) — no native dependency, no key to manage. Protected values
 * are stored as 'dpapi:' + base64(ciphertext). When safeStorage is
 * unavailable (plain node, or a profile without DPAPI), values stay in
 * the old plaintext format and are migrated automatically on the next
 * save once protection exists. Nothing ever crashes for lack of DPAPI,
 * and a value that cannot be decrypted is kept as its ciphertext —
 * never destroyed — so a later run under the right user can read it.
 *
 * Defence in depth: the userData directory's ACL is tightened (once
 * per process, best-effort, Windows only) so only the current user can
 * read BamBoost's files. The grant is applied first and inheritance is
 * only stripped if the grant succeeded — a failed grant never leaves
 * the directory without an owner ACE.
 */

const { execFile } = require('child_process');

const PREFIX = 'dpapi:';

let _safeStorage = null;
let _probed = false;

function safeStorage() {
  if (_probed) return _safeStorage;
  _probed = true;
  try {
    // Under plain node, require('electron') returns the binary path
    // string — safeStorage is simply absent and we fall back.
    const electron = require('electron');
    const ss = electron && electron.safeStorage;
    if (ss && typeof ss.isEncryptionAvailable === 'function' && ss.isEncryptionAvailable()
      && typeof ss.encryptString === 'function' && typeof ss.decryptString === 'function') {
      _safeStorage = ss;
    }
  } catch (e) { /* not running under Electron */ }
  return _safeStorage;
}

/** Is at-rest encryption available in this process? */
function isProtected() { return !!safeStorage(); }

/** Encrypt one secret value for storage. Passes through null/empty and values already encrypted. */
function encryptSecret(value) {
  if (value == null || value === '') return value;
  if (typeof value === 'string' && value.startsWith(PREFIX)) return value; // already protected
  const ss = safeStorage();
  if (!ss) return value; // legacy plaintext — migrated when protection exists
  // N2: fail CLOSED. The old code returned the plaintext value when
  // encryption threw, so a secret was saved in plain text silently
  // after protection had reported available. A failed encryption now
  // throws, so the save fails (store.save catches and writes nothing)
  // instead of writing the secret unprotected.
  return PREFIX + ss.encryptString(String(value)).toString('base64');
}

/** Decrypt one stored value. Legacy plaintext passes through; an undecryptable value is returned as its ciphertext so a later save never destroys it. */
function decryptSecret(value) {
  if (typeof value !== 'string' || !value.startsWith(PREFIX)) return value; // legacy plaintext
  const ss = safeStorage();
  if (!ss) return value; // cannot decrypt on this machine — keep the ciphertext
  try {
    return ss.decryptString(Buffer.from(value.slice(PREFIX.length), 'base64'));
  } catch (e) { return value; } // wrong user profile / corrupt — keep ciphertext, fail closed
}

const _aclDone = new Set();

/** Tighten the userData directory ACL to the current user only (Windows, best-effort, once per process). New files created inside inherit it. */
function protectDataDir(dirPath) {
  if (process.platform !== 'win32') return;
  if (!dirPath || _aclDone.has(dirPath)) return;
  _aclDone.add(dirPath);
  const user = process.env.USERNAME;
  if (!user) return;
  try {
    // Grant first; only strip inheritance if the grant succeeded.
    execFile('icacls', [dirPath, '/grant:r', user + ':F'], { windowsHide: true, timeout: 10000 }, (err) => {
      if (err) return;
      try {
        execFile('icacls', [dirPath, '/inheritance:r'], { windowsHide: true, timeout: 10000 }, () => {});
      } catch (e) { /* best-effort only */ }
    });
  } catch (e) { /* best-effort only */ }
}

module.exports = { isProtected, encryptSecret, decryptSecret, protectDataDir };
