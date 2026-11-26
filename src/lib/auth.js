'use strict';
/**
 * auth.js — BamBoost local auth (Batch 5, main-process only).
 *
 * Passwords are NEVER stored in plain text, never logged, and never sent
 * to the renderer. Passwords are hashed with scrypt (per-user random salt,
 * N=16384, r=8, p=1, 64-byte key) and compared with timingSafeEqual.
 * Recovery keys are hashed the same way — the plain recovery key exists
 * only once, at sign-up, on screen, and is never stored.
 *
 * Honest limit, stated in the README too: this is LOCAL auth. The source
 * is public and the data file sits on the user's own PC, so a local user
 * who edits the source can bypass a local-only gate. The gate becomes
 * truly enforceable only once the BamBoost server is live and the plan /
 * entitlement is checked there (see authClient.js + server/).
 *
 * No Electron dependency — the server (server/index.js) reuses this
 * module, and scripts/test-auth.js tests it directly.
 */

const crypto = require('crypto');

// scrypt parameters (OWASP-recommended ballpark for interactive login).
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LEN = 64;

// Sessions last 30 days, then the lock screen comes back.
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

function hashSecret(secret, saltHex) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(secret), salt, KEY_LEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
  return { hash: hash.toString('hex'), salt: salt.toString('hex') };
}

function verifySecret(secret, hashHex, saltHex) {
  try {
    if (!hashHex || !saltHex) return false;
    const expected = Buffer.from(String(hashHex), 'hex');
    const actual = crypto.scryptSync(String(secret), Buffer.from(String(saltHex), 'hex'), KEY_LEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
    if (expected.length !== actual.length) return false;
    return crypto.timingSafeEqual(expected, actual);
  } catch (e) {
    return false;
  }
}

function hashPassword(password) { return hashSecret(password); }
function verifyPassword(password, hashHex, saltHex) { return verifySecret(password, hashHex, saltHex); }

// Recovery key: 16 unambiguous characters in 4 groups of 4, e.g.
// "7KQ2-M9XD-4FRT-8ZPW" (no 0/O, 1/I/L, so it survives hand-copying).
// Generated with crypto.randomBytes — never derived from the password.
const RECOVERY_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
function generateRecoveryKey() {
  const bytes = crypto.randomBytes(16);
  let out = '';
  for (let i = 0; i < 16; i++) {
    if (i > 0 && i % 4 === 0) out += '-';
    out += RECOVERY_ALPHABET[bytes[i] % RECOVERY_ALPHABET.length];
  }
  return out;
}
function normalizeRecoveryKey(key) {
  return String(key || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}
function hashRecoveryKey(key) { return hashSecret(normalizeRecoveryKey(key)); }
function verifyRecoveryKey(key, hashHex, saltHex) {
  return verifySecret(normalizeRecoveryKey(key), hashHex, saltHex);
}

function createSessionToken() { return crypto.randomBytes(32).toString('hex'); }

function newSession(accountId) {
  const now = Date.now();
  return {
    token: createSessionToken(),
    accountId,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + SESSION_TTL_MS).toISOString(),
  };
}

function isSessionValid(session, accountId) {
  if (!session || !session.token || !session.accountId || !session.expiresAt) return false;
  if (accountId && session.accountId !== accountId) return false;
  return new Date(session.expiresAt).getTime() > Date.now();
}

// --- Validation (shared by the app and the server) -------------------

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(normalizeEmail(email));
}

function validDob(dob) {
  // Date only, YYYY-MM-DD, a real past date, age 0–120.
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(dob || ''))) return false;
  const d = new Date(String(dob) + 'T00:00:00Z');
  if (Number.isNaN(d.getTime())) return false;
  if (d.toISOString().slice(0, 10) !== dob) return false;
  const now = Date.now();
  if (d.getTime() > now) return false;
  if (d.getTime() < now - 120 * 365.25 * 24 * 60 * 60 * 1000) return false;
  return true;
}

/**
 * Honest strength meter: length + character variety only.
 * Never claims anything is "uncrackable" — a long password is still
 * weak if it is reused or leaked, and this meter cannot know that.
 * Returns { score 0–5, label, checks[] }.
 */
function passwordStrength(password) {
  const pw = String(password || '');
  const checks = {
    length8: pw.length >= 8,
    length12: pw.length >= 12,
    mixedCase: /[a-z]/.test(pw) && /[A-Z]/.test(pw),
    digit: /[0-9]/.test(pw),
    symbol: /[^A-Za-z0-9]/.test(pw),
  };
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (checks.mixedCase) score++;
  if (checks.digit) score++;
  if (checks.symbol) score++;
  score = Math.min(score, 5);
  const label = score <= 1 ? 'Weak'
    : score === 2 ? 'Fair'
    : score === 3 ? 'Good'
    : score === 4 ? 'Strong'
    : 'Very strong';
  return { score, label, checks, length: pw.length };
}

function validPassword(password) {
  // Minimum bar for sign-up: 8+ characters. The meter explains the rest.
  return String(password || '').length >= 8;
}

/** Public profile only — hashes, salts and recovery material NEVER leave the main process. */
function publicProfile(account) {
  if (!account || !account.id) return null;
  return {
    id: account.id,
    name: account.name || '',
    dob: account.dob || null,
    email: account.email || '',
    plan: account.plan || 'free',
    createdAt: account.createdAt || null,
    linked: Array.isArray(account.linked) ? account.linked.map((l) => ({ provider: l.provider })) : [],
    source: account.source || 'local',
  };
}

/** A batch-4 account (name/email only, no password hash) is a legacy record. */
function isLegacyAccount(account) {
  return !!(account && account.id && !account.passwordHash);
}

/** Fresh account record shape (batch 5). No secret ever lives in here in plain text. */
function newAccountRecord({ name, dob, email, passwordHash, salt, recoveryKeyHash, recoverySalt }) {
  const now = new Date().toISOString();
  return {
    id: crypto.randomUUID(),
    name: String(name || '').trim().slice(0, 100),
    dob: dob || null,
    email: normalizeEmail(email),
    passwordHash,
    salt,
    recoveryKeyHash,
    recoverySalt,
    linked: [], // Google / GitHub — empty until OAuth apps exist (coming soon, honestly labelled)
    plan: 'free',
    createdAt: now,
    source: 'local',
  };
}

// --- Simple in-memory login rate limiting (per key, e.g. email or IP) ---
function createRateLimiter({ maxAttempts = 5, windowMs = 60 * 1000 } = {}) {
  const attempts = new Map(); // key -> { count, firstAt }
  return {
    check(key) {
      const now = Date.now();
      const rec = attempts.get(key);
      if (!rec) return { allowed: true, remaining: maxAttempts };
      if (now - rec.firstAt > windowMs) { attempts.delete(key); return { allowed: true, remaining: maxAttempts }; }
      if (rec.count >= maxAttempts) {
        return { allowed: false, remaining: 0, retryAfterMs: windowMs - (now - rec.firstAt) };
      }
      return { allowed: true, remaining: maxAttempts - rec.count };
    },
    record(key, ok) {
      const now = Date.now();
      if (ok) { attempts.delete(key); return; }
      const rec = attempts.get(key);
      if (!rec || now - rec.firstAt > windowMs) attempts.set(key, { count: 1, firstAt: now });
      else rec.count++;
    },
    _size() { return attempts.size; },
  };
}

module.exports = {
  SCRYPT_N, SCRYPT_R, SCRYPT_P, KEY_LEN, SESSION_TTL_MS,
  hashPassword, verifyPassword,
  generateRecoveryKey, normalizeRecoveryKey, hashRecoveryKey, verifyRecoveryKey,
  createSessionToken, newSession, isSessionValid,
  normalizeEmail, validEmail, validDob, validPassword, passwordStrength,
  publicProfile, isLegacyAccount, newAccountRecord,
  createRateLimiter,
};
