'use strict';
/**
 * authStore.js — BamBoost LOCAL auth flow (Batch 5).
 *
 * The pure, Electron-free implementation of sign-up / sign-in /
 * sign-out / recovery-key reset against the JSON store. The main
 * process (src/main.js) delegates its auth:* IPC handlers here for the
 * local path; server mode lives in main.js via authClient.js.
 *
 * Kept separate so scripts/test-auth.js can drive the REAL flow
 * against a real Store in a temp dir — no Electron, no mocks of the
 * logic under test.
 *
 * Passwords are never stored in plain text, never logged, and never
 * returned: only the public profile and (once, at sign-up / reset)
 * the plain recovery key leave here — and the key is never stored.
 */

const auth = require('./auth');

function signupLocal(store, input) {
  const name = String((input && input.name) || '').trim().slice(0, 100);
  const dob = String((input && input.dob) || '').trim();
  const email = auth.normalizeEmail((input && input.email) || '');
  const password = String((input && input.password) || '');
  const confirm = String((input && input.confirmPassword) || '');
  if (!name) return { ok: false, error: 'Enter your full name.' };
  if (!auth.validDob(dob)) return { ok: false, error: 'Enter a valid date of birth (YYYY-MM-DD, in the past).' };
  if (!auth.validEmail(email)) return { ok: false, error: 'That email address does not look valid — check it and try again.' };
  if (!auth.validPassword(password)) return { ok: false, error: 'Choose a password of at least 8 characters. Longer, with mixed case, numbers and symbols, is stronger — but no password is uncrackable, so do not reuse one from anywhere else.' };
  if (password !== confirm) return { ok: false, error: 'The two passwords do not match.' };
  const existing = store.data.account;
  if (existing && existing.id && existing.passwordHash && auth.normalizeEmail(existing.email) === email) {
    return { ok: false, error: 'An account with this email already exists on this PC. Sign in instead — or use “Forgot password” with your recovery key.' };
  }
  const pw = auth.hashPassword(password);
  const recoveryKey = auth.generateRecoveryKey();
  const rk = auth.hashRecoveryKey(recoveryKey);
  const acc = auth.newAccountRecord({ name, dob, email, passwordHash: pw.hash, salt: pw.salt, recoveryKeyHash: rk.hash, recoverySalt: rk.salt });
  if (existing && existing.id && ['pro', 'family'].includes(existing.plan)) acc.plan = existing.plan;
  store.data.account = acc;
  store.data.session = auth.newSession(acc.id);
  store.save();
  store.addEvent('action', 'Signed up (this PC)', `Account created for ${email}. Stored on this PC only — cloud backup comes when the server is live.`, 'success');
  return { ok: true, account: auth.publicProfile(acc), recoveryKey };
}

function signinLocal(store, input, limiter) {
  const email = auth.normalizeEmail((input && input.email) || '');
  const password = String((input && input.password) || '');
  if (!auth.validEmail(email) || !password) return { ok: false, error: 'Enter your email and password.' };
  if (limiter) {
    const limit = limiter.check('local:' + email);
    if (!limit.allowed) return { ok: false, error: 'Too many sign-in attempts. Wait a minute and try again.' };
  }
  const acc = store.data.account;
  if (!acc || !acc.id || !acc.passwordHash) {
    if (limiter) limiter.record('local:' + email, false);
    return { ok: false, error: auth.isLegacyAccount(acc) && auth.normalizeEmail(acc.email) === email
      ? 'This account was saved before passwords existed. Choose “Create account” and sign up again with the same name and email — your old details are prefilled.'
      : 'No account with this email exists on this PC yet. Create one first.' };
  }
  if (auth.normalizeEmail(acc.email) !== email || !auth.verifyPassword(password, acc.passwordHash, acc.salt)) {
    if (limiter) limiter.record('local:' + email, false);
    return { ok: false, error: 'Email or password did not match.' };
  }
  if (limiter) limiter.record('local:' + email, true);
  store.data.session = auth.newSession(acc.id);
  store.save();
  return { ok: true, account: auth.publicProfile(acc) };
}

function signoutLocal(store) {
  store.data.session = null;
  store.save();
  return { ok: true };
}

function recoverLocal(store, input) {
  const email = auth.normalizeEmail((input && input.email) || '');
  const recoveryKey = String((input && input.recoveryKey) || '');
  const password = String((input && input.password) || '');
  const confirm = String((input && input.confirmPassword) || '');
  if (!auth.validEmail(email)) return { ok: false, error: 'Enter the email on the account.' };
  if (!auth.validPassword(password)) return { ok: false, error: 'Choose a new password of at least 8 characters.' };
  if (password !== confirm) return { ok: false, error: 'The two new passwords do not match.' };
  const acc = store.data.account;
  if (!acc || !acc.id || !acc.recoveryKeyHash || auth.normalizeEmail(acc.email) !== email) {
    return { ok: false, error: 'That recovery key did not match this account. Check the key you saved at sign-up — it is case-insensitive and dashes do not matter.' };
  }
  if (!auth.verifyRecoveryKey(recoveryKey, acc.recoveryKeyHash, acc.recoverySalt)) {
    return { ok: false, error: 'That recovery key did not match this account. Check the key you saved at sign-up — it is case-insensitive and dashes do not matter.' };
  }
  const pw = auth.hashPassword(password);
  acc.passwordHash = pw.hash;
  acc.salt = pw.salt;
  const newKey = auth.generateRecoveryKey();
  const rk = auth.hashRecoveryKey(newKey);
  acc.recoveryKeyHash = rk.hash;
  acc.recoverySalt = rk.salt;
  store.data.account = acc;
  store.data.session = auth.newSession(acc.id);
  store.save();
  store.addEvent('action', 'Password reset with recovery key', 'Password was reset using the recovery key. A new recovery key was issued — save it.', 'success');
  return { ok: true, account: auth.publicProfile(acc), recoveryKey: newKey };
}

/** Is the store's session currently valid (local check, no server)? */
function isAuthedLocal(store) {
  const s = store.data.session;
  const acc = store.data.account;
  if (!s || !acc || !acc.id) return false;
  if (s.accountId !== acc.id) return false;
  return auth.isSessionValid(s, acc.id);
}

module.exports = { signupLocal, signinLocal, signoutLocal, recoverLocal, isAuthedLocal };
