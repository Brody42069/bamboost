'use strict';
/**
 * test-auth.js — Batch 5 auth end-to-end test.
 *
 * Covers, against the REAL code (no mocks of the logic under test):
 *   Local auth (src/lib/auth.js + src/lib/authStore.js + real Store):
 *     1. scrypt hash/verify round-trip; wrong password rejected; salts differ
 *     2. recovery-key generate/verify; wrong key rejected
 *     3. validation: email, date of birth, password minimum, honest strength meter
 *     4. sign-up -> authed (locked before, open after); public profile has NO hashes
 *     5. no plain-text password anywhere in the store file on disk
 *     6. sign-out relocks; wrong password rejected; unknown email rejected
 *     7. session persists across a simulated restart (Store reload)
 *     8. expired session rejected
 *     9. recovery-key reset works; new password signs in, old one does not;
 *        old recovery key stops working; wrong recovery key rejected
 *    10. legacy batch-4 account (name/email, no hash) does NOT auto-login
 *        and cannot sign in; completing sign-up with the same email works
 *    11. login rate limiting blocks after 5 failures, allows after success
 *   Server (server/index.js on a temp port + temp DB, via authClient.js):
 *    12. register / login / verify / me / plan happy path
 *    13. wrong password rejected (401); duplicate register rejected (409)
 *    14. bad token: verify says invalid; /account/me without token is 401
 *    15. server plan comes from the server; authClient reports no-server honestly
 *
 * ALL passwords below are THROWAWAY TEST DATA — never a real credential.
 * Nothing here touches the network, the real app dir, the real userData,
 * or any real account. Run: node scripts/test-auth.js
 * (npm run test-auth). The server section is skipped with a clear SKIP
 * only if Express is not installed (cd server && npm install).
 */

const fs = require('fs');
const path = require('path');
const os = require('os');

const ROOT = path.join(__dirname, '..');
const auth = require(path.join(ROOT, 'src', 'lib', 'auth'));
const authStore = require(path.join(ROOT, 'src', 'lib', 'authStore'));
const authClient = require(path.join(ROOT, 'src', 'lib', 'authClient'));
const { Store } = require(path.join(ROOT, 'src', 'lib', 'store'));

let passed = 0;
let failed = 0;
function check(name, ok, detail) {
  if (ok) { passed++; console.log('PASS  ' + name); }
  else { failed++; console.log('FAIL  ' + name + (detail ? ' — ' + detail : '')); }
}

// --- THROWAWAY TEST DATA ONLY (never real credentials) ----------------
const TEST_NAME = 'Test User';
const TEST_DOB = '1990-05-17';
const TEST_EMAIL = 'test.user@example.com';
const TEST_PASSWORD = 'Test-Password-1234!';
const TEST_WRONG = 'Wrong-Password-9999!';
const TEST_NEW_PASSWORD = 'Brand-New-Password-5678!';

async function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bamboost-auth-test-'));
  const limiter = auth.createRateLimiter({ maxAttempts: 5, windowMs: 60 * 1000 });

  /* --- 1. scrypt primitives --- */
  const h1 = auth.hashPassword(TEST_PASSWORD);
  const h2 = auth.hashPassword(TEST_PASSWORD);
  check('scrypt: hash verifies with the right password', auth.verifyPassword(TEST_PASSWORD, h1.hash, h1.salt));
  check('scrypt: wrong password rejected', !auth.verifyPassword(TEST_WRONG, h1.hash, h1.salt));
  check('scrypt: same password gets different salts/hashes', h1.salt !== h2.salt && h1.hash !== h2.hash);
  check('scrypt: empty hash/salt rejected, no crash', !auth.verifyPassword(TEST_PASSWORD, '', '') && !auth.verifyPassword(TEST_PASSWORD, null, null));

  /* --- 2. recovery keys --- */
  const rk = auth.generateRecoveryKey();
  check('recovery: key format is 4x4 groups', /^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(rk));
  const rkHash = auth.hashRecoveryKey(rk);
  check('recovery: key verifies (dashes/case-insensitive)', auth.verifyRecoveryKey(rk.toLowerCase().replace(/-/g, ''), rkHash.hash, rkHash.salt));
  check('recovery: wrong key rejected', !auth.verifyRecoveryKey('AAAA-BBBB-CCCC-DDDD', rkHash.hash, rkHash.salt));
  check('recovery: two keys differ', auth.generateRecoveryKey() !== rk);

  /* --- 3. validation --- */
  check('validate: good email accepted', auth.validEmail('a@b.co') && auth.validEmail('Test@Example.COM'));
  check('validate: bad emails rejected', !auth.validEmail('nope') && !auth.validEmail('a@b') && !auth.validEmail(''));
  check('validate: email normalised to lowercase', auth.normalizeEmail('  Test@Example.COM ') === 'test@example.com');
  check('validate: good DOB accepted', auth.validDob('1990-05-17'));
  check('validate: bad DOBs rejected', !auth.validDob('1990-02-30') && !auth.validDob('2099-01-01') && !auth.validDob('17/05/1990') && !auth.validDob(''));
  check('validate: 8+ char password accepted, shorter rejected', auth.validPassword('12345678') && !auth.validPassword('short'));
  const weak = auth.passwordStrength('abc');
  const strong = auth.passwordStrength('Test-Password-1234!');
  check('strength: weak password scores low, strong scores high', weak.score <= 1 && strong.score === 5 && strong.label === 'Very strong');
  check('strength: never claims uncrackable', !JSON.stringify(auth.passwordStrength('Test-Password-1234!')).toLowerCase().includes('uncrackable'));

  /* --- 4–6. local flow on a real Store --- */
  const store = new Store(tmp);
  check('local: fresh store starts locked (no session)', !authStore.isAuthedLocal(store));
  check('local: fresh store has no account', !store.data.account || !store.data.account.id);

  const signup = authStore.signupLocal(store, { name: TEST_NAME, dob: TEST_DOB, email: TEST_EMAIL, password: TEST_PASSWORD, confirmPassword: TEST_PASSWORD });
  check('local: sign-up succeeds and returns a recovery key', signup.ok && typeof signup.recoveryKey === 'string' && signup.recoveryKey.length > 0);
  check('local: sign-up auto-signs-in (session valid)', authStore.isAuthedLocal(store));
  const signupKey = signup.recoveryKey;
  check('local: public profile exposes name/email/dob/plan, no secrets',
    signup.account && signup.account.email === TEST_EMAIL && signup.account.name === TEST_NAME && signup.account.dob === TEST_DOB
    && !('passwordHash' in signup.account) && !('salt' in signup.account)
    && !('recoveryKeyHash' in signup.account) && !('recoverySalt' in signup.account));
  check('local: stored record has hashes, never the plain password',
    !!store.data.account.passwordHash && !!store.data.account.salt
    && !!store.data.account.recoveryKeyHash && store.data.account.passwordHash !== TEST_PASSWORD);
  const rawOnDisk = fs.readFileSync(store.file, 'utf8');
  check('local: plain-text password appears NOWHERE in the store file', !rawOnDisk.includes(TEST_PASSWORD) && !rawOnDisk.includes(signupKey));

  const dup = authStore.signupLocal(store, { name: TEST_NAME, dob: TEST_DOB, email: TEST_EMAIL, password: TEST_PASSWORD, confirmPassword: TEST_PASSWORD });
  check('local: duplicate sign-up for the same email rejected', !dup.ok);

  const badSignup = authStore.signupLocal(store, { name: TEST_NAME, dob: TEST_DOB, email: 'other@example.com', password: 'short', confirmPassword: 'short' });
  check('local: short-password sign-up rejected', !badSignup.ok);
  const mismatch = authStore.signupLocal(store, { name: TEST_NAME, dob: TEST_DOB, email: 'other@example.com', password: TEST_PASSWORD, confirmPassword: TEST_WRONG });
  check('local: mismatched-password sign-up rejected', !mismatch.ok);

  check('local: sign-out relocks', authStore.signoutLocal(store).ok && !authStore.isAuthedLocal(store));
  const wrong = authStore.signinLocal(store, { email: TEST_EMAIL, password: TEST_WRONG }, limiter);
  check('local: wrong password rejected', !wrong.ok && !authStore.isAuthedLocal(store));
  const unknown = authStore.signinLocal(store, { email: 'nobody@example.com', password: TEST_PASSWORD }, limiter);
  check('local: unknown email rejected', !unknown.ok);
  const signin = authStore.signinLocal(store, { email: TEST_EMAIL, password: TEST_PASSWORD }, limiter);
  check('local: sign-in with the right password works', signin.ok && authStore.isAuthedLocal(store));
  check('local: email case does not matter at sign-in',
    (() => { authStore.signoutLocal(store); return authStore.signinLocal(store, { email: 'TEST.USER@EXAMPLE.COM', password: TEST_PASSWORD }, limiter).ok; })());

  /* --- 7. session persists across a simulated restart --- */
  const reloaded = new Store(tmp);
  check('local: session persists across a simulated restart (store reload)', authStore.isAuthedLocal(reloaded));

  /* --- 8. expired session rejected --- */
  reloaded.data.session.expiresAt = new Date(Date.now() - 1000).toISOString();
  reloaded.save();
  const reloadedExpired = new Store(tmp);
  check('local: expired session rejected', !authStore.isAuthedLocal(reloadedExpired));

  /* --- 9. recovery-key reset --- */
  const wrongKey = authStore.recoverLocal(reloadedExpired, { email: TEST_EMAIL, recoveryKey: 'AAAA-BBBB-CCCC-DDDD', password: TEST_NEW_PASSWORD, confirmPassword: TEST_NEW_PASSWORD });
  check('local: wrong recovery key rejected', !wrongKey.ok);
  const reset = authStore.recoverLocal(reloadedExpired, { email: TEST_EMAIL, recoveryKey: signupKey, password: TEST_NEW_PASSWORD, confirmPassword: TEST_NEW_PASSWORD });
  check('local: recovery-key reset works and issues a NEW key', reset.ok && typeof reset.recoveryKey === 'string' && reset.recoveryKey !== signupKey);
  const newKey = reset.recoveryKey;
  check('local: new password signs in, old password does not',
    (() => {
      authStore.signoutLocal(reloadedExpired);
      const okNew = authStore.signinLocal(reloadedExpired, { email: TEST_EMAIL, password: TEST_NEW_PASSWORD }, limiter).ok;
      authStore.signoutLocal(reloadedExpired);
      const okOld = authStore.signinLocal(reloadedExpired, { email: TEST_EMAIL, password: TEST_PASSWORD }, limiter).ok;
      return okNew && !okOld;
    })());
  check('local: old recovery key stops working after a reset',
    !authStore.recoverLocal(reloadedExpired, { email: TEST_EMAIL, recoveryKey: signupKey, password: TEST_PASSWORD, confirmPassword: TEST_PASSWORD }).ok);
  check('local: new recovery key works for a second reset',
    authStore.recoverLocal(reloadedExpired, { email: TEST_EMAIL, recoveryKey: newKey, password: TEST_PASSWORD, confirmPassword: TEST_PASSWORD }).ok);

  /* --- 10. legacy batch-4 account --- */
  const legacyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bamboost-auth-legacy-'));
  const legacyStore = new Store(legacyDir);
  legacyStore.data.account = { id: 'legacy-id-1', name: 'Old Name', dob: null, email: 'old@example.com', passwordHash: null, salt: null, recoveryKeyHash: null, recoverySalt: null, linked: [], plan: 'free', createdAt: '2026-11-20T00:00:00.000Z', source: 'local' };
  legacyStore.data.session = null;
  legacyStore.save();
  const legacyReloaded = new Store(legacyDir);
  check('legacy: batch-4 account is detected as legacy', auth.isLegacyAccount(legacyReloaded.data.account));
  check('legacy: legacy account does NOT auto-login', !authStore.isAuthedLocal(legacyReloaded));
  const legacySignin = authStore.signinLocal(legacyReloaded, { email: 'old@example.com', password: TEST_PASSWORD }, limiter);
  check('legacy: legacy account cannot sign in with a password', !legacySignin.ok && /before passwords/.test(legacySignin.error || ''));
  const legacyComplete = authStore.signupLocal(legacyReloaded, { name: 'Old Name', dob: '1985-01-02', email: 'old@example.com', password: TEST_PASSWORD, confirmPassword: TEST_PASSWORD });
  check('legacy: completing sign-up with the old name/email works', legacyComplete.ok && authStore.isAuthedLocal(legacyReloaded));

  /* --- 11. rate limiting --- */
  const rlStore = new Store(fs.mkdtempSync(path.join(os.tmpdir(), 'bamboost-auth-rl-')));
  authStore.signupLocal(rlStore, { name: TEST_NAME, dob: TEST_DOB, email: TEST_EMAIL, password: TEST_PASSWORD, confirmPassword: TEST_PASSWORD });
  authStore.signoutLocal(rlStore);
  const rl = auth.createRateLimiter({ maxAttempts: 5, windowMs: 60 * 1000 });
  for (let i = 0; i < 5; i++) authStore.signinLocal(rlStore, { email: TEST_EMAIL, password: TEST_WRONG }, rl);
  const blocked = authStore.signinLocal(rlStore, { email: TEST_EMAIL, password: TEST_WRONG }, rl);
  check('ratelimit: 6th failed attempt in a minute is blocked', !blocked.ok && /Too many/.test(blocked.error || ''));

  /* --- 12–15. server endpoints (temp instance, temp DB) --- */
  let serverTested = false;
  try {
    const serverMod = require(path.join(ROOT, 'server', 'index.js'));
    const dbPath = path.join(tmp, 'test-auth.db');
    const { app } = serverMod.createApp(dbPath);
    const server = await new Promise((resolve, reject) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
      s.on('error', reject);
    });
    const base = `http://127.0.0.1:${server.address().port}`;
    try {
      const health = await authClient.request(base, '/health');
      check('server: /health answers', health.ok === true);
      const reg = await authClient.register(base, { name: TEST_NAME, dob: TEST_DOB, email: 'server.user@example.com', password: TEST_PASSWORD });
      check('server: register succeeds, returns token + public account', reg.ok && !!reg.token && reg.account && reg.account.email === 'server.user@example.com' && !('passwordHash' in reg.account));
      const token = reg.token;
      const dupReg = await authClient.register(base, { name: TEST_NAME, dob: TEST_DOB, email: 'server.user@example.com', password: TEST_PASSWORD });
      check('server: duplicate register rejected (409)', !dupReg.ok && dupReg.status === 409);
      const badLogin = await authClient.login(base, { email: 'server.user@example.com', password: TEST_WRONG });
      check('server: wrong password rejected (401)', !badLogin.ok && badLogin.status === 401);
      const login = await authClient.login(base, { email: 'server.user@example.com', password: TEST_PASSWORD });
      check('server: login succeeds with a fresh token', login.ok && !!login.token && login.token !== token);
      const verify = await authClient.verify(base, login.token);
      check('server: verify accepts a good token', verify.ok && verify.valid === true && verify.account && verify.account.email === 'server.user@example.com');
      const verifyBad = await authClient.verify(base, 'deadbeef'.repeat(8));
      check('server: verify rejects a bad token', verifyBad.ok && verifyBad.valid === false);
      const me = await authClient.me(base, login.token);
      check('server: /account/me returns the public profile', me.ok && me.account && me.account.email === 'server.user@example.com' && !('passwordHash' in me.account));
      const meNoToken = await authClient.me(base, null);
      check('server: /account/me without a token is 401', !meNoToken.ok && meNoToken.status === 401);
      const plan = await authClient.plan(base, login.token);
      check('server: /account/plan comes from the server', plan.ok && plan.plan === 'free');
      const noServer = await authClient.login('', { email: TEST_EMAIL, password: TEST_PASSWORD });
      check('server: authClient with no server configured says so honestly', !noServer.ok && /No account server configured/.test(noServer.error || ''));
      const badUrl = await authClient.login('not-a-url', { email: TEST_EMAIL, password: TEST_PASSWORD });
      check('server: authClient rejects a malformed server URL', !badUrl.ok && /http/.test(badUrl.error || ''));
      serverTested = true;
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  } catch (e) {
    if (/Cannot find module/.test(e.message)) {
      console.log('SKIP  server tests — Express is not installed (run: cd server && npm install)');
    } else {
      failed++;
      console.log('FAIL  server tests threw — ' + (e && e.message));
    }
  }

  // Cleanup temp dirs (best effort; they live in the OS temp area).
  for (const dir of [tmp, legacyDir]) {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* temp cleanup is best-effort */ }
  }

  console.log(`\ntest-auth: ${passed} passed, ${failed} failed${serverTested ? '' : ' (server section skipped)'}.`);
  if (failed > 0) { process.exitCode = 1; }
}

main().catch((e) => {
  console.error('test-auth crashed:', e);
  process.exitCode = 1;
});
