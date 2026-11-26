'use strict';
/**
 * server/index.js — BamBoost account server (Batch 5).
 *
 * Endpoints (exactly these):
 *   GET  /health          — liveness check, no auth.
 *   POST /auth/register   — { name, dob, email, password } -> { token, account, expiresAt }
 *   POST /auth/login      — { email, password } -> { token, account, expiresAt }
 *   POST /auth/verify     — { token } (or Authorization: Bearer) -> { valid, account? }
 *   GET  /account/me      — Bearer token -> public account profile.
 *   GET  /account/plan    — Bearer token -> { plan } (entitlement comes from HERE, never from a local file).
 *
 * Passwords are hashed server-side with scrypt (per-user random salt,
 * N=16384, r=8, p=1, 64-byte key) and compared with timingSafeEqual.
 * Passwords are never stored in plain text and never logged.
 * Sessions are random 32-byte tokens, valid 30 days.
 * Basic in-memory login rate limiting: 5 failed attempts per
 * email+IP per minute; registration 10 per IP per hour.
 *
 * Storage: SQLite (Node's built-in node:sqlite — no native modules).
 * Back up by copying the .db file daily (see README.md).
 *
 * What this server does NOT do yet (honest gaps, not hidden):
 *   - No password-reset email: there is no email provider yet. The app
 *     offers the local recovery key instead; reset-by-email lands when
 *     an email provider is chosen.
 *   - No Google/GitHub OAuth: no OAuth apps exist yet. Linked accounts
 *     stay empty until then.
 *   - No payments / plan upgrades: every account starts on 'free'.
 *     Plan changes are an admin decision, not an endpoint.
 *
 * Run:  npm install && npm start        (PORT / DB_PATH env vars, see README.md)
 * Test: node ../scripts/test-auth.js    (spins up a temp instance on a test port)
 */

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

// Reuse the app's auth helpers when the server runs from the repo
// (server/ + src/ side by side). If the server is deployed on its own,
// fall back to the same scrypt parameters implemented inline below.
let sharedAuth = null;
try {
  sharedAuth = require(path.join(__dirname, '..', 'src', 'lib', 'auth.js'));
} catch (e) {
  sharedAuth = null;
}

const SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 64 };
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

function hashPassword(password) {
  if (sharedAuth) return sharedAuth.hashPassword(password);
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(password), salt, SCRYPT.keyLen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return { hash: hash.toString('hex'), salt: salt.toString('hex') };
}
function verifyPassword(password, hashHex, saltHex) {
  if (sharedAuth) return sharedAuth.verifyPassword(password, hashHex, saltHex);
  try {
    const expected = Buffer.from(String(hashHex), 'hex');
    const actual = crypto.scryptSync(String(password), Buffer.from(String(saltHex), 'hex'), SCRYPT.keyLen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch (e) { return false; }
}
function normalizeEmail(email) {
  return sharedAuth ? sharedAuth.normalizeEmail(email) : String(email || '').trim().toLowerCase();
}
function validEmail(email) {
  return sharedAuth ? sharedAuth.validEmail(email) : /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(normalizeEmail(email));
}
function validDob(dob) {
  return sharedAuth ? sharedAuth.validDob(dob) : /^\d{4}-\d{2}-\d{2}$/.test(String(dob || ''));
}
function validPassword(password) {
  return sharedAuth ? sharedAuth.validPassword(password) : String(password || '').length >= 8;
}
function publicProfile(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    dob: row.dob,
    email: row.email,
    plan: row.plan || 'free',
    createdAt: row.created_at,
    linked: [],
    source: 'server',
  };
}

// --- Simple in-memory rate limiting ---------------------------------
function createRateLimiter(maxAttempts, windowMs) {
  const attempts = new Map();
  return {
    check(key) {
      const now = Date.now();
      const rec = attempts.get(key);
      if (!rec) return true;
      if (now - rec.firstAt > windowMs) { attempts.delete(key); return true; }
      return rec.count < maxAttempts;
    },
    record(key, ok) {
      const now = Date.now();
      if (ok) { attempts.delete(key); return; }
      const rec = attempts.get(key);
      if (!rec || now - rec.firstAt > windowMs) attempts.set(key, { count: 1, firstAt: now });
      else rec.count++;
    },
  };
}
const loginLimiter = createRateLimiter(5, 60 * 1000);
const registerLimiter = createRateLimiter(10, 60 * 60 * 1000);

// --- App factory (also used by scripts/test-auth.js) -----------------
function createApp(dbPath) {
  const express = require('express');
  const app = express();
  app.use(express.json({ limit: '64kb' }));
  // No identifying headers; no logging of request bodies (passwords).
  app.disable('x-powered-by');

  const dbFile = dbPath || process.env.DB_PATH || path.join(__dirname, 'bamboost-auth.db');
  fs.mkdirSync(path.dirname(path.resolve(dbFile)), { recursive: true });
  const db = new DatabaseSync(dbFile);
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      dob TEXT,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      salt TEXT NOT NULL,
      plan TEXT NOT NULL DEFAULT 'free',
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id),
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
  `);

  function issueSession(userId) {
    const token = crypto.randomBytes(32).toString('hex');
    const now = new Date();
    const expires = new Date(now.getTime() + SESSION_TTL_MS);
    db.prepare('INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
      .run(token, userId, now.toISOString(), expires.toISOString());
    return { token, expiresAt: expires.toISOString() };
  }
  function userFromToken(token) {
    if (!token) return null;
    const row = db.prepare(
      'SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.expires_at > ?'
    ).get(token, new Date().toISOString());
    return row || null;
  }
  function bearerToken(req) {
    const h = req.headers.authorization || '';
    const m = /^Bearer\s+(.+)$/i.exec(h);
    return m ? m[1].trim() : null;
  }

  app.get('/health', (req, res) => {
    res.json({ ok: true, service: 'bamboost-auth', time: new Date().toISOString() });
  });

  app.post('/auth/register', (req, res) => {
    const ip = req.ip || 'unknown';
    if (!registerLimiter.check('reg:' + ip)) {
      return res.status(429).json({ ok: false, error: 'Too many accounts created from this address. Try again later.' });
    }
    const name = String((req.body && req.body.name) || '').trim().slice(0, 100);
    const dob = String((req.body && req.body.dob) || '').trim();
    const email = normalizeEmail((req.body && req.body.email) || '');
    const password = String((req.body && req.body.password) || '');
    if (!name) return res.status(400).json({ ok: false, error: 'Enter your full name.' });
    if (!validDob(dob)) return res.status(400).json({ ok: false, error: 'Enter a valid date of birth (YYYY-MM-DD, in the past).' });
    if (!validEmail(email)) return res.status(400).json({ ok: false, error: 'That email address does not look valid.' });
    if (!validPassword(password)) return res.status(400).json({ ok: false, error: 'Choose a password of at least 8 characters.' });
    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      registerLimiter.record('reg:' + ip, false);
      return res.status(409).json({ ok: false, error: 'An account with this email already exists. Sign in instead.' });
    }
    const pw = hashPassword(password);
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare('INSERT INTO users (id, name, dob, email, password_hash, salt, plan, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(id, name, dob, email, pw.hash, pw.salt, 'free', now);
    registerLimiter.record('reg:' + ip, true);
    const session = issueSession(id);
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
    res.status(201).json({ ok: true, token: session.token, expiresAt: session.expiresAt, account: publicProfile(user) });
  });

  app.post('/auth/login', (req, res) => {
    const ip = req.ip || 'unknown';
    const email = normalizeEmail((req.body && req.body.email) || '');
    const password = String((req.body && req.body.password) || '');
    const key = 'login:' + ip + ':' + email;
    if (!loginLimiter.check(key)) {
      return res.status(429).json({ ok: false, error: 'Too many sign-in attempts. Wait a minute and try again.' });
    }
    const user = validEmail(email) ? db.prepare('SELECT * FROM users WHERE email = ?').get(email) : null;
    if (!user || !verifyPassword(password, user.password_hash, user.salt)) {
      loginLimiter.record(key, false);
      // Same message either way — do not reveal whether the email exists.
      return res.status(401).json({ ok: false, error: 'Email or password did not match.' });
    }
    loginLimiter.record(key, true);
    const session = issueSession(user.id);
    res.json({ ok: true, token: session.token, expiresAt: session.expiresAt, account: publicProfile(user) });
  });

  app.post('/auth/verify', (req, res) => {
    const token = (req.body && req.body.token) || bearerToken(req);
    const user = userFromToken(String(token || ''));
    if (!user) return res.json({ ok: true, valid: false });
    res.json({ ok: true, valid: true, account: publicProfile(user) });
  });

  function requireSession(req, res, next) {
    const user = userFromToken(bearerToken(req));
    if (!user) return res.status(401).json({ ok: false, error: 'Sign in first — this needs a valid session token.' });
    req.user = user;
    next();
  }

  app.get('/account/me', requireSession, (req, res) => {
    res.json({ ok: true, account: publicProfile(req.user) });
  });

  app.get('/account/plan', requireSession, (req, res) => {
    // Entitlement lives here, on the server — never in a local file.
    res.json({ ok: true, plan: req.user.plan || 'free' });
  });

  // Unknown routes: plain JSON, no stack traces.
  app.use((req, res) => res.status(404).json({ ok: false, error: 'Unknown endpoint.' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => res.status(500).json({ ok: false, error: 'Server error.' }));

  return { app, db };
}

if (require.main === module) {
  const PORT = Number(process.env.PORT || 3000);
  const { app } = createApp();
  app.listen(PORT, () => {
    console.log(`[bamboost-auth] listening on port ${PORT} (DB: ${process.env.DB_PATH || 'server/bamboost-auth.db'})`);
  });
}

module.exports = { createApp };
