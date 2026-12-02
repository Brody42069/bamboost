'use strict';
/**
 * breachmail.js — Email breach monitoring.
 *
 * Watches the email addresses the user lists and alerts the moment one
 * appears in a new breach, with "change this password now" guidance.
 *
 * Uses Have I Been Pwned's v3 breached-account API — which needs a paid
 * API key. Until Brody provides one, every check honestly reports
 * "needs an API key" and nothing is invented. The password check
 * (breach.js) is separate: it uses k-anonymity and needs no key.
 *
 * The API returns breaches the account appears in, with the breach name
 * and date. BamBoost compares against the last check and only alerts on
 * NEW breaches — a breach you've already been told about is not news.
 */

const https = require('https');

function get(url, headers) {
  return new Promise((resolve) => {
    const req = https.get(url, { headers: { 'User-Agent': 'BamBoost', ...headers }, timeout: 15000 }, (res) => {
      let body = '';
      res.on('data', (d) => { body += d; });
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: '', error: 'Request timed out.' }); });
    req.on('error', (e) => resolve({ status: 0, body: '', error: e.message }));
  });
}

async function checkEmail(email, apiKey) {
  if (!apiKey) {
    return { ok: false, available: false, reason: 'Needs an HIBP API key. Ask Brody to provide one — the email API is paid, unlike the password check.' };
  }
  const clean = (email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean)) return { ok: false, error: 'That does not look like an email address.' };
  const { status, body, error } = await get(
    `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(clean)}?truncateResponse=false`,
    { 'hibp-api-key': apiKey }
  );
  if (status === 404) return { ok: true, email: clean, breaches: [], note: 'Good news: this email was not found in any known breach.' };
  if (status === 401) return { ok: false, error: 'The HIBP API key was rejected (401). Check the key in Settings.' };
  if (status === 429) return { ok: false, error: 'HIBP rate limit hit (429). Try again later — the free tier is strict.' };
  if (status !== 200) return { ok: false, error: `HIBP returned ${status}${error ? ': ' + error : ''}.` };
  try {
    const list = JSON.parse(body);
    const breaches = (Array.isArray(list) ? list : []).map((b) => ({
      name: b.Name, title: b.Title, date: b.BreachDate, domain: b.Domain,
      dataClasses: b.DataClasses || [], pwnCount: b.PwnCount || null,
    }));
    return { ok: true, email: clean, breaches };
  } catch (e) {
    return { ok: false, error: 'HIBP returned a response BamBoost could not read.' };
  }
}

/** Check all monitored emails; returns new breaches only (the news). */
async function checkAll(store) {
  const cfg = store.data.breachMail || {};
  if (!cfg.apiKey) return { ok: false, available: false, reason: 'Needs an HIBP API key. Ask Brody to provide one.' };
  const emails = cfg.emails || [];
  if (!emails.length) return { ok: false, error: 'No emails are being monitored yet — add one first.' };
  const now = new Date().toISOString();
  const newFindings = [];
  let anyOk = false;
  for (const entry of emails) {
    const res = await checkEmail(entry.email, cfg.apiKey);
    if (!res.ok) { newFindings.push({ email: entry.email, error: res.error || res.reason }); continue; }
    anyOk = true;
    const known = new Set((entry.breaches || []).map((b) => b.name));
    const fresh = res.breaches.filter((b) => !known.has(b.name));
    entry.breaches = res.breaches;
    entry.lastChecked = now;
    for (const b of fresh) {
      newFindings.push({ email: entry.email, breach: b, isNew: true });
      store.addEvent('threat', `NEW BREACH: ${entry.email} appeared in ${b.title} (${b.date})`,
        `Data exposed: ${(b.dataClasses || []).join(', ') || 'unknown'}. Change this password now — and anywhere else you reused it.`, 'danger');
    }
  }
  // Only stamp the check time when at least one check actually worked
  // (M3): stamping it after an all-failed run lied about the last check.
  if (anyOk) cfg.lastCheck = now;
  store.data.breachMail = cfg;
  store.save();
  return { ok: true, checked: emails.length, newFindings };
}

function addEmail(store, email) {
  const clean = (email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean)) return { ok: false, error: 'That does not look like an email address.' };
  const cfg = store.data.breachMail || {};
  cfg.emails = cfg.emails || [];
  if (cfg.emails.some((e) => e.email === clean)) return { ok: false, error: 'That email is already being monitored.' };
  cfg.emails.push({ email: clean, breaches: [], lastChecked: null });
  store.data.breachMail = cfg;
  store.save();
  return { ok: true };
}

function removeEmail(store, email) {
  // Stored addresses are lowercase (addEmail lowercases on ingest), so
  // the removal must normalise the same way (M3): an exact-case compare
  // never matched a differently-cased address and still reported success.
  const clean = (email || '').trim().toLowerCase();
  const cfg = store.data.breachMail || {};
  const before = (cfg.emails || []).length;
  cfg.emails = (cfg.emails || []).filter((e) => e.email !== clean);
  store.data.breachMail = cfg;
  store.save();
  return { ok: true, removed: before - cfg.emails.length };
}

function status(store) {
  const cfg = store.data.breachMail || {};
  return {
    available: !!cfg.apiKey,
    needsKey: !cfg.apiKey,
    keyReason: 'HIBP\u2019s email API needs a paid key. Ask Brody to provide one \u2014 the password check needs no key.',
    emails: cfg.emails || [],
    lastCheck: cfg.lastCheck || null,
  };
}

module.exports = { checkEmail, checkAll, addEmail, removeEmail, status };
