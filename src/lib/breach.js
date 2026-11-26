'use strict';
/**
 * breach.js — Password & breach check (opt-in, k-anonymity).
 *
 * Uses the Have I Been Pwned Pwned Passwords API, which is designed for
 * exactly this: the SHA-1 hash of the password is computed LOCALLY, and
 * only the FIRST 5 CHARACTERS of that hash are sent to HIBP. The server
 * returns all hash suffixes matching that prefix; BamBoost checks locally
 * whether the full hash is among them. The password itself — and the full
 * hash — never leaves the PC.
 *
 * What is sent: 5 hex characters of a SHA-1 hash. Nothing else.
 * What is never sent: the password, the full hash, the email, or any
 * account name. Nothing is stored.
 *
 * Email breach checking is deliberately NOT done here: HIBP's email API
 * requires a paid API key and sends the account name. BamBoost tells the
 * user to check their email directly at haveibeenpwned.com instead of
 * pretending it can do it privately.
 */

const https = require('https');
const crypto = require('crypto');

function checkPassword(password) {
  return new Promise((resolve) => {
    if (!password || password.length === 0) {
      resolve({ ok: false, error: 'Enter a password to check.' });
      return;
    }
    const hash = crypto.createHash('sha1').update(password, 'utf8').digest('hex').toUpperCase();
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);
    const req = https.get(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { 'User-Agent': 'BamBoost/1.0 (haveibeenpwned k-anonymity check)', 'Add-Padding': 'true' },
      timeout: 15000,
    }, (res) => {
      let body = '';
      res.on('data', (d) => { body += d; });
      res.on('end', () => {
        if (res.statusCode !== 200) {
          resolve({ ok: false, error: `Have I Been Pwned returned HTTP ${res.statusCode}. Try again later.` });
          return;
        }
        let count = 0;
        for (const line of body.split('\n')) {
          const [s, c] = line.trim().split(':');
          if (s === suffix) { count = parseInt(c, 10) || 0; break; }
        }
        resolve({
          ok: true,
          breached: count > 0,
          count,
          sent: 'Only the first 5 characters of the SHA-1 hash were sent. Your password never left this PC.',
        });
      });
    });
    req.on('timeout', () => { req.destroy(); resolve({ ok: false, error: 'The check timed out — check your internet connection and try again.' }); });
    req.on('error', (e) => resolve({ ok: false, error: 'Could not reach Have I Been Pwned: ' + e.message }));
  });
}

module.exports = { checkPassword };
