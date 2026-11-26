'use strict';
/**
 * authClient.js — BamBoost auth API client (Batch 5, main-process only).
 *
 * Talks to the BamBoost auth server (server/) when one is configured in
 * Settings → Account → "BamBoost account server URL". When no server is
 * configured, the app uses LOCAL auth (auth.js) and says so in plain
 * words — local auth is never presented as server-verified, and no
 * server URL is ever invented. The default is empty: no server.
 *
 * When a server IS configured, the session is verified against it and
 * the plan / entitlement comes from the server, never from a local file
 * the user could edit.
 *
 * Uses the global fetch (Node 18+) with a timeout. No secrets are
 * logged here — errors return plain messages only.
 */

const DEFAULT_TIMEOUT_MS = 15000;

function baseUrl(serverUrl) {
  return String(serverUrl || '').trim().replace(/\/+$/, '');
}

async function request(serverUrl, path, { method = 'GET', token = null, body = null, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const base = baseUrl(serverUrl);
  if (!base) return { ok: false, error: 'No account server configured. Accounts are stored on this PC for now — cloud backup comes when the server is live.' };
  if (!/^https?:\/\//i.test(base)) return { ok: false, error: 'The account server URL must start with http:// or https://.' };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(base + path, {
      method,
      signal: ctrl.signal,
      headers: {
        'content-type': 'application/json',
        ...(token ? { authorization: 'Bearer ' + token } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    let data = null;
    try { data = await res.json(); } catch (e) { /* non-JSON body */ }
    if (!res.ok) {
      return { ok: false, status: res.status, error: (data && data.error) || `Server replied ${res.status}.` };
    }
    return { ok: true, status: res.status, ...(data || {}) };
  } catch (e) {
    if (e.name === 'AbortError') return { ok: false, error: 'The account server did not answer in time. Check the URL and that the server is running.' };
    return { ok: false, error: 'Could not reach the account server: ' + (e.message || 'network error') + '. Check the URL and that the server is running.' };
  } finally {
    clearTimeout(timer);
  }
}

function register(serverUrl, { name, dob, email, password }) {
  return request(serverUrl, '/auth/register', { method: 'POST', body: { name, dob, email, password } });
}
function login(serverUrl, { email, password }) {
  return request(serverUrl, '/auth/login', { method: 'POST', body: { email, password } });
}
function verify(serverUrl, token) {
  return request(serverUrl, '/auth/verify', { method: 'POST', body: { token } });
}
function me(serverUrl, token) {
  return request(serverUrl, '/account/me', { method: 'GET', token });
}
function plan(serverUrl, token) {
  return request(serverUrl, '/account/plan', { method: 'GET', token });
}

module.exports = { baseUrl, request, register, login, verify, me, plan };
