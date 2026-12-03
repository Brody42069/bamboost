'use strict';
/**
 * cloudrep.js — Opt-in cloud reputation for BamShield Engine.
 *
 * Asks a cloud feed for a verdict on a file's SHA-256 hash — hash only,
 * the file itself is never uploaded. Opt-in and off by default.
 *
 * Providers (Brody picks one — all need a key or a feed URL):
 *  - MalwareBazaar (abuse.ch): free API key, POST query by hash. Returns
 *    the malware signature name when the hash is known-bad.
 *  - VirusTotal: free-tier API key, GET /files/{hash}. Returns the
 *    detection stats (how many engines flagged it).
 *  - Generic JSON feed: GET {feedUrl}?hash=... — expects a JSON body with
 *    { verdict: 'malicious'|'clean'|'unknown', ... }.
 *
 * Until a provider + key are configured, every check honestly reports
 * "no reputation feed configured yet" — BamBoost never invents a verdict.
 */

const https = require('https');

// Cap on any single cloud-reputation response body (M7): the old code
// swallowed replies whole, so a huge reply was read into memory with
// no limit. Over the cap the request is destroyed and the call fails
// honestly instead of hanging or ballooning.
const MAX_BODY_BYTES = 5 * 1024 * 1024;

function postJson(url, headers, bodyObj) {
  return new Promise((resolve) => {
    // M19: an invalid URL used to throw inside the promise, so the hash
    // check rejected and callers showed a misleading "could not read the
    // file" message. An invalid address is a clean error result instead.
    let u;
    try { u = new URL(url); } catch (e) { resolve({ status: 0, body: '', error: 'Invalid feed URL: ' + url + ' (' + e.message + ')' }); return; }
    const body = JSON.stringify(bodyObj);
    const req = https.request({
      hostname: u.hostname, path: u.pathname + u.search, method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), ...headers },
      timeout: 20000,
    }, (res) => {
      let data = '';
      let tooLarge = false;
      res.on('data', (d) => {
        if (tooLarge) return;
        data += d;
        if (data.length > MAX_BODY_BYTES) { tooLarge = true; req.destroy(); resolve({ status: 0, body: '', error: 'Response too large (over 5 MB) — refused.' }); }
      });
      res.on('end', () => { if (!tooLarge) resolve({ status: res.statusCode, body: data }); });
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: '', error: 'Request timed out.' }); });
    req.on('error', (e) => resolve({ status: 0, body: '', error: e.message }));
    req.write(body);
    req.end();
  });
}

function getJson(url, headers) {
  return new Promise((resolve) => {
    // M19: see postJson — an invalid URL resolves as an error result,
    // it never throws out of the promise.
    let u;
    try { u = new URL(url); } catch (e) { resolve({ status: 0, body: '', error: 'Invalid feed URL: ' + url + ' (' + e.message + ')' }); return; }
    const req = https.get(u, { headers: { 'User-Agent': 'BamBoost', ...headers }, timeout: 20000 }, (res) => {
      let data = '';
      let tooLarge = false;
      res.on('data', (d) => {
        if (tooLarge) return;
        data += d;
        if (data.length > MAX_BODY_BYTES) { tooLarge = true; req.destroy(); resolve({ status: 0, body: '', error: 'Response too large (over 5 MB) — refused.' }); }
      });
      res.on('end', () => { if (!tooLarge) resolve({ status: res.statusCode, body: data }); });
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: '', error: 'Request timed out.' }); });
    req.on('error', (e) => resolve({ status: 0, body: '', error: e.message }));
  });
}

function postForm(url, headers, formObj) {
  return new Promise((resolve) => {
    let u;
    try { u = new URL(url); } catch (e) { resolve({ status: 0, body: '', error: 'Invalid feed URL: ' + url + ' (' + e.message + ')' }); return; }
    const body = new URLSearchParams(formObj).toString();
    const req = https.request({
      hostname: u.hostname, path: u.pathname + u.search, method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body), ...headers },
      timeout: 20000,
    }, (res) => {
      let data = '';
      let tooLarge = false;
      res.on('data', (d) => {
        if (tooLarge) return;
        data += d;
        if (data.length > MAX_BODY_BYTES) { tooLarge = true; req.destroy(); resolve({ status: 0, body: '', error: 'Response too large (over 5 MB) — refused.' }); }
      });
      res.on('end', () => { if (!tooLarge) resolve({ status: res.statusCode, body: data }); });
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: '', error: 'Request timed out.' }); });
    req.on('error', (e) => resolve({ status: 0, body: '', error: e.message }));
    req.write(body);
    req.end();
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Turn a VirusTotal last_analysis_stats object into a verdict.
 * malicious > 0 wins; suspicious > 0 next; anything else with real
 * stats is "clean by reputation" — which is still only a hash/URL
 * verdict, never a guarantee that the link is safe.
 */
function verdictFromStats(stats, source) {
  const malicious = (stats && stats.malicious) || 0;
  const suspicious = (stats && stats.suspicious) || 0;
  const total = stats ? Object.values(stats).reduce((a, v) => a + (typeof v === 'number' ? v : 0), 0) : 0;
  if (malicious > 0) return { ok: true, verdict: 'malicious', source, detail: `${malicious} of ${total} engines flagged this URL as malicious.` };
  if (suspicious > 0) return { ok: true, verdict: 'suspicious', source, detail: `${suspicious} of ${total} engines flagged this URL as suspicious.` };
  return { ok: true, verdict: 'clean', source, detail: `0 of ${total} engines flagged this URL. Clean by reputation — still only a reputation verdict, not a guarantee.` };
}

/**
 * Check a URL against the configured reputation provider.
 *
 * Only VirusTotal has a URL lookup: GET /urls/{base64url(url)} returns
 * an existing report when one exists (no quota spent on a rescan);
 * otherwise POST /urls submits it and GET /analyses/{id} is polled
 * for up to 30 seconds. Free tier: 4 lookups a minute, 500 a day.
 * MalwareBazaar and the generic feed are hash-only — they honestly
 * report that they cannot check URLs instead of pretending to.
 * Returns { ok, verdict: 'malicious'|'suspicious'|'clean'|'unknown',
 * source, detail?, reason?, analysisId? }.
 */
async function checkUrl(url, cfg) {
  const config = cfg || {};
  if (!config.provider) return notConfigured();
  if (config.provider === 'malwarebazaar') {
    return { ok: false, available: false, verdict: 'unknown', reason: 'MalwareBazaar checks file hashes, not URLs — it has no URL lookup to call. The local scam-signs check still runs.' };
  }
  if (config.provider === 'generic') {
    return { ok: false, available: false, verdict: 'unknown', reason: 'The custom feed is configured for hash lookups only — it has no URL endpoint. The local scam-signs check still runs.' };
  }
  if (config.provider !== 'virustotal') {
    return { ok: false, error: 'Unknown cloud reputation provider: ' + config.provider };
  }
  if (!config.apiKey) return { ok: false, available: false, verdict: 'unknown', reason: 'VirusTotal needs a free API key. Add it in Settings.' };
  const headers = { 'x-apikey': config.apiKey };
  const urlId = Buffer.from(url, 'utf8').toString('base64url');
  // 1. An existing report costs no rescan.
  const existing = await getJson(`https://www.virustotal.com/api/v3/urls/${urlId}`, headers);
  if (existing.status === 200) {
    try {
      const j = JSON.parse(existing.body);
      const stats = j.data && j.data.attributes && j.data.attributes.last_analysis_stats;
      if (!stats) return { ok: true, verdict: 'unknown', source: 'VirusTotal', reason: 'VirusTotal has seen this URL but gave no detection stats for it.' };
      return { ...verdictFromStats(stats, 'VirusTotal'), url };
    } catch (e) { return { ok: false, error: 'VirusTotal returned a response BamBoost could not read.' }; }
  }
  if (existing.status === 401) return { ok: false, error: 'The VirusTotal API key was rejected (401). Check the key in Settings.' };
  if (existing.status === 429) return { ok: false, error: 'VirusTotal rate limit hit (429). The free tier allows 4 lookups a minute — try again shortly.' };
  if (existing.status !== 404) return { ok: false, error: `VirusTotal returned ${existing.status}${existing.error ? ': ' + existing.error : ''}.` };
  // 2. Never seen: submit it, then poll the analysis (max ~30 s).
  const sub = await postForm('https://www.virustotal.com/api/v3/urls', headers, { url });
  if (sub.status === 401) return { ok: false, error: 'The VirusTotal API key was rejected (401). Check the key in Settings.' };
  if (sub.status === 429) return { ok: false, error: 'VirusTotal rate limit hit (429). The free tier allows 4 lookups a minute — try again shortly.' };
  if (sub.status !== 200) return { ok: false, error: `VirusTotal URL submit returned ${sub.status}${sub.error ? ': ' + sub.error : ''}.` };
  let analysisId = null;
  try { analysisId = JSON.parse(sub.body).data.id; } catch (e) { /* fall through */ }
  if (!analysisId) return { ok: false, error: 'VirusTotal accepted the URL but gave no analysis ID back.' };
  for (let i = 0; i < 6; i++) {
    await sleep(5000);
    const poll = await getJson(`https://www.virustotal.com/api/v3/analyses/${analysisId}`, headers);
    if (poll.status === 429) return { ok: false, error: 'VirusTotal rate limit hit (429). The free tier allows 4 lookups a minute — try again shortly.' };
    if (poll.status !== 200) continue;
    try {
      const j = JSON.parse(poll.body);
      const attrs = j.data && j.data.attributes;
      if (attrs && attrs.status === 'completed' && attrs.stats) {
        return { ...verdictFromStats(attrs.stats, 'VirusTotal'), url, analysisId };
      }
    } catch (e) { /* keep polling */ }
  }
  return { ok: true, verdict: 'unknown', source: 'VirusTotal', reason: 'VirusTotal is still scanning this URL — the analysis had not finished after 30 seconds. Check again in a minute.', url, analysisId };
}

function notConfigured() {
  return {
    ok: false, available: false, verdict: 'unknown',
    reason: 'No reputation feed configured yet. Pick a provider in Settings (MalwareBazaar or VirusTotal, both need a free API key) \u2014 until then BamBoost only uses its local list and never claims a cloud verdict.',
  };
}

async function checkHash(hash, cfg) {
  const config = cfg || {};
  if (!config.provider) return notConfigured();
  if (config.provider === 'malwarebazaar') {
    if (!config.apiKey) return { ok: false, available: false, verdict: 'unknown', reason: 'MalwareBazaar needs a free API key (abuse.ch). Add it in Settings.' };
    const { status, body, error } = await postJson('https://mb-api.abuse.ch/api/v1/', { 'Auth-Key': config.apiKey }, { query: 'get_info', hash });
    if (status !== 200) return { ok: false, error: `MalwareBazaar returned ${status}${error ? ': ' + error : ''}.` };
    try {
      const j = JSON.parse(body);
      if (j.query_status === 'hash_not_found') return { ok: true, verdict: 'unknown', source: 'MalwareBazaar', reason: 'Hash not in MalwareBazaar\u2019s database \u2014 unknown means unknown, not safe.' };
      if (j.query_status === 'ok' && j.data && j.data.length) {
        const d = j.data[0];
        return { ok: true, verdict: 'malicious', source: 'MalwareBazaar', detail: `${d.signature || 'Malware'} (${d.file_type || 'unknown type'}, first seen ${d.first_seen || 'unknown date'})` };
      }
      return { ok: true, verdict: 'unknown', source: 'MalwareBazaar', reason: 'MalwareBazaar could not give a verdict for this hash.' };
    } catch (e) { return { ok: false, error: 'MalwareBazaar returned a response BamBoost could not read.' }; }
  }
  if (config.provider === 'virustotal') {
    if (!config.apiKey) return { ok: false, available: false, verdict: 'unknown', reason: 'VirusTotal needs a free API key. Add it in Settings.' };
    const { status, body, error } = await getJson(`https://www.virustotal.com/api/v3/files/${hash}`, { 'x-apikey': config.apiKey });
    if (status === 404) return { ok: true, verdict: 'unknown', source: 'VirusTotal', reason: 'Hash not seen by VirusTotal \u2014 unknown means unknown, not safe.' };
    if (status === 401) return { ok: false, error: 'The VirusTotal API key was rejected (401). Check the key in Settings.' };
    if (status === 429) return { ok: false, error: 'VirusTotal rate limit hit (429). The free tier allows 4 lookups a minute \u2014 try again shortly.' };
    if (status !== 200) return { ok: false, error: `VirusTotal returned ${status}${error ? ': ' + error : ''}.` };
    try {
      const j = JSON.parse(body);
      const stats = j.data && j.data.attributes && j.data.attributes.last_analysis_stats;
      if (!stats) return { ok: true, verdict: 'unknown', source: 'VirusTotal', reason: 'VirusTotal gave no detection stats for this hash.' };
      const malicious = stats.malicious || 0;
      // Total counts EVERY result category (M7): the old sum skipped
      // timeout / confirmed-timeout / failure / type-unsupported, so
      // "X of Y engines" understated Y. Summing all numeric values is
      // robust to any category VirusTotal adds later.
      const total = Object.values(stats).reduce((a, v) => a + (typeof v === 'number' ? v : 0), 0);
      if (malicious > 0) return { ok: true, verdict: 'malicious', source: 'VirusTotal', detail: `${malicious} of ${total} engines flagged this file.` };
      return { ok: true, verdict: 'clean', source: 'VirusTotal', detail: `0 of ${total} engines flagged this file. Clean by reputation \u2014 still only a hash verdict, not a guarantee.` };
    } catch (e) { return { ok: false, error: 'VirusTotal returned a response BamBoost could not read.' }; }
  }
  if (config.provider === 'generic') {
    if (!config.feedUrl) return { ok: false, available: false, verdict: 'unknown', reason: 'No generic feed URL configured. Add one in Settings.' };
    const sep = config.feedUrl.includes('?') ? '&' : '?';
    const { status, body, error } = await getJson(`${config.feedUrl}${sep}hash=${hash}`, {});
    if (status !== 200) return { ok: false, error: `Feed returned ${status}${error ? ': ' + error : ''}.` };
    try {
      const j = JSON.parse(body);
      const v = (j.verdict || 'unknown').toLowerCase();
      if (v === 'malicious' || v === 'clean' || v === 'unknown') {
        return { ok: true, verdict: v, source: 'Custom feed', detail: j.detail || j.reason || '' };
      }
      return { ok: false, error: 'Feed returned a verdict BamBoost does not understand (expected malicious / clean / unknown).' };
    } catch (e) { return { ok: false, error: 'Feed returned a response BamBoost could not read.' }; }
  }
  return { ok: false, error: 'Unknown cloud reputation provider: ' + config.provider };
}

async function checkFile(filePath, cfg, sha256File) {
  try {
    const hash = await sha256File(filePath);
    const res = await checkHash(hash, cfg);
    return { ...res, hash, file: filePath };
  } catch (e) {
    return { ok: false, error: 'Could not read the file: ' + e.message };
  }
}

module.exports = { checkHash, checkFile, checkUrl, notConfigured };
