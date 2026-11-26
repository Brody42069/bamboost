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

function postJson(url, headers, bodyObj) {
  return new Promise((resolve) => {
    const body = JSON.stringify(bodyObj);
    const u = new URL(url);
    const req = https.request({
      hostname: u.hostname, path: u.pathname + u.search, method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), ...headers },
      timeout: 20000,
    }, (res) => {
      let data = '';
      res.on('data', (d) => { data += d; });
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: '', error: 'Request timed out.' }); });
    req.on('error', (e) => resolve({ status: 0, body: '', error: e.message }));
    req.write(body);
    req.end();
  });
}

function getJson(url, headers) {
  return new Promise((resolve) => {
    const req = https.get(url, { headers: { 'User-Agent': 'BamBoost', ...headers }, timeout: 20000 }, (res) => {
      let data = '';
      res.on('data', (d) => { data += d; });
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: '', error: 'Request timed out.' }); });
    req.on('error', (e) => resolve({ status: 0, body: '', error: e.message }));
  });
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
      const total = (stats.malicious || 0) + (stats.suspicious || 0) + (stats.undetected || 0) + (stats.harmless || 0);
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

module.exports = { checkHash, checkFile, notConfigured };
