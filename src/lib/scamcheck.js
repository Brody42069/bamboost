'use strict';
/**
 * scamcheck.js — Scam & Deepfake Check, text/link version (AI Threat Shield #6).
 *
 * Paste a link or a message and get a report: manipulation likelihood
 * + the signs behind it — NEVER a fake/real verdict (the RealCheck
 * rule). A tool to help you make your own informed judgment, not a
 * decision made for you.
 *
 * What it checks (all local, no data leaves the PC):
 *  - Scam patterns: urgency, authority impersonation, money requests,
 *    gift cards, crypto doubling, "verify now", account-suspension
 *    threats, too-good-to-be-true offers. Patterns are plural-tolerant
 *    ("gift cards", "prizes", "packages") and include Canadian hooks:
 *    Interac e-Transfer, Canada Post, the CRA, and Canadian banks.
 *  - URL structure: punycode/IDN homographs (non-ASCII in the domain),
 *    IP-address URLs, URL shorteners (can't see where they go),
 *    excessive subdomains, display-text vs real-URL mismatches.
 *  - Typosquat: the domain against well-known brand domains by
 *    Levenshtein distance — one or two letters off is a flag.
 *    BRAND_DOMAINS includes Canadian banks (RBC, TD, Scotiabank,
 *    BMO, CIBC, Tangerine, Simplii, Desjardins, National Bank),
 *    Interac and Canada Post. There is NO blocklist in this file —
 *    patterns only, and the result says so: a domain is flagged for
 *    looking like a brand, never for being on a list.
 *  - Public-figure impersonation: the message claims to be a celebrity,
 *    executive or official giving something away.
 *  - Optional cloud URL reputation: if VirusTotal is configured in
 *    Settings (free API key), each link is also checked through
 *    cloudrep.checkUrl — an existing VirusTotal report when one
 *    exists, otherwise a fresh submit + poll. MalwareBazaar and the
 *    generic feed check file hashes, not URLs, and say so honestly
 *    when no URL verdict is available from them. A cloud "clean"
 *    never overrides local signs; a cloud "malicious" raises the
 *    likelihood. No provider configured means local signs only, and
 *    the result says so.
 *  - resolveShortLink(url): follows a shortened link to its final
 *    destination (bounded hops + timeout) so the real URL can be
 *    scored. MANUAL ONLY — it fetches the URL, so nothing in the
 *    app calls it automatically and it is never run on a schedule.
 *    It exists for a "follow this link" button the user taps.
 *
 * What it does NOT do (honest limits, in the UI):
 *  - Audio/video deepfake detection is NOT built — there is no
 *    shippable on-device model, and Brody's GTX 1650 has no NPU.
 *    The UI says audio checks come later (revisit 2027) and the
 *    check function returns { available: false } for media input.
 *  - A "low likelihood" result does not mean safe — a clever scam can
 *    read like normal writing. People correctly identify high-quality
 *    deepfakes only 24.5% of the time (Bitdefender, 2026) — worse than
 *    a coin flip — which is why the check exists at all.
 */

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'adf.ly', 'shorte.st', 'cutt.ly', 'rb.gy', 'tiny.cc', 'shorturl.at',
]);

const BRAND_DOMAINS = [
  'paypal.com', 'amazon.com', 'google.com', 'microsoft.com', 'apple.com',
  'netflix.com', 'facebook.com', 'instagram.com', 'chase.com', 'bankofamerica.com',
  'wellsfargo.com', 'amex.com', 'americanexpress.com', 'visa.com', 'mastercard.com',
  'ebay.com', 'steamcommunity.com', 'steampowered.com', 'discord.com', 'whatsapp.com',
  'outlook.com', 'live.com', 'hotmail.com', 'gmail.com', 'yahoo.com', 'icloud.com',
  'binance.com', 'coinbase.com', 'kraken.com', 'courtyard.io', 'boxed.gg',
  'canada.ca', 'cra-arc.gc.ca', 'servicecanada.gc.ca', 'telus.com', 'rogers.com',
  // Canadian banks, Interac and Canada Post — typosquat targets for
  // Canadian phishing. Short bases (td, rbc, bmo) are safe here: the
  // buried-brand check below skips brand bases under 4 letters, so
  // "td" can never match inside an unrelated domain.
  'rbc.com', 'rbcroyalbank.com', 'td.com', 'scotiabank.com', 'bmo.com', 'cibc.com',
  'tangerine.ca', 'simplii.com', 'desjardins.com', 'nationalbank.ca',
  'interac.ca', 'canadapost.ca', 'canadapost-postescanada.ca',
];

const SCAM_PATTERNS = [
  // Patterns are plural-tolerant where the noun can pluralise
  // ("gift cards", "prizes", "packages", "accounts") — a scam that
  // says "gift cards" must not slip past a singular-only pattern.
  { re: /\b(urgent|act now|immediately|within (24|48) hours|expires (today|in \d+ (minutes|hours)))\b/i, weight: 2, sign: 'Urgency pressure — "act now or else" is the most common scam lever.' },
  { re: /\b(accounts? (suspended|locked|will be closed|has been compromised|verification required))\b/i, weight: 3, sign: 'Claims your account is suspended, locked or compromised — a classic phishing hook.' },
  { re: /\b(verify (your )?(accounts?|identity|payment|card)|confirm your (details|password|accounts?))\b/i, weight: 2, sign: 'Asks you to verify your account or details — real companies rarely do this by message or link.' },
  { re: /\b(gift cards?|steam cards?|itunes cards?|google play cards?|apple gift cards?)\b/i, weight: 3, sign: 'Asks for gift cards — gift cards are the scammer\u2019s favourite payment because they cannot be traced or reversed.' },
  { re: /\b(double|triple|multiply) (your )?(bitcoin|btc|crypto|money|investment)\b/i, weight: 3, sign: 'Promises to double your crypto or money — no legitimate offer does this.' },
  { re: /\b(send|transfer) (0\.\d+|\d+) ?(btc|bitcoin|eth|usdt|crypto)\b/i, weight: 3, sign: 'Asks you to send crypto to an address.' },
  { re: /\b(won|winners?|congratulations|you have been selected|claim your (prizes?|rewards?|gifts?))\b/i, weight: 2, sign: 'Claims you won something you never entered — a prize you did not enter is not a prize.' },
  { re: /\b(free|100% free|no cost) (iphones?|money|crypto|gifts?|prizes?)\b/i, weight: 1, sign: 'A free high-value item with no catch is the catch.' },
  { re: /\b(ceo|cfo|manager|boss|elon musk|mrbeast)\b.*\b(urgent|asap|confidential|don.?t tell)\b/i, weight: 2, sign: 'Impersonates a boss or celebrity and demands secrecy and speed.' },
  { re: /\b(wire transfers?|western union|moneygram)\b/i, weight: 2, sign: 'Asks for a wire transfer — irreversible once sent.' },
  { re: /\b(password|one-time code|2fa code|verification code).{0,40}\b(share|send|give|tell me)\b/i, weight: 3, sign: 'Asks for a password or verification code — no legitimate support agent ever does this.' },
  { re: /\b(click (here|the link)|tap (here|the link)).{0,30}\b(verify|claim|confirm|update)\b/i, weight: 1, sign: 'Pushes you to click a link to verify or claim something.' },
  { re: /\b(your (packages?|deliveries|parcels?) (could not be delivered|is on hold|requires payment))\b/i, weight: 2, sign: 'Fake delivery problem — a common smishing hook.' },
  { re: /\b(tax (refund|owed)|cra|irs).{0,40}\b(pay|refund|arrest|legal action)\b/i, weight: 2, sign: 'Claims to be the tax office demanding payment or threatening arrest — tax agencies do not work this way.' },
  { re: /\b(investments?|guaranteed (returns?|profits?|income)|risk-free)\b/i, weight: 2, sign: 'Guaranteed investment returns do not exist.' },
  // Canadian patterns — the smishing hooks aimed at Canadian phones.
  { re: /\b(interac e-?transfer).{0,60}\b(accept|deposit|claim|receive|pending|expir\w*|suspended|locked)\b/i, weight: 3, sign: 'Claims to be an Interac e-Transfer waiting to be accepted — real e-Transfers arrive through your bank, and a texted link asking you to "accept" one is the classic Canadian smishing hook.' },
  { re: /\b(canada post|canadapost).{0,50}\b(package|parcel|delivery|fee|customs|redeliver|on hold)\b/i, weight: 2, sign: 'Claims to be Canada Post about a package or fee — Canada Post does not text links asking for payment to release a parcel.' },
  { re: /\b(cra|canada revenue agency).{0,60}\b(arrest warrant|sin\b|social insurance|pay (by|via|with) (interac|e-?transfer|gift card|bitcoin|crypto))\b/i, weight: 3, sign: 'Claims to be the Canada Revenue Agency threatening arrest or demanding payment by Interac, gift card or crypto — the CRA never does any of those things.' },
];

function levenshtein(a, b) {
  const m = a.length, n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  let prev = new Array(n + 1);
  let cur = new Array(n + 1);
  for (let j = 0; j <= n; j++) prev[j] = j;
  for (let i = 1; i <= m; i++) {
    cur[0] = i;
    for (let j = 1; j <= n; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    const tmp = prev; prev = cur; cur = tmp;
  }
  return prev[n];
}

function extractUrls(text) {
  const urls = [];
  const re = /(https?:\/\/[^\s"'<>]+|www\.[^\s"'<>]+)/gi;
  let m;
  while ((m = re.exec(text || '')) !== null) urls.push(m[1]);
  return urls;
}

function domainOf(url) {
  try {
    const u = new URL(url.startsWith('http') ? url : 'https://' + url);
    return u.hostname.toLowerCase();
  } catch (e) { return null; }
}

/** Likelihood band from a summed sign weight — shared by text and URL checks. */
function likelihoodFor(score) {
  if (score >= 8) return { likelihood: 'high', summary: 'High likelihood of manipulation — several scam signs are present. Do not click, do not reply, do not send money or codes.' };
  if (score >= 4) return { likelihood: 'medium', summary: 'Medium likelihood of manipulation — some scam signs are present. Slow down and verify through the real channel before acting.' };
  return { likelihood: 'low', summary: 'Low likelihood of manipulation — but a low score does not mean safe. A clever scam can read like normal writing.' };
}

const LIKELIHOOD_NOTE = 'This is a likelihood and the signs behind it — never a fake/real verdict. People correctly identify high-quality deepfakes only 24.5% of the time (Bitdefender, 2026), worse than a coin flip, so a low score is not proof of safety.';

function analyzeUrl(url) {
  const signs = [];
  let weight = 0;
  const domain = domainOf(url);
  if (!domain) {
    const band = likelihoodFor(1);
    return { ok: true, kind: 'url', signs: ['Could not read a domain from this link.'], weight: 1, score: 1, domain: null, likelihood: band.likelihood, level: band.likelihood, summary: band.summary, note: LIKELIHOOD_NOTE };
  }
  // IDN homograph: non-ASCII in the domain.
  if (/[^\x00-\x7F]/.test(domain)) {
    signs.push('The domain contains non-ASCII characters — lookalike letters from another alphabet (a homograph attack).');
    weight += 3;
  }
  // IP address instead of a name.
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(domain) || /^\[[0-9a-f:]+\]$/.test(domain)) {
    signs.push('The link goes to a bare IP address, not a named website — legitimate companies use names.');
    weight += 3;
  }
  // URL shortener.
  if (URL_SHORTENERS.has(domain)) {
    signs.push('This is a shortened link — BamBoost cannot see where it really goes. Expand it before trusting it.');
    weight += 2;
  }
  // Excessive subdomains.
  const labels = domain.split('.');
  if (labels.length > 4) {
    signs.push('The link has an unusually long chain of subdomains (' + domain + ') — a common way to hide the real site.');
    weight += 1;
  }
  // Typosquat vs known brands.
  const base = labels.slice(-2).join('.');
  let best = null, bestDist = 99;
  for (const brand of BRAND_DOMAINS) {
    const d = levenshtein(base, brand);
    if (d < bestDist) { bestDist = d; best = brand; }
  }
  if (best && bestDist > 0 && bestDist <= 2) {
    signs.push('The domain "' + base + '" is ' + bestDist + ' letter' + (bestDist === 1 ? '' : 's') + ' off "' + best + '" — a typosquat domain.');
    weight += 3;
  }
  // Typosquat token inside a hyphenated domain: paypa1-secure.com hides
  // the lookalike "paypa1" (1 letter off "paypal") behind a hyphen.
  if (bestDist > 2) {
    const registrable = labels.slice(-2, -1)[0] || '';
    for (const token of registrable.split('-')) {
      if (token.length < 4) continue;
      let tBest = null, tDist = 99;
      for (const brand of BRAND_DOMAINS) {
        const d = levenshtein(token, brand.split('.')[0]);
        if (d < tDist) { tDist = d; tBest = brand; }
      }
      if (tBest && tDist > 0 && tDist <= 2) {
        signs.push('Part of the domain ("' + token + '") is ' + tDist + ' letter' + (tDist === 1 ? '' : 's') + ' off "' + tBest + '" — a lookalike brand name hidden inside a hyphenated domain.');
        weight += 3;
        break;
      }
    }
  }
  // Brand name buried in a subdomain of an unrelated domain. Short
  // brand bases (td, rbc, bmo — under 4 letters) are skipped: "td"
  // appears inside ordinary words ("hotdeals"), so matching on it
  // would flag honest domains.
  for (const brand of BRAND_DOMAINS) {
    const brandBase = brand.split('.')[0];
    if (brandBase.length < 4) continue;
    if (domain.includes(brandBase) && base !== brand) {
      signs.push('The domain mentions "' + brandBase + '" but is not ' + brand + ' — the real site is "' + base + '".');
      weight += 2;
      break;
    }
  }
  // Full result shape: the "Check link" button renders this directly
  // (renderScam expects ok/likelihood/summary/note), and checkText
  // consumes signs/weight/domain — both stay.
  const band = likelihoodFor(weight);
  return { ok: true, kind: 'url', signs, weight, score: weight, domain, likelihood: band.likelihood, level: band.likelihood, summary: band.summary, note: LIKELIHOOD_NOTE };
}

function checkText(input) {
  const text = (input || '').trim();
  if (!text) return { ok: false, error: 'Paste a link or a message first.' };
  const signs = [];
  let score = 0;

  // Scam patterns in the text.
  for (const p of SCAM_PATTERNS) {
    if (p.re.test(text)) { signs.push(p.sign); score += p.weight; }
  }
  // URLs.
  const urls = extractUrls(text);
  const urlDetails = [];
  for (const u of urls) {
    const a = analyzeUrl(u);
    urlDetails.push({ url: u, domain: a.domain, signs: a.signs });
    signs.push(...a.signs);
    score += a.weight;
  }
  if (!urls.length && /https?:\/\//i.test(text)) {
    signs.push('The message contains a link BamBoost could not parse — treat it as untrusted.');
    score += 1;
  }
  // Display-text vs real-URL mismatch (markdown / HTML links).
  // Only compare when the label is actually a web address: a plain-text
  // label like "PayPal" is not a domain, and treating it as one flagged
  // honest links as disguises (M1). A label counts as a web address
  // when it starts with a scheme/www or looks like a dotted domain.
  const mdLinks = [...text.matchAll(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g)];
  for (const [, label, href] of mdLinks) {
    const trimmed = (label || '').trim();
    const labelIsUrl = /^(https?:\/\/|www\.)/i.test(trimmed)
      || /^([a-z0-9-]+\.)+[a-z]{2,}(:\d+)?(\/\S*)?$/i.test(trimmed);
    if (!labelIsUrl) continue;
    const dLabel = domainOf(label);
    const dHref = domainOf(href);
    if (dLabel && dHref && dLabel !== dHref) {
      signs.push('The link text says "' + label + '" but it actually goes to ' + dHref + ' — the display text is a disguise.');
      score += 3;
    }
  }
  // Public-figure impersonation claim.
  if (/\b(i am|i'm|this is)\s+(elon musk|mrbeast|jeff bezos|bill gates|taylor swift|drake|the (ceo|president|prime minister))\b/i.test(text)) {
    signs.push('The message claims to be a celebrity, executive or official — verify through their real channel, never through this message.');
    score += 2;
  }

  // Likelihood, not a verdict.
  const band = likelihoodFor(score);
  const likelihood = band.likelihood;
  const summary = band.summary;
  return {
    ok: true,
    kind: 'text',
    likelihood,
    level: likelihood,
    score,
    signs,
    urls: urlDetails,
    summary,
    note: LIKELIHOOD_NOTE,
  };
}

/**
 * Merge one cloud URL verdict into a local result. A cloud "malicious"
 * adds a sign and raises the score; a cloud "suspicious" adds less;
 * a cloud "clean" never removes local signs or lowers the score —
 * reputation is one more signal, not an override. Returns the merged
 * { signs, score, likelihood, level, summary } pieces.
 */
function mergeCloud(signs, score, cloud) {
  const out = { signs: [...signs], score };
  if (!cloud || !cloud.ok) return out;
  if (cloud.verdict === 'malicious') {
    out.signs.push('Cloud reputation (' + (cloud.source || 'VirusTotal') + '): ' + (cloud.detail || 'engines flagged this link as malicious.'));
    out.score += 4;
  } else if (cloud.verdict === 'suspicious') {
    out.signs.push('Cloud reputation (' + (cloud.source || 'VirusTotal') + '): ' + (cloud.detail || 'engines flagged this link as suspicious.'));
    out.score += 2;
  } else if (cloud.verdict === 'clean') {
    out.signs.push('Cloud reputation (' + (cloud.source || 'VirusTotal') + '): ' + (cloud.detail || 'no engine flagged this link.') + ' That is a reputation verdict, not proof the link is safe.');
  }
  return out;
}

/**
 * Full single-URL check: local analysis + optional cloud reputation.
 * lookupUrl(url) is an async function returning a cloudrep.checkUrl
 * result (or null); when it is not provided, the result honestly says
 * no URL reputation feed was consulted. Lib stays settings-free — the
 * caller (IPC layer) passes the lookup bound to the configured feed.
 */
async function checkUrlFull(url, lookupUrl) {
  const local = analyzeUrl(url);
  let cloud = null;
  if (typeof lookupUrl === 'function') {
    try { cloud = await lookupUrl(url); } catch (e) { cloud = { ok: false, error: 'URL reputation lookup failed: ' + e.message }; }
  } else {
    cloud = { ok: false, available: false, verdict: 'unknown', reason: 'No URL reputation feed configured — local signs only. Add a VirusTotal API key in Settings to check links against 70+ engines.' };
  }
  const merged = mergeCloud(local.signs, local.score, cloud);
  const band = likelihoodFor(merged.score);
  return { ...local, signs: merged.signs, score: merged.score, likelihood: band.likelihood, level: band.likelihood, summary: band.summary, cloud };
}

/**
 * Full pasted-text check: local signs + optional cloud reputation for
 * every URL found in the text. Same lookupUrl contract as checkUrlFull.
 */
async function checkTextWithReputation(text, lookupUrl) {
  const base = checkText(text);
  if (!base.ok) return base;
  const urls = base.urls || [];
  if (!urls.length || typeof lookupUrl !== 'function') {
    return { ...base, cloud: typeof lookupUrl === 'function' ? null : { available: false, reason: 'No URL reputation feed configured — local signs only. Add a VirusTotal API key in Settings to check links against 70+ engines.' } };
  }
  let signs = [...base.signs];
  let score = base.score;
  const urlDetails = [];
  for (const u of urls) {
    let cloud = null;
    try { cloud = await lookupUrl(u.url); } catch (e) { cloud = { ok: false, error: 'URL reputation lookup failed: ' + e.message }; }
    const merged = mergeCloud([], 0, cloud);
    signs = signs.concat(merged.signs);
    score += merged.score;
    urlDetails.push({ ...u, cloud });
  }
  const band = likelihoodFor(score);
  return { ...base, signs, score, urls: urlDetails, likelihood: band.likelihood, level: band.likelihood, summary: band.summary };
}

/** Audio/video deepfake check — NOT built. Returns the honest limit. */
function checkMedia() {
  return {
    ok: false,
    available: false,
    kind: 'media',
    reason: 'Audio and video deepfake checks are not built yet. There is no shippable on-device model, and this PC has no NPU to run one. Text and link checks work now; audio checks are planned when the on-device model stack matures (revisit 2027).',
  };
}

const http = require('http');
const https = require('https');

// Short-link following: bounded hops + a per-hop timeout, and the
// response body is never downloaded — only the redirect headers are
// read, because the destination URL is all the scorer needs.
const MAX_SHORTLINK_HOPS = 5;
const SHORTLINK_TIMEOUT_MS = 5000;

/** One GET that reads headers only. Resolves { status, location } or { error }. */
function fetchHeadersOnce(url, timeoutMs) {
  return new Promise((resolve) => {
    let u;
    try { u = new URL(url); } catch (e) { resolve({ error: 'Not a readable link: ' + url }); return; }
    const lib = u.protocol === 'https:' ? https : http;
    let settled = false;
    const done = (r) => { if (!settled) { settled = true; resolve(r); } };
    let req;
    try {
      req = lib.get(u, { timeout: timeoutMs, headers: { 'User-Agent': 'BamBoost' } }, (res) => {
        try { res.destroy(); } catch (e) { /* already closed */ }
        done({ status: res.statusCode, location: res.headers.location || null });
      });
    } catch (e) { done({ error: e.message }); return; }
    req.on('timeout', () => { try { req.destroy(); } catch (e) {} done({ error: 'Timed out after ' + (timeoutMs / 1000) + ' seconds waiting for ' + u.hostname + '.' }); });
    req.on('error', (e) => done({ error: e.message }));
  });
}

/**
 * Follow a shortened link to its final destination so the real URL can
 * be scored. MANUAL ONLY — following a link fetches the URL, so this
 * function has NO caller anywhere in the app: nothing invokes it
 * automatically, it is never run on a schedule, and it must only ever
 * be wired to a button the user taps ("follow this link"). It returns
 * the final URL for scoring; it never downloads page content and it
 * never scores anything itself.
 * Returns { ok, original, final, redirected, hops: [{from,to,status}],
 * status? } or { ok:false, error, original, final, hops }.
 */
async function resolveShortLink(url) {
  if (typeof url !== 'string' || !url.trim()) return { ok: false, error: 'Give BamBoost a link to follow.' };
  let current;
  try { current = new URL(url.trim()); } catch (e) { return { ok: false, error: 'That is not a link BamBoost can read.' }; }
  if (current.protocol !== 'http:' && current.protocol !== 'https:') {
    return { ok: false, error: 'Only http:// and https:// links can be followed.' };
  }
  const original = url.trim();
  const hops = [];
  for (let i = 0; i <= MAX_SHORTLINK_HOPS; i++) {
    const res = await fetchHeadersOnce(current.href, SHORTLINK_TIMEOUT_MS);
    if (res.error) return { ok: false, error: res.error, original, final: current.href, hops };
    if (res.status >= 300 && res.status < 400 && res.location) {
      let next;
      try { next = new URL(res.location, current); } catch (e) {
        return { ok: false, error: 'The link redirected to an address BamBoost could not read: ' + res.location, original, final: current.href, hops };
      }
      if (next.protocol !== 'http:' && next.protocol !== 'https:') {
        return { ok: false, error: 'The link redirected to a non-web address (' + next.protocol + ') — BamBoost stopped there instead of following it.', original, final: current.href, hops };
      }
      hops.push({ from: current.href, to: next.href, status: res.status });
      current = next;
      continue;
    }
    return { ok: true, original, final: current.href, redirected: hops.length > 0, hops, status: res.status };
  }
  return { ok: false, error: 'The link redirected more than ' + MAX_SHORTLINK_HOPS + ' times — BamBoost stopped following it.', original, final: current.href, hops };
}

module.exports = { checkText, checkTextWithReputation, checkUrlFull, checkMedia, analyzeUrl, extractUrls, resolveShortLink, SCAM_PATTERNS, BRAND_DOMAINS };
