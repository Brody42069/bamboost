'use strict';
/**
 * privacy.js — Privacy dashboard.
 *
 * Reads Windows privacy consent (mic / camera / location) from the
 * registry CapabilityAccessManager ConsentStore — the same store Windows
 * Settings reads. Global on/off + per-app allow/deny where Windows keeps
 * it. Turning access off writes the same registry value Windows itself
 * writes, only after the user confirms.
 *
 * "Known to phone home" is a small built-in list of apps widely documented
 * as collecting heavy telemetry. A match is labelled exactly that — a
 * known-list match, never a guess about what the app is doing right now.
 */

const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 15000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

const CAPABILITIES = ['microphone', 'webcam', 'location'];

const KNOWN_TELEMETRY_APPS = [
  { match: 'google chrome', note: 'Chrome sends usage statistics and crash reports to Google when those options are on (Settings → Privacy and security). Turn "Send usage statistics" off in Chrome to stop it.' },
  { match: 'microsoft edge', note: 'Edge sends diagnostic data to Microsoft when diagnostic data is on (Settings → Privacy, search, and services).' },
  { match: 'spotify', note: 'Spotify collects listening and usage data for recommendations and ads (see its privacy policy). It can be limited in-app under Privacy settings.' },
  { match: 'discord', note: 'Discord collects usage data and, if enabled, voice/video diagnostics. Voice data is not used for ads.' },
  { match: 'tiktok', note: 'TikTok collects extensive device and usage data. Its in-app settings offer limited opt-outs.' },
  { match: 'zoom', note: 'Zoom collects meeting metadata and, if enabled, diagnostic data. It does not sell personal data.' },
  { match: 'slack', note: 'Slack collects workspace usage data for its service. Admins control retention.' },
  { match: 'adobe creative cloud', note: 'Adobe collects usage data for product improvement; it can be limited in Creative Cloud preferences.' },
];

function telemetryNoteFor(appName) {
  const lower = (appName || '').toLowerCase();
  return KNOWN_TELEMETRY_APPS.find((t) => lower.includes(t.match)) || null;
}

/**
 * Parse `reg query <ConsentStore key> /s` output. Exported so the
 * parse can be unit-tested without Windows. Returns { global, apps }.
 *
 * M46: the old code worked out a regex match and never used it
 * (dead code), and the per-app parsing relied on fragile
 * name-matching — a subkey with more than one value listed the app
 * twice. Now the parse is by key path: the app is the first path
 * segment under the capability key, and each app is recorded once
 * (first Value wins).
 */
function parseConsentOutput(stdout, capability) {
  let global = null;
  const appsByName = new Map();
  let currentApp = null;
  for (const rawLine of (stdout || '').split('\n')) {
    const line = rawLine.trim();
    if (line.startsWith('HKEY_')) {
      const segments = line.split('\\');
      const capIdx = segments.findIndex((s) => s.toLowerCase() === capability.toLowerCase());
      const appSeg = capIdx >= 0 ? segments[capIdx + 1] : undefined;
      currentApp = appSeg ? appSeg : null;
      continue;
    }
    const valMatch = line.match(/^Value\s+REG_SZ\s+(.+)$/i);
    if (!valMatch) continue;
    if (currentApp === null) global = valMatch[1].trim();
    else if (!appsByName.has(currentApp)) appsByName.set(currentApp, valMatch[1].trim());
  }
  return { global, apps: [...appsByName.entries()].map(([name, value]) => ({ name, value })) };
}

async function readConsent(capability) {
  // Same allowlist as setConsent: a crafted name with "..\" in it must
  // never reach the registry path, even for a read.
  if (!CAPABILITIES.includes(capability)) {
    return { available: false, reason: `Unknown capability "${String(capability).slice(0, 50)}" — only ${CAPABILITIES.join(', ')} are allowed.` };
  }
  if (process.platform !== 'win32') return { available: false, reason: 'Privacy consent settings are a Windows feature.' };
  const base = `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\${capability}`;
  const { err, stdout } = await execFileP('reg', ['query', base, '/s']);
  if (err) return { available: false, reason: `Could not read ${capability} consent settings.` };
  const { global, apps } = parseConsentOutput(stdout, capability);
  return { available: true, capability, global, apps };
}

async function setConsent(capability, value) {
  // value: 'Allow' or 'Deny' — the exact values Windows writes.
  // The capability must be one of the known names in CAPABILITIES
  // (line ~20). A crafted name with "..\" segments could otherwise
  // write a Value to an arbitrary subkey under the ConsentStore tree.
  if (!CAPABILITIES.includes(capability)) {
    return { ok: false, error: `Unknown capability "${String(capability).slice(0, 50)}" — only ${CAPABILITIES.join(', ')} are allowed.` };
  }
  if (process.platform !== 'win32') return { ok: false, error: 'Privacy consent settings are a Windows feature.' };
  if (value !== 'Allow' && value !== 'Deny') return { ok: false, error: 'Value must be Allow or Deny.' };
  const base = `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\${capability}`;
  const { err, stderr } = await execFileP('reg', ['add', base, '/v', 'Value', '/t', 'REG_SZ', '/d', value, '/f']);
  if (err) return { ok: false, error: (stderr || 'Failed to change the setting.').trim() };
  return { ok: true };
}

async function allConsent() {
  const out = {};
  for (const cap of CAPABILITIES) out[cap] = await readConsent(cap);
  return out;
}

module.exports = { allConsent, readConsent, setConsent, telemetryNoteFor, parseConsentOutput, CAPABILITIES };
