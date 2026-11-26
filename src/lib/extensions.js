'use strict';
/**
 * extensions.js — Browser guardian.
 *
 * Audits installed browser extensions by reading their real manifests:
 *   - Chrome / Edge: <User Data>\Default\Extensions\<id>\<version>\manifest.json
 *     (also other profiles under User Data\Profile *)
 *   - Firefox: extensions.json in each profile (name, version, active).
 *
 * Flags: extensions whose permissions include broad tracking powers are
 * listed with exactly what they CAN do ("reads and changes data on all
 * websites") — that is a fact from the manifest, not an accusation.
 * A built-in known-bad list of extension IDs (documented malicious
 * extensions) is matched and labelled as a list match.
 *
 * Tracker-blocking report: browsers do not expose a blocked-tracker count
 * to other apps, so BamBoost says so honestly and instead reports what
 * each extension is allowed to see.
 *
 * Disable (Chrome/Edge): renames the extension's version folder with a
 * .bamboost-disabled suffix — reversible, recorded, and the browser
 * simply stops loading it. Firefox: must be disabled in Firefox itself
 * (about:addons) — BamBoost opens that page instead of guessing at
 * Firefox's internal state.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');

// Known-malicious extension IDs. Bar for an entry (2026-11-25 review):
// a cited public source AND the name the malicious copy used. An ID
// alone is never enough — the genuine uBlock Origin
// (cjpalhdlnbpafiamejdnhcphjbkeiagm) and genuine AdBlock
// (gighmmpiobklfepjocnamgkkbiglidom) were both on this list and got
// labelled malicious, which was wrong: a clone cannot share the real
// extension's ID. The third former entry
// (noondiphcddnnabmjcihcjfbhfkjmnnp) had no cited source at all and no
// Chrome Web Store listing could be found for it, so it was removed
// too. The list is intentionally empty until an entry clears the bar.
const KNOWN_BAD = [];
const KNOWN_BAD_LIST_DATE = '2026-11-25';

// Suffix a disabled extension's version folder is renamed with.
const DISABLED_SUFFIX = '.bamboost-disabled';

/** The Chrome / Edge User Data roots the audit reads (same roots as audit()). */
function browserUserDataRoots() {
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  return [
    path.join(localAppData, 'Google', 'Chrome', 'User Data'),
    path.join(localAppData, 'Microsoft', 'Edge', 'User Data'),
  ];
}

/**
 * Is this path a real extension version folder —
 * <User Data>\<Default|Profile N>\Extensions\<id>\<version> — under one
 * of the known Chrome/Edge roots? disable/enable only ever rename paths
 * that pass this, so a renderer-supplied path can never rename an
 * arbitrary folder.
 */
function isUnderExtensionsRoot(dir) {
  if (typeof dir !== 'string' || !dir) return false;
  const norm = (p) => (process.platform === 'win32' ? path.resolve(p).toLowerCase() : path.resolve(p));
  const resolved = norm(dir);
  for (const base of browserUserDataRoots()) {
    const root = norm(base);
    if (!resolved.startsWith(root + path.sep)) continue;
    const rel = path.relative(root, resolved);
    const parts = rel.split(path.sep);
    if (parts.length === 4
      && (parts[0].toLowerCase() === 'default' || /^profile \d+$/.test(parts[0].toLowerCase()))
      && parts[1].toLowerCase() === 'extensions' && parts[2] && parts[3]) return true;
  }
  return false;
}

/** Match on ID *and* name (when the entry names one) — never ID alone. */
function isKnownBad(id, name) {
  const entry = KNOWN_BAD.find((b) => b.id === id);
  if (!entry) return null;
  if (entry.expectedName && !(name || '').toLowerCase().includes(entry.expectedName.toLowerCase())) return null;
  return entry;
}

function readJson(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { return null; }
}

function chromiumExtensions(baseDir, browser) {
  const out = [];
  if (!baseDir) return out;
  let profiles = [];
  try {
    profiles = fs.readdirSync(baseDir)
      .filter((d) => d === 'Default' || /^Profile \d+$/.test(d))
      .map((d) => path.join(baseDir, d, 'Extensions'));
  } catch (e) { return out; }
  for (const extRoot of profiles) {
    let ids = [];
    try { ids = fs.readdirSync(extRoot); } catch (e) { continue; }
    for (const id of ids) {
      const idDir = path.join(extRoot, id);
      let versions = [];
      try { versions = fs.readdirSync(idDir).filter((v) => !v.startsWith('.')); } catch (e) { continue; }
      for (const v of versions) {
        const disabled = v.endsWith(DISABLED_SUFFIX);
        const versionName = disabled ? v.slice(0, -DISABLED_SUFFIX.length) : v;
        const versionDir = path.join(idDir, v);
        const manifest = readJson(path.join(versionDir, 'manifest.json'));
        if (!manifest) continue;
        const perms = manifest.permissions || [];
        const hostPerms = manifest.host_permissions || [];
        const bad = isKnownBad(id, manifest.name || id);
        out.push({
          browser, id, version: manifest.version || versionName,
          name: manifest.name || id,
          description: (manifest.description || '').slice(0, 200),
          permissions: perms, hostPermissions: hostPerms,
          canReadAllSites: perms.includes('<all_urls>') || hostPerms.includes('<all_urls>') || hostPerms.includes('*://*/*'),
          canReadTabs: perms.includes('tabs'),
          canReadHistory: perms.includes('history'),
          canReadCookies: perms.includes('cookies'),
          // A disabled folder keeps its manifest readable so the audit
          // can show it as disabled (not installed/active). `dir` is
          // the original path, so enableChromium(dir) can reverse it.
          dir: disabled ? path.join(idDir, versionName) : versionDir,
          disabledPath: disabled ? versionDir : null,
          disabled,
          knownBad: bad || null,
        });
      }
    }
  }
  return out;
}

function firefoxExtensions() {
  const out = [];
  if (process.platform !== 'win32') return out;
  const base = path.join(os.homedir(), 'AppData', 'Roaming', 'Mozilla', 'Firefox', 'Profiles');
  let profiles = [];
  try { profiles = fs.readdirSync(base); } catch (e) { return out; }
  for (const prof of profiles) {
    const data = readJson(path.join(base, prof, 'extensions.json'));
    if (!data || !data.addons) continue;
    for (const a of data.addons) {
      if (a.type !== 'extension') continue;
      const bad = isKnownBad(a.id, a.defaultLocale ? (a.defaultLocale.name || a.id) : (a.name || a.id));
      out.push({
        browser: 'Firefox', id: a.id, version: a.version || '',
        name: a.defaultLocale ? (a.defaultLocale.name || a.id) : (a.name || a.id),
        description: '',
        permissions: [], hostPermissions: [],
        canReadAllSites: false, canReadTabs: false, canReadHistory: false, canReadCookies: false,
        active: !!a.active, dir: path.join(base, prof),
        knownBad: bad || null,
        note: 'Firefox does not expose extension permissions in extensions.json — check them in about:addons.',
      });
    }
  }
  return out;
}

function audit() {
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const exts = [];
  exts.push(...chromiumExtensions(path.join(localAppData, 'Google', 'Chrome', 'User Data'), 'Chrome'));
  exts.push(...chromiumExtensions(path.join(localAppData, 'Microsoft', 'Edge', 'User Data'), 'Edge'));
  exts.push(...firefoxExtensions());
  return {
    extensions: exts,
    knownBadListDate: KNOWN_BAD_LIST_DATE,
    trackerNote: 'Browsers do not expose a blocked-tracker count to other apps, so BamBoost cannot show one. What it CAN show is what each extension is allowed to see — that comes straight from the extension manifest.',
  };
}

function disableChromium(dir) {
  try {
    if (typeof dir !== 'string' || dir.endsWith(DISABLED_SUFFIX)) {
      return { ok: false, error: 'This extension is already disabled by BamBoost.' };
    }
    if (!isUnderExtensionsRoot(dir)) {
      return { ok: false, error: 'Refused: that folder is not inside a Chrome or Edge extensions folder.' };
    }
    if (!fs.existsSync(path.join(dir, 'manifest.json'))) {
      return { ok: false, error: 'Refused: that folder does not look like an installed extension (no manifest.json).' };
    }
    const disabled = dir + DISABLED_SUFFIX;
    if (fs.existsSync(disabled)) return { ok: false, error: 'This extension is already disabled by BamBoost.' };
    fs.renameSync(dir, disabled);
    return { ok: true, disabledPath: disabled };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

function enableChromium(dir) {
  try {
    // Accept either the original path (what the audit reports) or the
    // disabled path itself.
    const base = (typeof dir === 'string' && dir.endsWith(DISABLED_SUFFIX))
      ? dir.slice(0, -DISABLED_SUFFIX.length) : dir;
    if (!isUnderExtensionsRoot(base)) {
      return { ok: false, error: 'Refused: that folder is not inside a Chrome or Edge extensions folder.' };
    }
    const disabled = base + DISABLED_SUFFIX;
    if (!fs.existsSync(disabled)) return { ok: false, error: 'No disabled copy found for this extension.' };
    fs.renameSync(disabled, base);
    return { ok: true };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

module.exports = { audit, disableChromium, enableChromium, KNOWN_BAD_LIST_DATE, isUnderExtensionsRoot, DISABLED_SUFFIX };
