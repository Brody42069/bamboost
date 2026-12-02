'use strict';
/**
 * profiledoctor-scheduled.js — Browser Profile Doctor, scheduled side.
 *
 * The on-demand check lives in profiledoctor.js (profileSummary(),
 * clearCache()). This module is the WEEKLY side behind the Control
 * Centre toggle: it runs the same real sizing, turns it into an honest
 * weekly verdict, and returns a record the main process stores with a
 * timestamp (store.data.profileDoctorLastCheck).
 *
 * What "bloat" and "corruption" mean here — stated, not guessed:
 *   - Bloat: one profile folder over 1 GB, or its cache folders alone
 *     over 500 MB. Both lines are named constants below.
 *   - Damage: a Chromium profile with no `Preferences` file, or a
 *     Firefox profile with no `prefs.js`. A profile without its
 *     settings file is damaged or incomplete — or BamBoost could not
 *     read it, and the flag says that instead of claiming damage.
 *
 * Never changes a browser profile on its own — check only, report
 * only. Clearing a cache is still the on-demand, user-confirmed
 * profiledoctor.clearCache() path. A check that finds nothing says
 * it found nothing; a check that cannot read the profiles says so
 * (available: false + reason), never a fabricated "all clear".
 *
 * Settings-free by design: the toggle check lives at the IPC /
 * scheduler layer (main.js), not here. Every function takes explicit
 * arguments so it is testable without Windows or a store.
 */

const fs = require('fs');
const path = require('path');
const profiledoctor = require('./profiledoctor');

/** A single profile folder over this size counts as bloat. */
const BLOAT_PROFILE_BYTES = 1 * 1024 * 1024 * 1024;
/** Cache folders alone over this size count as bloat. */
const BLOAT_CACHE_BYTES = 500 * 1024 * 1024;

function fmtBytes(bytes) {
  const b = Number(bytes) || 0;
  if (b < 1024) return b + ' B';
  if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1024 * 1024 * 1024) return (b / 1024 / 1024).toFixed(1) + ' MB';
  return (b / 1024 / 1024 / 1024).toFixed(2) + ' GB';
}

/**
 * Evidence-based damage flags for one sub-profile directory.
 * Returns [] when the expected settings file is present and (for
 * Chromium) parses as valid settings data.
 * A missing settings file is flagged as "may be damaged or
 * incomplete (or BamBoost could not read it)" — never as certain
 * damage, because an unreadable file is not proof of a broken one.
 * A Chromium Preferences file that is present but does not parse as
 * JSON is evidence of corruption — unless the browser was running
 * during the check, in which case it may have been mid-write and the
 * flag says to re-check with the browser closed instead.
 */
function profileFlags(profileDir, browser, browserRunning) {
  const flags = [];
  const expected = browser === 'Firefox' ? 'prefs.js' : 'Preferences';
  let present = false;
  try { present = fs.statSync(path.join(profileDir, expected)).isFile(); } catch (e) { present = false; }
  if (!present) {
    flags.push(`The ${expected} file was not found in this profile — it may be damaged or incomplete, or BamBoost could not read it. Clearing the cache will not fix a damaged profile; a reset with a backup first is the last resort.`);
    return flags;
  }
  if (browser !== 'Firefox') {
    try {
      JSON.parse(fs.readFileSync(path.join(profileDir, expected), 'utf8'));
    } catch (e) {
      if (browserRunning) {
        flags.push('The Preferences file could not be read as valid settings data — the browser was running during the check and may have been writing it. Check again with the browser closed before treating this as damage.');
      } else {
        flags.push('The Preferences file is present but is not valid settings data — this profile may be corrupted. A reset with a backup first is the last resort; clearing the cache will not fix it.');
      }
    }
  }
  return flags;
}

/**
 * Turn a profiledoctor.profileSummary() result into the weekly record.
 * `summary` is the array from profileSummary(), or null/undefined when
 * the read itself failed. `running` is the optional result of
 * profiledoctor.runningBrowsers() ({ running: [], unknown }) — when a
 * browser was running during the check, sizes can shift while it runs,
 * and the record says so.
 * Pure: no I/O except the profileFlags file-existence reads above.
 */
function buildWeeklyReport(summary, running) {
  const at = new Date().toISOString();
  if (!Array.isArray(summary)) {
    return { at, available: false, reason: 'Could not read browser profile sizes.', browsers: [], bloatFound: false, issueCount: 0, issues: [], summary: '' };
  }
  const issues = [];
  let bloatFound = false;
  const runningNames = (running && Array.isArray(running.running)) ? running.running : [];
  const runningUnknown = !!(running && running.unknown);
  const browsers = summary.map((p) => {
    const profiles = (p.profiles || []).map((sp) => {
      const cacheBytes = (sp.cacheParts || []).reduce((a, c) => a + (c.bytes || 0), 0);
      const flags = profileFlags(path.join(p.root, sp.name), p.browser, runningNames.includes(p.browser));
      if (sp.bytes >= BLOAT_PROFILE_BYTES) {
        bloatFound = true;
        flags.push(`This profile is ${fmtBytes(sp.bytes)} — over the 1 GB bloat line. Clearing its cache is the first step (keeps logins, history and bookmarks).`);
      } else if (cacheBytes >= BLOAT_CACHE_BYTES) {
        bloatFound = true;
        flags.push(`Cache alone is ${fmtBytes(cacheBytes)} — over the 500 MB line. Clearing the cache is the first step.`);
      }
      for (const f of flags) issues.push({ browser: p.browser, profile: sp.name, flag: f });
      return { name: sp.name, bytes: sp.bytes, partial: !!sp.partial, cacheBytes, cacheParts: sp.cacheParts || [], flags };
    });
    return {
      browser: p.browser,
      root: p.root,
      totalBytes: p.totalBytes,
      totalFiles: p.totalFiles,
      totalPartial: !!p.totalPartial,
      profiles,
    };
  });

  let summaryText;
  if (!browsers.length) {
    summaryText = 'No browser profiles found on this PC — nothing to check.';
  } else {
    const parts = browsers.map((b) => `${b.browser} ${fmtBytes(b.totalBytes)}`);
    summaryText = `Checked ${browsers.length} browser profile${browsers.length === 1 ? '' : 's'}: ${parts.join(', ')}. `;
    if (!issues.length) {
      const largest = browsers.flatMap((b) => b.profiles.map((sp) => ({ browser: b.browser, name: sp.name, bytes: sp.bytes })))
        .sort((a, b) => b.bytes - a.bytes)[0];
      summaryText += 'No bloat or damage found.' + (largest ? ` Largest profile: ${largest.browser} ${largest.name} (${fmtBytes(largest.bytes)}).` : '');
    } else {
      const bloatCount = issues.filter((i) => /bloat line/.test(i.flag)).length;
      const damageCount = issues.length - bloatCount;
      summaryText += `${issues.length} issue${issues.length === 1 ? '' : 's'}: `
        + [bloatCount ? `${bloatCount} bloat` : null, damageCount ? `${damageCount} possible damage` : null].filter(Boolean).join(', ') + '.';
    }
  }
  if (runningNames.length) summaryText += ` ${runningNames.join(', ')} ${runningNames.length === 1 ? 'was' : 'were'} running during the check — sizes can shift while a browser runs.`;
  else if (runningUnknown) summaryText += ' Whether a browser was running could not be checked.';

  return {
    at,
    available: true,
    browsers,
    bloatFound,
    issueCount: issues.length,
    issues,
    running: runningNames,
    runningUnknown,
    summary: summaryText,
  };
}

/**
 * Run one weekly check. `deps` is injectable for tests; the real calls
 * are the defaults. Returns the record buildWeeklyReport() builds.
 * Never throws for a failed read — a failed read is a record with
 * available: false, so the stored result never pretends a check ran.
 */
async function runWeeklyCheck(deps) {
  const d = deps || {};
  const summaryFn = d.profileSummary || profiledoctor.profileSummary;
  const runningFn = d.runningBrowsers || profiledoctor.runningBrowsers;
  let summary = null;
  let running = null;
  try { summary = summaryFn(); } catch (e) { summary = null; }
  try { running = runningFn(); } catch (e) { running = null; }
  return buildWeeklyReport(summary, running);
}

module.exports = { runWeeklyCheck, buildWeeklyReport, profileFlags, BLOAT_PROFILE_BYTES, BLOAT_CACHE_BYTES };
