'use strict';
/**
 * profiledoctor-scheduled.js — Browser Profile Doctor, scheduled side.
 *
 * The on-demand check lives in profiledoctor.js (profileSummary(),
 * clearCache()). This module is the WEEKLY side behind the Control
 * Centre toggle: it runs the same real sizing, turns it into an honest
 * weekly verdict, and returns a record the main process stores with a
 * timestamp (store.data.profileDoctorLastCheck). The record also
 * carries a size trend (`trend`, from profileTrend()): the per-profile
 * change vs the previous weekly record, kept in
 * store.data.profileDoctorHistory (appendWeeklyRecord(), capped at
 * 26 weeks). No trend without >= 2 records — it says "not enough
 * history yet" instead of comparing a week against nothing.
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
/** Weekly records kept for the size trend — half a year of Mondays. */
const TREND_HISTORY_MAX = 26;
/** Growth worth naming in the weekly summary line. Smaller growth is still in the per-profile deltas, just not shouted about. */
const TREND_MIN_GROWTH_BYTES = 100 * 1024 * 1024;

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
 * A Firefox prefs.js is checked the same way, with the evidence from
 * profiledoctor.checkPrefsJs(): an empty file, a file with no valid
 * user_pref( lines, or a file whose last line ends mid-preference
 * (truncated write) is flagged as possible corruption — with the
 * same "browser was running" caveat. Malformed lines on their own
 * are never flagged: a file with valid lines plus a stray odd line
 * is a healthy file with a quirk, not a damaged profile.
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
  if (browser === 'Firefox') {
    const prefs = profiledoctor.checkPrefsJs(path.join(profileDir, expected));
    if (!prefs.ok) {
      if (prefs.exists) {
        flags.push(`The prefs.js file could not be read (${prefs.error || 'unknown error'}) — BamBoost cannot tell whether this profile is damaged. Check again with the browser closed.`);
      }
      return flags;
    }
    const runningNote = browserRunning
      ? ' The browser was running during the check and may have been writing it — check again with the browser closed before treating this as damage.'
      : '';
    const lastResort = ' A reset with a backup first is the last resort; clearing the cache will not fix it.';
    if (prefs.empty) {
      flags.push('The prefs.js file is empty (0 bytes) — a healthy profile always has preference lines in it. This profile may be corrupted.' + runningNote + lastResort);
    } else if (prefs.truncated) {
      flags.push('The prefs.js file looks truncated — its last line ends in the middle of a preference instead of a complete user_pref(...) line, so the write was cut off. This profile may be corrupted.' + runningNote + lastResort);
    } else if (prefs.validPrefLines === 0) {
      flags.push(`The prefs.js file has no valid user_pref( lines in it (${prefs.totalLines} line${prefs.totalLines === 1 ? '' : 's'} read) — a healthy profile is nothing but preference lines. This profile may be corrupted.` + runningNote + lastResort);
    }
    return flags;
  }
  try {
    JSON.parse(fs.readFileSync(path.join(profileDir, expected), 'utf8'));
  } catch (e) {
    if (browserRunning) {
      flags.push('The Preferences file could not be read as valid settings data — the browser was running during the check and may have been writing it. Check again with the browser closed before treating this as damage.');
    } else {
      flags.push('The Preferences file is present but is not valid settings data — this profile may be corrupted. A reset with a backup first is the last resort; clearing the cache will not fix it.');
    }
  }
  return flags;
}

/**
 * Compare the latest two weekly records and report the per-profile
 * size change. Pure.
 * `history` is an array of weekly records (buildWeeklyReport()
 * outputs, oldest first) — the caller keeps it in the store and
 * appends with appendWeeklyRecord(). The newest record is the one
 * being filed; the previous one is what it is compared against.
 * Returns { available, comparedAt, previousAt, deltas, largestGrowth }.
 * deltas: [{ browser, profile, previousBytes, bytes, deltaBytes,
 *   deltaText }] — one entry per profile that appeared in BOTH
 * checks, matched by browser + profile name. A profile that only
 * appears in one check (new, renamed, or shrunk below the 10 MB
 * reporting line) has nothing to compare against and is left out,
 * not invented.
 * No trend without >= 2 records — the result says "not enough
 * history yet" instead of comparing a week against nothing.
 * largestGrowth is the biggest grown profile (or null when nothing
 * grew); the summary line only names it when it grew by at least
 * TREND_MIN_GROWTH_BYTES — smaller growth stays in the deltas.
 */
function profileTrend(history) {
  const noTrend = (reason, comparedAt, previousAt) => ({ available: false, reason, comparedAt: comparedAt || null, previousAt: previousAt || null, deltas: [], largestGrowth: null });
  const records = (Array.isArray(history) ? history : []).filter((r) => r && r.available && Array.isArray(r.browsers));
  if (records.length < 2) {
    return noTrend('Not enough history yet — the trend needs two weekly checks.', null, null);
  }
  const prev = records[records.length - 2];
  const latest = records[records.length - 1];
  const prevMap = new Map();
  for (const b of prev.browsers) {
    for (const p of (b.profiles || [])) prevMap.set(b.browser + '\n' + p.name, { browser: b.browser, name: p.name, bytes: p.bytes || 0 });
  }
  const deltas = [];
  for (const b of latest.browsers) {
    for (const p of (b.profiles || [])) {
      const old = prevMap.get(b.browser + '\n' + p.name);
      if (!old) continue;
      const bytes = p.bytes || 0;
      const deltaBytes = bytes - old.bytes;
      deltas.push({
        browser: b.browser, profile: p.name,
        previousBytes: old.bytes, bytes, deltaBytes,
        deltaText: deltaBytes === 0 ? 'no change' : (deltaBytes > 0 ? '+' : '-') + fmtBytes(Math.abs(deltaBytes)),
      });
    }
  }
  if (!deltas.length) {
    return noTrend('No profile appeared in both weekly checks, so there is nothing to compare yet.', latest.at || null, prev.at || null);
  }
  const grown = deltas.filter((d) => d.deltaBytes > 0).sort((a, b) => b.deltaBytes - a.deltaBytes);
  return { available: true, comparedAt: latest.at || null, previousAt: prev.at || null, deltas, largestGrowth: grown.length ? grown[0] : null };
}

/**
 * File one weekly record into the trend history. Pure — returns the
 * new array, never mutates the input. A failed check (available:
 * false) is NOT history: filing it would compare a real week
 * against a week that never ran. Capped at TREND_HISTORY_MAX.
 */
function appendWeeklyRecord(history, record) {
  const list = Array.isArray(history) ? history.slice() : [];
  if (!record || !record.available) return list;
  list.push(record);
  return list.slice(-TREND_HISTORY_MAX);
}

/**
 * Turn a profiledoctor.profileSummary() result into the weekly record.
 * `summary` is the array from profileSummary(), or null/undefined when
 * the read itself failed. `running` is the optional result of
 * profiledoctor.runningBrowsers() ({ running: [], unknown }) — when a
 * browser was running during the check, sizes can shift while it runs,
 * and the record says so. `previousHistory` is the optional array of
 * earlier weekly records (oldest first) for the size trend — the new
 * record is compared against the latest one in it, and the result
 * rides on the record as `trend` (see profileTrend()).
 * Pure: no I/O except the profileFlags file-existence reads above.
 */
function buildWeeklyReport(summary, running, previousHistory) {
  const at = new Date().toISOString();
  if (!Array.isArray(summary)) {
    return { at, available: false, reason: 'Could not read browser profile sizes.', browsers: [], bloatFound: false, issueCount: 0, issues: [], summary: '', trend: { available: false, reason: 'The check could not read the profiles, so there is no trend to compare.', comparedAt: null, previousAt: null, deltas: [], largestGrowth: null } };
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

  const record = {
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
  // Size trend vs the previous weekly record ("Chrome grew 400 MB
  // since last week"). No trend without >= 2 records — profileTrend
  // says "not enough history yet" instead of inventing one. The
  // summary only names the growth when it is worth mentioning
  // (>= TREND_MIN_GROWTH_BYTES); every delta is in trend.deltas.
  const trend = profileTrend([...(Array.isArray(previousHistory) ? previousHistory : []), record]);
  record.trend = trend;
  if (trend.available && trend.largestGrowth && trend.largestGrowth.deltaBytes >= TREND_MIN_GROWTH_BYTES) {
    const g = trend.largestGrowth;
    record.summary += ` ${g.browser} "${g.profile}" grew ${fmtBytes(g.deltaBytes)} since last week.`;
  }
  return record;
}

/**
 * Run one weekly check. `deps` is injectable for tests; the real calls
 * are the defaults. `deps.history` is the optional array of earlier
 * weekly records for the size trend. Returns the record
 * buildWeeklyReport() builds.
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
  return buildWeeklyReport(summary, running, d.history || []);
}

module.exports = { runWeeklyCheck, buildWeeklyReport, profileFlags, profileTrend, appendWeeklyRecord, BLOAT_PROFILE_BYTES, BLOAT_CACHE_BYTES, TREND_HISTORY_MAX, TREND_MIN_GROWTH_BYTES };
