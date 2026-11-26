'use strict';
/**
 * storage.js — Deeper storage help.
 *
 * Extends honest disk cleanup with the big, scary items:
 *   1. hiberfil.sys / pagefile.sys advisor — these files can be
 *      gigabytes. Shows their real sizes. Offers to disable
 *      hibernation (`powercfg /hibernate off`, frees hiberfil.sys)
 *      with the tradeoff explained plainly (no more hibernation,
 *      sleep still works). Pagefile resizing is offered only as
 *      guidance — BamBoost does not resize it silently.
 *   2. OneDrive "Free up space" — makes cloud-backed files cloud-only
 *      (attrib +U, the "unpin" attribute) so they stop taking space
 *      on C:. Shows bytes freed afterwards. Only touches files that
 *      are already in OneDrive.
 *   3. Storage forecast — at the current fill rate, how many days
 *      until C: is full? Computed from the real recorded disk-free
 *      history (least-squares slope), labelled as a projection, and
 *      honest when there isn't enough history yet.
 */

const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 120000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

function fileSizeMB(p) {
  try { return Math.round(fs.statSync(p).size / 1024 / 1024); } catch (e) { return null; }
}

function systemFiles() {
  if (process.platform !== 'win32') return { available: false, reason: 'hiberfil.sys / pagefile.sys are Windows files.' };
  const sysRoot = process.env.SystemDrive || 'C:';
  // I22: path.join('C:', 'hiberfil.sys') is 'C:hiberfil.sys' (a
  // drive-relative path with no backslash), so statSync always failed
  // and both files read as "not present". The drive letter needs its
  // trailing backslash: 'C:\hiberfil.sys'.
  const sysRootDir = sysRoot.endsWith('\\') ? sysRoot : sysRoot + '\\';
  const hiber = fileSizeMB(path.join(sysRootDir, 'hiberfil.sys'));
  const page = fileSizeMB(path.join(sysRootDir, 'pagefile.sys'));
  return {
    available: true,
    hiberfilMB: hiber, pagefileMB: page,
    hibernateNote: hiber != null && hiber > 0
      ? `hiberfil.sys is ${hiber.toLocaleString()} MB — it holds a copy of your RAM for hibernation. Disabling hibernation frees all of it, but you lose hibernation (sleep still works). Only worth it if you never hibernate.`
      : 'hiberfil.sys is not present — hibernation is already off.',
    pagefileNote: page != null
      ? `pagefile.sys is ${page.toLocaleString()} MB. Windows manages this itself; shrinking it by hand can cause out-of-memory crashes on an 8 GB machine. BamBoost shows the size and leaves the setting alone unless you ask.`
      : 'pagefile.sys not found at the usual location.',
  };
}

async function setHibernation(enable) {
  if (process.platform !== 'win32') return { ok: false, error: 'Hibernation control is a Windows feature.' };
  const { err, stderr } = await execFileP('powercfg', ['/hibernate', enable ? 'on' : 'off']);
  if (err) return { ok: false, error: 'Could not change hibernation: ' + (stderr || '').slice(-200) + ' (BamBoost may need administrator rights.)' };
  return { ok: true, enabled: enable };
}

/** Free space (bytes) on the drive holding `p`, or null if unreadable. */
function driveFreeBytes(p) {
  try {
    const s = fs.statfsSync(p);
    return s.bavail * s.bsize;
  } catch (e) { return null; }
}

/** Make OneDrive files in a folder cloud-only (unpin). Returns bytes freed. */
async function freeUpSpace(folder) {
  if (process.platform !== 'win32') return { ok: false, error: 'OneDrive Files On-Demand is a Windows feature.' };
  // I41: freed space is measured from the DRIVE's free space before
  // vs after, not from adding up logical file sizes. A OneDrive
  // placeholder still reports its full logical size after unpinning,
  // so the old dirSize delta read ~0 even when gigabytes were freed.
  const freeBefore = driveFreeBytes(folder);
  const counted = countFiles(folder);
  // attrib +U marks files unpinned (cloud-only). /S = recursive.
  const { err, stderr } = await execFileP('attrib', ['+U', '/S', path.join(folder, '*')], 300000);
  if (err) return { ok: false, error: 'Free-up-space failed: ' + (stderr || '').slice(-300) };
  const freeAfter = driveFreeBytes(folder);
  const freedBytes = freeBefore != null && freeAfter != null ? Math.max(0, freeAfter - freeBefore) : null;
  return {
    ok: true,
    freedBytes,
    freeBeforeBytes: freeBefore, freeAfterBytes: freeAfter,
    // Back-compat aliases (same free-space numbers, not logical sizes).
    beforeBytes: freeBefore, afterBytes: freeAfter,
    measuredBy: 'drive-free-space',
    filesCounted: counted.files,
    // I41: the file walk stops at 20,000 files — say so instead of
    // silently undercounting. (The freed-bytes figure is unaffected:
    // it comes from drive free space, not the walk.)
    countTruncated: counted.truncated,
    ...(counted.truncated ? { note: `File count stopped at ${counted.files.toLocaleString()} files (walk cap) — the count is a lower bound, but the freed-bytes figure is measured from drive free space and is unaffected.` } : {}),
  };
}

function countFiles(dir) {
  let files = 0, truncated = false;
  const stack = [dir];
  while (stack.length) {
    if (files >= 20000) { truncated = true; break; }
    const cur = stack.pop();
    let entries;
    try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
      if (files >= 20000) { truncated = true; break; }
      const full = path.join(cur, e.name);
      try {
        if (e.isDirectory()) stack.push(full);
        else if (e.isFile()) files += 1;
      } catch (err) {}
    }
    // If the cap was hit while folders were still queued, the count
    // is partial — that is exactly what `truncated` reports.
    if (truncated) break;
  }
  return { files, truncated };
}

function dirSize(dir) {
  let bytes = 0;
  const stack = [dir];
  let count = 0;
  let truncated = false;
  while (stack.length && count < 20000) {
    const cur = stack.pop();
    let entries;
    try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
      const full = path.join(cur, e.name);
      try {
        if (e.isDirectory()) stack.push(full);
        else if (e.isFile()) { bytes += fs.statSync(full).size; count += 1; }
      } catch (err) {}
    }
  }
  // I41: the old walk silently stopped at 20,000 files. Callers that
  // still use dirSize now get the flag so they can say so.
  if (count >= 20000 && stack.length) truncated = true;
  return { bytes, files: count, truncated };
}

/** Least-squares forecast: days until the drive is full. */
function forecast(history) {
  // history: [{ date, freeGB, totalGB }] — at least 7 entries over 7+ days.
  if (!history || history.length < 7) {
    return { ready: false, reason: `Only ${history ? history.length : 0} day(s) of disk history recorded. The forecast needs at least a week before it can project — it will not guess on day one.` };
  }
  const first = new Date(history[0].date).getTime();
  const xs = history.map((h) => (new Date(h.date).getTime() - first) / 86400000);
  const ys = history.map((h) => h.freeGB);
  const n = xs.length;
  const meanX = xs.reduce((a, b) => a + b, 0) / n;
  const meanY = ys.reduce((a, b) => a + b, 0) / n;
  let num = 0, den = 0;
  for (let i = 0; i < n; i++) { num += (xs[i] - meanX) * (ys[i] - meanY); den += (xs[i] - meanX) ** 2; }
  if (den === 0) return { ready: false, reason: 'Not enough spread in the recorded dates to project.' };
  const slope = num / den; // GB per day (negative = filling up)
  const lastFree = ys[ys.length - 1];
  if (slope >= 0) {
    return { ready: true, daysLeft: null, slopeGBPerDay: Math.round(slope * 100) / 100, verdict: `Your free space is stable or growing (${slope >= 0 ? '+' : ''}${slope.toFixed(2)} GB/day). No fill-up date to project.` };
  }
  const daysLeft = Math.round(lastFree / -slope);
  return {
    ready: true, daysLeft, slopeGBPerDay: Math.round(slope * 100) / 100,
    verdict: `At the current fill rate (${(-slope).toFixed(2)} GB/day), C: runs out in about ${daysLeft} day(s). This is a projection from ${n} days of real history — it changes if your habits change.`,
  };
}

module.exports = { systemFiles, setHibernation, freeUpSpace, forecast, driveFreeBytes, countFiles };
