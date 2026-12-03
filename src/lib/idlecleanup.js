'use strict';
/**
 * idlecleanup.js — Idle cleanup prompts.
 *
 * Suggests a cleanup ONLY when two real things are true at the same
 * moment: the user has been away (real idle time from Windows, not a
 * guess) AND the disk is genuinely low (a real free-space read). The
 * suggestion is just that — a suggestion. Cleanup itself is never run
 * unprompted; the user opens the Cleanup page and confirms, exactly
 * like the existing cleanup:delete flow.
 *
 *   idle but disk fine  -> nothing happens.
 *   disk low but active -> nothing interrupts the user.
 *   idle + disk low + something worth cleaning -> one suggestion,
 *     then silence for 24 hours (cooldown) so it never nags.
 *
 * The idle gate reuses idle.scanAllowed() — idle 5+ minutes, nothing
 * fullscreen in front, not on battery — so this never fires while
 * someone is working, watching, or unplugged. The disk read reuses
 * telemetry.getDisks() (real si.fsSize numbers, cached 60 s). The
 * reclaimable total reuses cleanup.scan() (real sizes, nothing
 * deleted to measure them).
 *
 * Settings-free by design: the toggle check lives at the IPC /
 * scheduler layer (main.js), not here. Every function takes explicit
 * arguments (or injectable deps) so it is testable without Windows.
 */

const idle = require('./idle');
const telemetry = require('./telemetry');
const cleanup = require('./cleanup');
const storage = require('./storage');

// Reuse the idle module's own threshold: 5 minutes without input.
const IDLE_THRESHOLD_MS = idle.IDLE_THRESHOLD_MS;
/** The disk counts as low when EITHER is true (both numbers are shown in the prompt). */
const DISK_LOW_FREE_BYTES = 10 * 1024 * 1024 * 1024; // under 10 GB free
const DISK_LOW_FREE_PCT = 10;                        // under 10% free
/** Below this, a cleanup is not worth interrupting anyone for. */
const RECLAIMABLE_MIN_BYTES = 100 * 1024 * 1024; // 100 MB
/** One suggestion per day at most, even if the disk stays low. */
const PROMPT_COOLDOWN_MS = 24 * 60 * 60 * 1000;
/** How often the scheduler may evaluate at all while idle (throttle). */
const CHECK_THROTTLE_MS = 30 * 60 * 1000;
/** A fill-up further out than this is not prompt-worthy — the idle prompt is for a disk that is actually running out, not one that might in a year. */
const FORECAST_MAX_DAYS = 180;

function fmtBytes(bytes) {
  const b = Number(bytes) || 0;
  if (b < 1024) return b + ' B';
  if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1024 * 1024 * 1024) return (b / 1024 / 1024).toFixed(1) + ' MB';
  return (b / 1024 / 1024 / 1024).toFixed(2) + ' GB';
}

/**
 * The primary disk, mirroring telemetry.getOverview(): the Windows
 * drive (C:), else /, else the largest filesystem. Null when no
 * filesystem list was read at all.
 */
function primaryDisk(filesystems) {
  const list = Array.isArray(filesystems) ? filesystems : [];
  if (!list.length) return null;
  return list.find((d) => d.mount === 'C:' || d.mount === 'C:\\')
    || list.find((d) => d.mount === '/')
    || list.reduce((a, b) => ((b.size || 0) > (a.size || 0) ? b : a));
}

/**
 * Is this disk low? A disk whose size/free could not be read is
 * UNKNOWN, never "low" and never "fine" — the caller reports that
 * instead of prompting on invented numbers.
 */
function diskLow(disk) {
  if (!disk || typeof disk.available !== 'number' || typeof disk.size !== 'number' || disk.size <= 0) {
    return { low: false, unknown: true, freeBytes: null, freePct: null, reason: 'Disk free space could not be read.' };
  }
  const freeBytes = disk.available;
  const freePct = (disk.available / disk.size) * 100;
  const low = freeBytes < DISK_LOW_FREE_BYTES || freePct < DISK_LOW_FREE_PCT;
  return {
    low,
    unknown: false,
    freeBytes,
    freePct,
    reason: low
      ? `Only ${fmtBytes(freeBytes)} free (${freePct.toFixed(1)}% of ${fmtBytes(disk.size)}).`
      : `${fmtBytes(freeBytes)} free (${freePct.toFixed(1)}%).`,
  };
}

/** True when the scheduler may evaluate again (30-min throttle). */
function dueForCheck(lastCheckAt, nowMs) {
  if (!lastCheckAt) return true;
  const last = new Date(lastCheckAt).getTime();
  if (Number.isNaN(last)) return true;
  return (nowMs || Date.now()) - last >= CHECK_THROTTLE_MS;
}

/**
 * Dashboard low-disk badge state. Pure — same real free-space
 * numbers as the prompt (primaryDisk + diskLow), non-interruptive:
 * this only RETURNS the state, it never prompts, toasts, or nags.
 * The coordinator wires it to a badge on the dashboard; the badge
 * shows only when the disk is genuinely low (same <10 GB / <10%
 * lines as the prompt), with the real numbers for the label.
 * Returns { show, drive, freeBytes, freePct, reason }.
 * An unreadable disk returns show: false + the reason — a badge must
 * never appear on invented numbers.
 */
function lowDiskBadge(filesystems) {
  const disk = primaryDisk(filesystems);
  const dl = diskLow(disk);
  const drive = disk ? (disk.mount || disk.fs || null) : null;
  if (dl.unknown) return { show: false, drive, freeBytes: null, freePct: null, reason: dl.reason };
  if (!dl.low) return { show: false, drive, freeBytes: dl.freeBytes, freePct: dl.freePct, reason: dl.reason };
  return {
    show: true,
    drive,
    freeBytes: dl.freeBytes,
    freePct: dl.freePct,
    reason: `Low disk space on ${drive || 'the main drive'}: ${fmtBytes(dl.freeBytes)} free (${dl.freePct.toFixed(1)}%).`,
  };
}

/**
 * One-line disk forecast for the idle prompt ("at this rate you'll
 * be out of space in ~3 weeks"). Pure.
 * `diskHistory` is store.data.diskHistory — the daily disk-free
 * records telemetry already keeps ({ date, freeGB, totalGB }).
 * The maths is storage.forecast() (least-squares over the history,
 * the one source of truth — not duplicated here), with this prompt's
 * own honesty gates on top. A line is returned ONLY when the trend
 * is real:
 *   - the forecast is ready (storage.forecast needs >= 7 days of
 *     history — stricter than the ">= 2 points" minimum, on purpose:
 *     a week of real measurements beats two points that could be
 *     noise);
 *   - it projects a fill-up (daysLeft is a number — a stable or
 *     growing free space has no fill-up date);
 *   - the fill-up is within a sane horizon (1..FORECAST_MAX_DAYS):
 *     further out than that is not prompt-worthy;
 *   - the free space genuinely declined over the window (last < first)
 *     — a negative least-squares slope alone can be noise, so the
 *     net decline is required as well.
 * Otherwise returns null — no forecast line at all. Never forecasts
 * from one point, a flat trend, or a noisy one.
 */
function forecastLine(diskHistory) {
  const history = Array.isArray(diskHistory) ? diskHistory : [];
  let fc = null;
  try { fc = storage.forecast(history); } catch (e) { fc = null; }
  if (!fc || !fc.ready || typeof fc.daysLeft !== 'number') return null;
  if (fc.daysLeft < 1 || fc.daysLeft > FORECAST_MAX_DAYS) return null;
  const first = history[0] && typeof history[0].freeGB === 'number' ? history[0].freeGB : null;
  const last = history[history.length - 1] && typeof history[history.length - 1].freeGB === 'number' ? history[history.length - 1].freeGB : null;
  if (first == null || last == null || !(last < first)) return null;
  const days = fc.daysLeft;
  let when;
  if (days < 14) when = `about ${days} day${days === 1 ? '' : 's'}`;
  else if (days < 60) { const w = Math.max(1, Math.round(days / 7)); when = `about ${w} week${w === 1 ? '' : 's'}`; }
  else { const m = Math.max(1, Math.round(days / 30)); when = `about ${m} month${m === 1 ? '' : 's'}`; }
  return `At this rate you'll be out of space in ${when}.`;
}

/**
 * The decision. Pure — every input is explicit.
 * input: {
 *   gate: { ok, reasons[] } — idle.scanAllowed() verdict (idle 5+ min,
 *     nothing fullscreen, not on battery). When the gate says no, the
 *     reasons ARE the answer; no disk read is even attempted.
 *   idleMs: number|null — real idle time when the caller measured it;
 *     null means "idle, exact time not measured" (the gate already
 *     proved 5+ minutes). Never invented.
 *   fullscreen: boolean — defence in depth; the gate already blocks it.
 *   filesystems: telemetry.getDisks().filesystems (or []).
 *   cleanupItems: cleanup.scan() output (or []).
 *   lastPromptAt: ISO string|null — last time a suggestion was shown.
 *   nowMs: number — now, for the cooldown (injectable for tests).
 *   diskHistory: store.data.diskHistory (or []) — daily disk-free
 *     records for the forecast line; without it there is simply no
 *     forecast line, never a guessed one.
 * }
 * Returns { prompt, reason, drive, freeBytes, freePct, reclaimableBytes,
 *   items, checkedAt, forecast } — everything the caller needs to surface the
 * suggestion, or the honest reason nothing was suggested. `forecast` is
 * the forecastLine() string, or null when the trend is not real enough
 * to project (see forecastLine).
 */
function evaluate(input) {
  const inp = input || {};
  const nowMs = inp.nowMs || Date.now();
  const checkedAt = new Date(nowMs).toISOString();
  const no = (reason, extra) => ({ prompt: false, reason, drive: null, freeBytes: null, freePct: null, reclaimableBytes: 0, items: [], checkedAt, forecast: null, ...(extra || {}) });

  const gate = inp.gate || { ok: false, reasons: ['Idle state could not be checked.'] };
  if (!gate.ok) {
    return no('Not a good moment to suggest anything: ' + (gate.reasons || ['idle state unknown']).join(' '));
  }
  if (inp.fullscreen) return no('A fullscreen app or game is in the foreground — no interruption.');
  if (typeof inp.idleMs === 'number' && inp.idleMs < IDLE_THRESHOLD_MS) {
    return no(`Last input ${Math.round(inp.idleMs / 1000)}s ago — need 5 minutes idle before suggesting anything.`);
  }

  const disk = primaryDisk(inp.filesystems);
  const dl = diskLow(disk);
  const drive = disk ? (disk.mount || disk.fs || null) : null;
  if (dl.unknown) return no('Disk free space could not be read — no suggestion without real numbers.', { drive });
  if (!dl.low) {
    return no(`Disk is fine — ${dl.reason} Nothing to suggest.`, { drive, freeBytes: dl.freeBytes, freePct: dl.freePct });
  }

  const items = Array.isArray(inp.cleanupItems) ? inp.cleanupItems : [];
  const reclaimableBytes = items.reduce((a, i) => a + (Number(i.bytes) || 0), 0);
  const worthCleaning = items
    .filter((i) => (Number(i.bytes) || 0) > 0)
    .sort((a, b) => (Number(b.bytes) || 0) - (Number(a.bytes) || 0))
    .map((i) => ({ id: i.id, name: i.name, bytes: i.bytes }));
  if (reclaimableBytes < RECLAIMABLE_MIN_BYTES) {
    return no(`Disk is low (${dl.reason}) but cleanup would only free about ${fmtBytes(reclaimableBytes)} — not worth interrupting you.`, { drive, freeBytes: dl.freeBytes, freePct: dl.freePct, reclaimableBytes });
  }

  if (inp.lastPromptAt) {
    const last = new Date(inp.lastPromptAt).getTime();
    if (!Number.isNaN(last) && nowMs - last < PROMPT_COOLDOWN_MS) {
      return no('Already suggested a cleanup in the last 24 hours — staying quiet until tomorrow.', { drive, freeBytes: dl.freeBytes, freePct: dl.freePct, reclaimableBytes });
    }
  }

  const idleText = typeof inp.idleMs === 'number'
    ? `idle for ${Math.round(inp.idleMs / 60000)} minutes`
    : 'idle for 5+ minutes';
  // Disk forecast — only when the trend is real (see forecastLine):
  // a flat, noisy, or too-short history gives no line at all.
  const forecast = forecastLine(inp.diskHistory || []);
  return {
    prompt: true,
    reason: `Disk is low on ${drive || 'the main drive'} — ${dl.reason} You have been ${idleText}, and cleanup can free about ${fmtBytes(reclaimableBytes)}. Nothing will be deleted without your say-so.` + (forecast ? ' ' + forecast : ''),
    drive,
    freeBytes: dl.freeBytes,
    freePct: dl.freePct,
    reclaimableBytes,
    items: worthCleaning,
    checkedAt,
    forecast,
  };
}

/**
 * Run one evaluation against the real reads. `deps` is injectable for
 * tests; the defaults are the real modules. `deps.diskHistory` is the
 * store's daily disk-free records (store.data.diskHistory) for the
 * forecast line — the coordinator passes it; without it there is
 * simply no forecast line. Never throws for a failed read — a failed
 * read is a decision not to prompt, with the reason.
 * The caller (main.js) does the toggle gate, stores lastCheckAt /
 * lastPromptAt, and surfaces the suggestion (timeline event + toast).
 */
async function checkNow(deps) {
  const d = deps || {};
  const scanAllowed = d.scanAllowed || idle.scanAllowed;
  const getDisks = d.getDisks || telemetry.getDisks;
  const cleanupScan = d.cleanupScan || cleanup.scan;
  const nowMs = d.nowMs || Date.now();
  let gate;
  try {
    gate = await scanAllowed();
  } catch (e) {
    gate = { ok: false, reasons: ['Idle state could not be checked: ' + e.message] };
  }
  if (!gate.ok) {
    return evaluate({ gate, nowMs });
  }
  let filesystems = [];
  try {
    const disks = await getDisks();
    filesystems = (disks && disks.filesystems) || [];
  } catch (e) { filesystems = []; }
  let items = [];
  try { items = cleanupScan() || []; } catch (e) { items = []; }
  return evaluate({ gate, filesystems, cleanupItems: items, lastPromptAt: d.lastPromptAt || null, diskHistory: d.diskHistory || [], nowMs });
}

module.exports = { evaluate, checkNow, dueForCheck, primaryDisk, diskLow, lowDiskBadge, forecastLine, IDLE_THRESHOLD_MS, DISK_LOW_FREE_BYTES, DISK_LOW_FREE_PCT, RECLAIMABLE_MIN_BYTES, PROMPT_COOLDOWN_MS, CHECK_THROTTLE_MS, FORECAST_MAX_DAYS };
