'use strict';
/**
 * smarthibernation.js — Smart Hibernation (Control Centre:
 * smartHibernation).
 *
 * Learns when you stop for the night and hibernates to save battery.
 *
 * Honest version:
 *   - LEARNING: every minute the app is running, it notes when the PC
 *     first sits idle 30+ minutes with the idle starting in the night
 *     window (18:00–05:59). One entry per night, kept in
 *     store.data.idleNightHours as { date, idleStartHour } — the slot
 *     the store already reserved for this. The usual hour is the
 *     circular mean from hibernate.learnNightHour (needs >= 3 nights;
 *     spread-out hours mean "no usual hour"). Until then the feature
 *     says "still learning" and does NOTHING — it never invents a
 *     bedtime.
 *   - FIRING: all of these must agree — learned hour + now within an
 *     hour before to two hours after it + idle 45+ minutes + on
 *     battery + no game in the foreground + no fullscreen app + no
 *     render/encode/stream process running + hibernation actually
 *     available (powercfg) with enough free disk. Anything that
 *     disagrees is reported as the reason it did not fire.
 *   - SAFETY: hibernation writes RAM to disk and restores it, so
 *     unsaved work is NOT lost by hibernating (unlike a shutdown) —
 *     but a game, a render, or a recording must never be interrupted,
 *     so those block it outright. It fires at most once per night.
 *
 * This module is settings-free and takes explicit args: the toggle
 * check (settings.smartHibernation === false) lives at the scheduled
 * hook in main.js. It never shells out itself — hibernation itself is
 * hibernate.hibernateNow() (`shutdown /h`, a real Windows call), and
 * the idle/battery/game facts are passed in by the caller.
 */

const { learnNightHour } = require('./hibernate');

const NIGHT_IDLE_MS = 30 * 60 * 1000; // idle this long = "stopped for the night"
const HIBERNATE_IDLE_MS = 45 * 60 * 1000; // idle this long before hibernating
const NIGHT_START_HOUR = 18; // a night stop starts 18:00–05:59
const NIGHT_END_HOUR = 6;
const HISTORY_MAX = 14; // keep the last two weeks of nights

/** Processes that mean real work is in progress — never hibernate under them. */
const RENDER_EXES = [
  'ffmpeg.exe', // encoding / transcoding
  'blender.exe', // 3D render
  'handbrake.exe', 'handbrakecli.exe', // video encode
  'resolve.exe', // DaVinci Resolve render
  'afterfx.exe', // After Effects render
  'adobe premiere pro.exe', // Premiere render/export
  'obs64.exe', // OBS Studio — may be recording or streaming
  'vegas pro.exe', // Vegas render
];

function fmtDate(d) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

/**
 * Which night does an idle-start belong to? Idle starting after
 * midnight (00:00–05:59) is still "last night", so it is filed under
 * the previous calendar date — otherwise one night would record twice.
 */
function nightDateFor(idleStart) {
  const d = new Date(idleStart);
  if (d.getHours() < NIGHT_END_HOUR) d.setDate(d.getDate() - 1);
  return fmtDate(d);
}

/**
 * Record one night stop. Call with the current idleMs every minute;
 * it only records once per night, only when the idle began in the
 * night window, and only once the idle has lasted 30 minutes.
 * Returns { recorded, entry? , reason? }.
 */
function recordNightStop(store, idleMs, now) {
  const at = now instanceof Date ? now : new Date(now);
  if (typeof idleMs !== 'number' || idleMs < NIGHT_IDLE_MS) {
    return { recorded: false, reason: `Idle ${Math.round((idleMs || 0) / 1000)}s — a night stop needs 30 minutes idle.` };
  }
  const idleStart = new Date(at.getTime() - idleMs);
  const hour = idleStart.getHours();
  if (!(hour >= NIGHT_START_HOUR || hour < NIGHT_END_HOUR)) {
    return { recorded: false, reason: `Idle began at ${String(hour).padStart(2, '0')}:00 — outside the night window (18:00–06:00).` };
  }
  const history = store.data.idleNightHours || [];
  const date = nightDateFor(idleStart);
  if (history.some((h) => h.date === date)) {
    return { recorded: false, reason: `Already recorded a stop for the night of ${date}.` };
  }
  const entry = { date, idleStartHour: hour };
  history.push(entry);
  history.sort((a, b) => (a.date < b.date ? -1 : 1));
  store.data.idleNightHours = history.slice(-HISTORY_MAX);
  store.save();
  return { recorded: true, entry };
}

/** Learning state: how many nights, the usual hour (null = not learned yet). */
function status(store) {
  const history = store.data.idleNightHours || [];
  const nightHour = learnNightHour(history);
  return {
    state: nightHour == null ? 'learning' : 'learned',
    samples: history.length,
    samplesNeeded: 3,
    nightHour,
    history: history.slice(),
    lastFired: store.data.lastSmartHibernate || null,
  };
}

/** Names of render/encode/stream processes currently running, if any. */
function checkRenders(processList) {
  const found = [];
  for (const p of processList || []) {
    const name = (p.name || '').toLowerCase();
    if (RENDER_EXES.includes(name)) found.push(p.name);
  }
  return [...new Set(found)];
}

function firedToday(store, now) {
  const last = store.data.lastSmartHibernate;
  if (!last || !last.at) return false;
  const at = now instanceof Date ? now : new Date(now);
  return fmtDate(new Date(last.at)) === fmtDate(at);
}

function markFired(store, nightHour, now) {
  const at = now instanceof Date ? now : new Date(now);
  store.data.lastSmartHibernate = { at: at.toISOString(), nightHour };
  store.save();
}

/**
 * The fire decision. Pure: every fact is an explicit input, so the
 * reason it did NOT fire is always a real measured fact.
 *
 * input: {
 *   nightHour, now (Date), idleMs,
 *   battery: { hasBattery, isCharging, acConnected, unknown, percent },
 *   gameRunning (bool), fullscreen (bool), renderNames: [exe, ...],
 *   hibernate: { supported, reason, spaceOk },  // from hibernate.availability()
 *   alreadyFiredToday (bool),
 * }
 * Returns { fire, blockedBy: [reasons] }.
 */
function evaluate(input) {
  const blockedBy = [];
  const now = input.now instanceof Date ? input.now : new Date(input.now);

  if (input.nightHour == null) {
    blockedBy.push('Still learning your nightly stop time — no usual hour yet.');
  } else {
    // Within 1 hour before to 2 hours after the learned hour (circular).
    const hour = now.getHours();
    const diff = ((hour - input.nightHour) % 24 + 24) % 24;
    const inWindow = diff <= 2 || diff === 23;
    if (!inWindow) {
      blockedBy.push(`It is ${String(hour).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')} — your usual stop time is about ${String(input.nightHour).padStart(2, '0')}:00.`);
    }
  }

  if (typeof input.idleMs !== 'number') {
    blockedBy.push('Idle time could not be read.');
  } else if (input.idleMs < HIBERNATE_IDLE_MS) {
    blockedBy.push(`Last input ${Math.round(input.idleMs / 60000)} minute(s) ago — need 45 minutes idle.`);
  }

  const batt = input.battery || {};
  if (batt.unknown) {
    blockedBy.push('Battery state could not be read — hibernation waits until it can be checked.');
  } else if (!batt.hasBattery) {
    blockedBy.push('This PC has no battery, so hibernating saves nothing.');
  } else if (batt.isCharging || batt.acConnected) {
    blockedBy.push('Plugged in — no battery to save.');
  }

  if (input.gameRunning) blockedBy.push('A game is running.');
  if (input.fullscreen) blockedBy.push('A fullscreen app is in the foreground.');
  if (input.renderNames && input.renderNames.length) {
    blockedBy.push(`Work in progress: ${input.renderNames.join(', ')} running — hibernation waited so it is not interrupted.`);
  }

  const hib = input.hibernate || {};
  if (hib.supported === false) {
    blockedBy.push(hib.reason || 'Hibernation is not available on this PC.');
  }
  if (hib.spaceOk === false) {
    blockedBy.push(hib.reason || 'Not enough free disk space for hibernation.');
  }

  if (input.alreadyFiredToday) blockedBy.push('Already hibernated once tonight.');

  return { fire: blockedBy.length === 0, blockedBy };
}

module.exports = {
  recordNightStop, status, checkRenders, evaluate, firedToday, markFired,
  nightDateFor, NIGHT_IDLE_MS, HIBERNATE_IDLE_MS, RENDER_EXES,
};
