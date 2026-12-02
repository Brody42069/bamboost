'use strict';
/**
 * sleepmode.js — Sleep Mode for background apps.
 *
 * A persistent sleep list: pick any background app, BamBoost suspends it
 * until you open it again, then wakes it on demand. Shows RAM/CPU
 * paused per app (measured from the process list at suspend time).
 * Suspending does NOT free memory — the paused amount is reported as
 * "paused (still held)", never as freed. The only freed number is a
 * measured before/after change in available memory (usually 0).
 *
 * Reuses Gaming Boost's suspend machinery (gaming.suspendOne / resumeOne).
 * Never touches protected system processes, browsers, games or launchers —
 * the same NEVER_TOUCH rules as Boost Mode apply. Sleeping apps stay asleep
 * until the user clicks Wake or removes them from the list; BamBoost says
 * exactly that instead of pretending it can read the user's mind.
 */

const si = require('systeminformation');
const { timedSi } = require('./telemetry');
const { isProtected } = require('./process-info');
const gaming = require('./gaming');

const NEVER_SLEEP = /^(steam|discord|chrome|firefox|msedge|opera|brave|epicgameslauncher|battle\.net|origin|ubisoft|valorant|valorant-win64-shipping|fortnite|fortniteclient-win64-shipping|minecraft|bamboost|electron|explorer|dwm|searchindexer|onedrive)\.exe$/i;

function candidates(processList) {
  const out = [];
  for (const p of processList || []) {
    if (!p.pid || p.pid <= 4) continue;
    if (isProtected(p.name)) continue;
    if (NEVER_SLEEP.test(p.name || '')) continue;
    if ((p.memRss || 0) < 50 * 1024 * 1024) continue; // under 50 MB is not worth sleeping
    out.push({
      pid: p.pid, name: p.name, memMB: Math.round((p.memRss || 0) / 1024 / 1024),
      cpu: Math.round((p.cpu || 0) * 10) / 10,
    });
  }
  return out.sort((a, b) => b.memMB - a.memMB).slice(0, 30);
}

function list(store) {
  return store.data.sleepList || [];
}

/** Suspend a process by exe name (all its instances). Returns a real report. */
async function sleep(store, exe, processList) {
  const name = (exe || '').toLowerCase();
  if (!name) return { ok: false, error: 'No app given.' };
  if (NEVER_SLEEP.test(name)) return { ok: false, error: `${exe} can never be slept — it is a browser, game, launcher or system app.` };
  if (isProtected(name)) return { ok: false, error: `${exe} is a protected system process and can never be slept.` };
  const targets = (processList || []).filter((p) => (p.name || '').toLowerCase() === name);
  if (!targets.length) return { ok: false, error: `${exe} is not running right now — add it and BamBoost will sleep it the next time it appears.` };
  // I19: measure available memory before/after — the only honest
  // "freed" number. Suspended RSS is reported as suspendedMB (still held).
  const memBefore = await timedSi(si.mem()).catch(() => null);
  let suspendedMB = 0;
  let slept = 0;
  const pids = [];
  for (const t of targets) {
    const res = await gaming.suspendOne(t.pid);
    const ok = res === true || (res && res.ok);
    if (ok) {
      slept += 1;
      suspendedMB += Math.round((t.memRss || 0) / 1024 / 1024);
      pids.push(t.pid);
    }
  }
  if (!slept) return { ok: false, error: `Could not suspend ${exe} — it may need admin rights, or it exited.` };
  const memAfter = await timedSi(si.mem()).catch(() => null);
  const beforeAvailMB = memBefore ? Math.round(memBefore.available / 1024 / 1024) : null;
  const afterAvailMB = memAfter ? Math.round(memAfter.available / 1024 / 1024) : null;
  const freedMB = beforeAvailMB != null && afterAvailMB != null ? Math.max(0, afterAvailMB - beforeAvailMB) : null;
  // I26: record ALL suspended PIDs, not just the first — wake/remove
  // must resume every copy, or the others stay frozen forever.
  const entry = {
    exe: name, name: targets[0].name, state: 'sleeping',
    pid: pids[0], pids, suspendedMB, freedMB,
    addedAt: new Date().toISOString(),
  };
  const listNow = store.data.sleepList || [];
  const existing = listNow.findIndex((s) => s.exe === name);
  if (existing >= 0) listNow[existing] = entry; else listNow.push(entry);
  store.data.sleepList = listNow;
  store.save();
  return { ok: true, slept, suspendedMB, freedMB, entry };
}

/** Resume every suspended pid for an entry. Returns { resumed, failed }. */
async function resumeAll(entry) {
  // Legacy entries (saved before this fix) carry only `pid`.
  const pids = (entry.pids && entry.pids.length ? entry.pids : (entry.pid != null ? [entry.pid] : []));
  let resumed = 0;
  const failed = [];
  for (const pid of pids) {
    const res = await gaming.resumeOne(pid);
    const ok = res === true || (res && res.ok);
    if (ok) resumed += 1;
    else failed.push(pid);
  }
  return { resumed, failed, attempted: pids.length };
}

/** Wake a sleeping app (resume ALL of its suspended processes). */
async function wake(store, exe) {
  const name = (exe || '').toLowerCase();
  const entry = (store.data.sleepList || []).find((s) => s.exe === name);
  if (!entry) return { ok: false, error: `${exe} is not on the sleep list.` };
  const { resumed, failed, attempted } = await resumeAll(entry);
  if (resumed === 0 && attempted > 0) {
    // Every process is gone (or unresumable) — the app already exited
    // while asleep. Remove it and say so.
    store.data.sleepList = (store.data.sleepList || []).filter((s) => s.exe !== name);
    store.save();
    return { ok: true, note: `${exe} had already exited while asleep — removed from the sleep list.` };
  }
  entry.state = 'awake';
  entry.suspendedMB = 0;
  entry.freedMB = 0;
  entry.pids = [];
  entry.pid = null;
  store.save();
  return {
    ok: true, entry, resumed,
    ...(failed.length ? { note: `${failed.length} copy(ies) of ${exe} could not be woken (they may have exited) — ${resumed} woke up.` } : {}),
  };
}

async function remove(store, exe) {
  const name = (exe || '').toLowerCase();
  const entry = (store.data.sleepList || []).find((s) => s.exe === name);
  const wasSleeping = !!(entry && entry.state === 'sleeping');
  // I26: removing a sleeping app must WAKE it first — deleting the
  // entry alone used to leave the app suspended forever, with no way
  // back from the UI.
  let resumed = 0;
  let note = null;
  if (wasSleeping) {
    const r = await resumeAll(entry);
    resumed = r.resumed;
    if (r.resumed === 0 && r.attempted > 0) note = `${exe} had already exited while asleep, so there was nothing to wake.`;
    else if (r.failed.length) note = `${r.failed.length} copy(ies) of ${exe} could not be woken (they may have exited) — ${r.resumed} woke up.`;
  }
  store.data.sleepList = (store.data.sleepList || []).filter((s) => s.exe !== name);
  store.save();
  return { ok: true, wasSleeping, resumed, ...(note ? { note } : {}) };
}

/** Watcher tick: re-sleep listed apps that came back (new pid, awake). */
async function tick(store, processList) {
  const actions = [];
  for (const entry of store.data.sleepList || []) {
    if (entry.state !== 'sleeping') continue;
    if (!entry.pids) entry.pids = entry.pid != null ? [entry.pid] : [];
    const running = (processList || []).filter((p) => (p.name || '').toLowerCase() === entry.exe);
    // A fresh instance appeared (different pid) — sleep it again, and
    // I26: ADD its pid to the entry, so wake/remove resume it too.
    const fresh = running.filter((p) => !entry.pids.includes(p.pid));
    for (const f of fresh) {
      const res = await gaming.suspendOne(f.pid);
      const ok = res === true || (res && res.ok);
      if (ok) {
        entry.pids.push(f.pid);
        entry.suspendedMB = (entry.suspendedMB || 0) + Math.round((f.memRss || 0) / 1024 / 1024);
        actions.push({ exe: entry.exe, pid: f.pid, action: 're-slept' });
      }
    }
    // If every recorded pid is gone, the app exited — keep the entry
    // (it will be slept again next time it launches) and clear the
    // stale pids.
    if (running.length === 0 && entry.pids.length) { entry.pids = []; entry.pid = null; entry.suspendedMB = 0; store.save(); }
    else if (actions.length) { entry.pid = entry.pids[0]; store.save(); }
  }
  return actions;
}

module.exports = { candidates, list, sleep, wake, remove, tick };
