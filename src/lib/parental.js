'use strict';
/**
 * parental.js — Parental controls for Family Shield (next wave).
 *
 * Content filtering, screen-time limits and app blocking for kids,
 * per child profile. Off by default — a parent sets it up per child.
 *
 * What BamBoost CAN do (built here):
 *  - Screen-time budgets: a daily minute budget per child, tracked by
 *    sampling the foreground app every minute while the child's
 *    watched apps are in front. When the budget is used, BamBoost
 *    warns — and, only if the parent enabled it, closes the watched
 *    apps (never protected system processes, never the parent's apps).
 *  - Allowed hours: a window (e.g. 07:00–20:00) outside which the
 *    child's apps are warned about and, if auto-close is on, closed.
 *  - App blocking: a per-child list of executables that are ended on
 *    sight during the child's active hours (reuses the same safe-end
 *    path as the disallowed-process list).
 *
 * What BamBoost CANNOT do (honest limits, in the UI):
 *  - Web content filtering needs a DNS filter or a browser extension
 *    — BamBoost has neither. The UI gives the two real options with
 *    steps: Windows Family Safety (Microsoft account, web filtering
 *    built in) and OpenDNS FamilyShield (change the router DNS to
 *    208.67.222.123 / 208.67.220.123). BamBoost does not pretend its
 *    app blocking is web filtering.
 *  - Time tracking is sampled once a minute from the foreground app,
 *    so it is approximate (±1 minute per sample) — the UI says so.
 *    It cannot see what happens when BamBoost is not running.
 *  - A child who can open Task Manager can end BamBoost. Real
 *    enforcement needs a Windows standard (non-admin) account for the
 *    child — the UI says that plainly.
 */

const procInfo = require('./process-info');

/** Today's date in LOCAL time (YYYY-MM-DD). The old version used
 * toISOString() (UTC), so in Vancouver (UTC-7) a child's budget reset
 * at 5pm local instead of midnight and minutes were booked to the
 * wrong day around the boundary. */
function todayStr(d) {
  const t = d || new Date();
  const m = String(t.getMonth() + 1).padStart(2, '0');
  const day = String(t.getDate()).padStart(2, '0');
  return t.getFullYear() + '-' + m + '-' + day;
}

function children(store) {
  return (store && store.data && store.data.parental && store.data.parental.children) || [];
}

function ensureParental(store) {
  if (!store.data.parental) store.data.parental = { children: [], usage: {}, log: [] };
  if (!store.data.parental.children) store.data.parental.children = [];
  if (!store.data.parental.usage) store.data.parental.usage = {};
  if (!store.data.parental.log) store.data.parental.log = [];
  return store.data.parental;
}

function addChild(store, child) {
  const p = ensureParental(store);
  // A random suffix as well as the timestamp: two children added in the
  // same millisecond used to get the same id and the app mixed them up.
  // Regenerate while it collides, so an id is unique by construction.
  let id;
  do {
    id = 'child-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
  } while (p.children.some((x) => x.id === id));
  const c = {
    id,
    name: (child.name || 'Child').trim(),
    ageBand: child.ageBand || '7-12',
    dailyMinutes: Math.max(0, parseInt(child.dailyMinutes, 10) || 120),
    allowedStart: child.allowedStart || '07:00',
    allowedEnd: child.allowedEnd || '20:00',
    watchedApps: (child.watchedApps || []).map((a) => a.toLowerCase()),
    blockedApps: (child.blockedApps || []).map((a) => a.toLowerCase()),
    autoClose: !!child.autoClose,
    enabled: true,
  };
  p.children.push(c);
  store.save();
  return c;
}

function updateChild(store, id, patch) {
  const p = ensureParental(store);
  const c = p.children.find((x) => x.id === id);
  if (!c) return { ok: false, error: 'Child profile not found.' };
  if (patch.name != null) c.name = String(patch.name).trim() || c.name;
  if (patch.ageBand != null) c.ageBand = patch.ageBand;
  if (patch.dailyMinutes != null) c.dailyMinutes = Math.max(0, parseInt(patch.dailyMinutes, 10) || 0);
  if (patch.allowedStart != null) c.allowedStart = patch.allowedStart;
  if (patch.allowedEnd != null) c.allowedEnd = patch.allowedEnd;
  if (patch.watchedApps != null) c.watchedApps = patch.watchedApps.map((a) => String(a).toLowerCase());
  if (patch.blockedApps != null) c.blockedApps = patch.blockedApps.map((a) => String(a).toLowerCase());
  if (patch.autoClose != null) c.autoClose = !!patch.autoClose;
  if (patch.enabled != null) c.enabled = !!patch.enabled;
  store.save();
  return { ok: true, child: c };
}

function removeChild(store, id) {
  const p = ensureParental(store);
  const before = p.children.length;
  p.children = p.children.filter((x) => x.id !== id);
  store.save();
  return { ok: p.children.length < before };
}

function usageToday(store, childId) {
  const p = ensureParental(store);
  const key = childId + ':' + todayStr();
  // N17: a record written before the hoursWarned flag existed comes back
  // with it undefined — default it to false here (the tick already does
  // this when writing; readers of an old record get the same default).
  // The known fields are defaulted after the spread so an undefined
  // value on an old record never wins over the default.
  const rec = p.usage[key] || {};
  return {
    ...rec,
    minutes: rec.minutes ?? 0,
    warned: rec.warned ?? false,
    closedToday: rec.closedToday ?? false,
    hoursWarned: rec.hoursWarned ?? false,
  };
}

function inAllowedHours(child, now) {
  const t = now || new Date();
  const hm = t.getHours() * 60 + t.getMinutes();
  const parse = (s) => { const [h, m] = (s || '00:00').split(':').map((x) => parseInt(x, 10) || 0); return h * 60 + m; };
  const start = parse(child.allowedStart);
  const end = parse(child.allowedEnd);
  if (start === end) return true; // no window set = always allowed
  if (start < end) return hm >= start && hm < end;
  return hm >= start || hm < end; // overnight window
}

/**
 * One-minute tick. foregroundExes: array of lowercase exe names in front.
 * endProc: async (pid, name) => {} — provided by main (safe-end path).
 * runningProcs: [{ pid, name }] — current process list.
 * Returns { actions: [], warnings: [] } — what happened this tick.
 */
async function tick(store, foregroundExes, runningProcs, endProc) {
  const p = ensureParental(store);
  const actions = [];
  const warnings = [];
  const now = new Date();
  const fg = (foregroundExes || []).map((x) => (x || '').toLowerCase());

  for (const child of p.children) {
    if (!child.enabled) continue;
    const key = child.id + ':' + todayStr(now);
    if (!p.usage[key]) p.usage[key] = { minutes: 0, warned: false, closedToday: false, hoursWarned: false };
    const usage = p.usage[key];
    if (usage.hoursWarned == null) usage.hoursWarned = false; // records written before this flag existed

    // Count a minute if a watched app is in front.
    const watchedInFront = child.watchedApps.some((a) => fg.includes(a));
    if (watchedInFront) usage.minutes += 1;

    const overBudget = child.dailyMinutes > 0 && usage.minutes >= child.dailyMinutes;
    const outsideHours = !inAllowedHours(child, now);
    const blockedRunning = (runningProcs || []).filter((r) => child.blockedApps.includes((r.name || '').toLowerCase()));

    if (overBudget && !usage.warned) {
      usage.warned = true;
      warnings.push({ child: child.name, kind: 'budget', text: child.name + ' has used their ' + child.dailyMinutes + ' minutes for today.' });
    }
    // Outside-hours warning: once a day, not every minute. Without this
    // guard the same warning was pushed on every 1-minute tick all day
    // (unlike the budget warning, which already had its `warned` flag).
    // The flag lives on the per-day usage record, so it resets tomorrow.
    if (outsideHours && watchedInFront && !usage.closedToday && !usage.hoursWarned) {
      usage.hoursWarned = true;
      warnings.push({ child: child.name, kind: 'hours', text: child.name + ' is using a watched app outside their allowed hours (' + child.allowedStart + '–' + child.allowedEnd + ').' });
    }

    const shouldClose = (overBudget || outsideHours) && child.autoClose;
    const targets = [];
    if (shouldClose) {
      for (const r of (runningProcs || [])) {
        const n = (r.name || '').toLowerCase();
        if (child.watchedApps.includes(n) || child.blockedApps.includes(n)) targets.push(r);
      }
    } else if (blockedRunning.length) {
      for (const r of blockedRunning) targets.push(r);
    }
    for (const t of targets) {
      if (procInfo.isProtected(t.name)) continue;
      try {
        if (typeof endProc === 'function') await endProc(t.pid, t.name);
        actions.push({ child: child.name, pid: t.pid, name: t.name, why: blockedRunning.includes(t) ? 'Blocked app for ' + child.name : (overBudget ? 'Daily screen-time budget used' : 'Outside allowed hours') });
        usage.closedToday = true;
      } catch (e) { /* one failed close is not fatal */ }
    }
  }
  // Prune usage older than 7 days.
  const cutoff = todayStr(new Date(Date.now() - 7 * 86400000));
  for (const k of Object.keys(p.usage)) {
    if (k.split(':')[1] < cutoff) delete p.usage[k];
  }
  if (actions.length || warnings.length) store.save();
  return { actions, warnings };
}

const CONTENT_FILTER_STEPS = [
  { name: 'Windows Family Safety (recommended)', steps: ['Create a Microsoft account for your child, or add them to your Microsoft family at account.microsoft.com/family.', 'Sign the child into Windows with that account (a standard user account, not an administrator).', 'In Family Safety, turn on web filtering and set the age-appropriate level — it blocks adult content in Edge and Chrome.', 'BamBoost\u2019s time limits and app blocking work alongside it; Family Safety does the web filtering BamBoost cannot.'] },
  { name: 'OpenDNS FamilyShield (router-wide)', steps: ['On your router, set the DNS servers to 208.67.222.123 and 208.67.220.123.', 'Every device on the Wi-Fi then gets adult-content filtering at the DNS level — no software to install per device.', 'It cannot filter per child or per time of day, and a child on mobile data bypasses it. Use it together with Family Safety, not instead of it.'] },
];

module.exports = { children, addChild, updateChild, removeChild, usageToday, inAllowedHours, tick, ensureParental, todayStr, CONTENT_FILTER_STEPS };
