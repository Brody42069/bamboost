'use strict';
/**
 * aimode.js — AI Mode.
 *
 * One-click profile for local AI work (Fooocus / Stable Diffusion on a
 * laptop with 8 GB RAM and a 4 GB GPU). Gaming boosts are for other
 * people — this is for Brody's actual use.
 *
 * When started (all steps confirmed by the user, one click):
 *   1. Frees standby memory (standby.js — the real purge call), but
 *      only if the "AI Mode: free standby memory" switch is on.
 *   2. Sleeps browser tabs EXCEPT the AI web UI (governor 'ai' preset —
 *      the AI UI renderer is found via the TCP table, never guessed),
 *      but only if the "AI Mode: sleep other tabs" switch is on.
 *      Slept tabs are reported as paused (still held), never as freed.
 *   3. Lowers the priority of background updaters and the search
 *      indexer (never suspends or kills anything) while the session runs.
 *   4. Sets the AI backend process (Fooocus/SD Python) to High
 *      priority — user-confirmed, reversible, old priority recorded.
 *   Steps 3–4 run only if the "AI Mode: priority boost" switch is on.
 *   Each step is gated on its Control Centre switch (settings passed
 *   to start()); with no settings object at all, every step runs, as
 *   before — the caller (main.js) must pass store.data.settings so a
 *   switched-off step is actually skipped.
 *   The standby reclaimer "auto" mode lives in standby.js
 *   (maybeReclaimAuto) and is driven by main's background loop, not
 *   by AI Mode.
 *
 * When ended: everything restores — priorities back to the exact
 * value recorded before the session, tabs woken, session record kept
 * with measured RAM/VRAM freed (before/after available memory).
 */

const { execFile } = require('child_process');
const si = require('systeminformation');
const { timedSi } = require('./telemetry');
const standby = require('./standby');
const governor = require('./governor');
const gaming = require('./gaming');
const vram = require('./vram');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

// Background updaters/indexers whose priority is lowered during AI Mode.
const BACKGROUND_NAMES = new Set([
  'searchindexer.exe', 'searchprotocolhost.exe', 'searchfilterhost.exe',
  'googleupdate.exe', 'microsoftedgeupdate.exe', 'adobearm.exe',
  'onedrive.exe', 'dropbox.exe', 'google drive.exe',
  'trustedinstaller.exe',
]);

const AI_PROCESS_HINTS = [
  { match: /fooocus/i, label: 'Fooocus' },
  { match: /stable-diffusion|sd-webui|webui-user/i, label: 'Stable Diffusion WebUI' },
  { match: /comfyui/i, label: 'ComfyUI' },
];

async function findAiProcesses() {
  const list = await timedSi(si.processes()).catch(() => ({ list: [] }));
  const found = [];
  for (const p of list.list || []) {
    const hay = `${p.name || ''} ${p.path || ''} ${p.command || ''}`;
    const hint = AI_PROCESS_HINTS.find((h) => h.match.test(hay));
    if (hint) found.push({ pid: p.pid, name: p.name, path: p.path, label: hint.label, memMB: Math.round((p.memRss || 0) / 1024) });
    // I38: memRss is KiB, so /1024 gives MB. The old code divided
    // p.mem (a PERCENTAGE of memory) by 1024^2, which gave ~0 MB
    // for every AI process found.
  }
  return found;
}

async function setPriority(pid, level) {
  // level: 'High' | 'Normal' | 'BelowNormal' | 'Idle'
  if (process.platform !== 'win32') return { ok: false, error: 'Process priority control is implemented for Windows.' };
  const { err } = await execFileP('powershell', ['-NoProfile', '-Command',
    `(Get-Process -Id ${pid} -ErrorAction Stop).PriorityClass = '${level}'`]);
  if (err) return { ok: false, error: `Could not set priority for PID ${pid}.` };
  return { ok: true };
}

/**
 * I39: read one AI Mode switch. `settings` is the store's settings
 * object (main.js passes store.data.settings). A switch that is
 * explicitly false is OFF; anything else (true, or missing from an
 * older save) is ON — matching the store defaults, where all three
 * AI Mode switches ship on. With NO settings object at all, every
 * step runs, exactly as before this fix.
 */
function aiSettingOn(settings, key) {
  if (!settings || typeof settings !== 'object') return true;
  return settings[key] !== false;
}

async function start(settings) {
  const tabSleepOn = aiSettingOn(settings, 'aiTabSleep');
  const standbyPurgeOn = aiSettingOn(settings, 'aiStandbyPurge');
  const priorityBoostOn = aiSettingOn(settings, 'aiPriorityBoost');
  const before = await timedSi(si.mem()).catch(() => null);
  const vramBefore = await vram.status().catch(() => ({ available: false }));
  const session = {
    startedAt: new Date().toISOString(),
    beforeAvailMB: before ? Math.round(before.available / 1024 / 1024) : null,
    vramBefore: vramBefore.available && vramBefore.gpus[0] ? { usedMB: vramBefore.gpus[0].usedMB, totalMB: vramBefore.gpus[0].totalMB } : null,
    steps: [], lowered: [], aiPids: [], slept: 0, suspendedMB: 0, freedMB: 0,
    settingsApplied: { aiTabSleep: tabSleepOn, aiStandbyPurge: standbyPurgeOn, aiPriorityBoost: priorityBoostOn },
  };
  // 1. Standby purge — gated on aiStandbyPurge.
  if (standbyPurgeOn) {
    const purge = await standby.purge();
    session.steps.push({ name: 'Standby memory', ok: purge.ok, detail: purge.ok ? `${purge.freedMB != null ? purge.freedMB + ' MB' : 'some'} freed` : purge.error });
  } else {
    session.steps.push({ name: 'Standby memory', ok: true, skipped: true, detail: 'Skipped — "AI Mode: free standby memory" is off in Control Centre.' });
  }
  // 2. Sleep tabs except the AI UI — gated on aiTabSleep.
  if (tabSleepOn) {
    const gov = await governor.applyPreset('ai');
    session.slept = gov.slept;
    session.suspendedMB = gov.suspendedMB || 0;
    // I19: only the governor's MEASURED available-memory delta counts
    // as freed. The slept tabs' RSS is suspendedMB (still held).
    session.freedMB = gov.freedMB != null ? gov.freedMB : 0;
    session.sleptPids = gov.sleptPids || [];
    session.steps.push({ name: 'Browser tabs', ok: true, detail: `${gov.slept} tab(s) slept (${session.suspendedMB} MB paused, still held in memory; ${session.freedMB} MB freed, measured). ${gov.note}` });
  } else {
    session.slept = 0; session.suspendedMB = 0; session.freedMB = 0; session.sleptPids = [];
    session.steps.push({ name: 'Browser tabs', ok: true, skipped: true, detail: 'Skipped — "AI Mode: sleep other tabs" is off in Control Centre. No tabs were slept.' });
  }
  // 3. Lower background updaters/indexing priority — gated on
  // aiPriorityBoost (a user who switches priority boost off expects
  // NO priority to change during the session).
  if (priorityBoostOn) {
    const list = await timedSi(si.processes()).catch(() => ({ list: [] }));
    for (const p of list.list || []) {
      if (BACKGROUND_NAMES.has((p.name || '').toLowerCase())) {
        // I25: record the current priority BEFORE lowering it.
        const beforeP = await gaming.getPriority(p.pid);
        const r = await setPriority(p.pid, 'BelowNormal');
        if (r.ok) session.lowered.push({ pid: p.pid, name: p.name, originalPriority: beforeP.ok ? beforeP.priority : null });
      }
    }
    session.steps.push({ name: 'Background updaters/indexing', ok: true, detail: session.lowered.length ? `${session.lowered.length} process(es) lowered to Below Normal priority — restored to their original priority when AI Mode ends.` : 'No background updaters or indexer running right now.' });
    // 4. Raise the AI backend to High priority — gated on the same switch.
    const aiProcs = await findAiProcesses();
    for (const a of aiProcs) {
      const beforeP = await gaming.getPriority(a.pid);
      const r = await setPriority(a.pid, 'High');
      if (r.ok) session.aiPids.push({ pid: a.pid, name: a.name, label: a.label, originalPriority: beforeP.ok ? beforeP.priority : null });
    }
    session.steps.push({ name: 'AI process priority', ok: true, detail: session.aiPids.length ? `${session.aiPids.map((a) => a.label + ' (PID ' + a.pid + ')').join(', ')} set to High priority — restored to its original priority when AI Mode ends.` : 'No AI backend process found running right now (start Fooocus first, then start AI Mode — or start AI Mode and it will find it next time).' });
  } else {
    session.steps.push({ name: 'Background updaters/indexing', ok: true, skipped: true, detail: 'Skipped — "AI Mode: priority boost" is off in Control Centre. No priorities were changed.' });
    session.steps.push({ name: 'AI process priority', ok: true, skipped: true, detail: 'Skipped — "AI Mode: priority boost" is off in Control Centre. The AI process was left at its current priority.' });
  }
  const after = await timedSi(si.mem()).catch(() => null);
  session.afterAvailMB = after ? Math.round(after.available / 1024 / 1024) : null;
  session.ramFreedMB = session.beforeAvailMB != null && session.afterAvailMB != null
    ? Math.max(0, session.afterAvailMB - session.beforeAvailMB) : null;
  return session;
}

async function stop(session) {
  const restored = [];
  for (const l of session.lowered || []) {
    // I25: restore the recorded original priority, not a blanket
    // Normal. A process that was High before the session comes back
    // High. Sessions saved before this fix carry no original, and
    // fall back to Normal (the old behaviour).
    const r = await setPriority(l.pid, l.originalPriority || 'Normal');
    if (r.ok) restored.push(l.name + (l.originalPriority ? ` (back to ${l.originalPriority})` : ' (back to Normal)'));
  }
  for (const a of session.aiPids || []) {
    const r = await setPriority(a.pid, a.originalPriority || 'Normal');
    if (r.ok) restored.push(a.name + (a.originalPriority ? ` (back to ${a.originalPriority})` : ' (back to Normal)'));
  }
  // Wake slept tabs is done by the caller via tabs.wake (needs the PID list).
  return { ok: true, restored };
}

module.exports = { start, stop, findAiProcesses, setPriority, aiSettingOn, BACKGROUND_NAMES };
