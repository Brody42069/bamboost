'use strict';
/**
 * standby.js — Standby memory reclaimer.
 *
 * Frees Windows standby memory using the real, documented mechanism:
 * NtSetSystemInformation with SystemMemoryListInformation /
 * MemoryPurgeStandbyList — the same call RAMMap and ISLC use. Standby
 * memory is cached file data Windows will happily give up; purging it
 * does not close apps or lose work, it just drops the cache.
 *
 * Implemented via PowerShell + .NET P/Invoke (no extra dependency, no
 * bundled binary). Needs administrator rights. Only ever runs on user
 * action or inside AI Mode — never silent background purging.
 *
 * Before/after is measured from systeminformation (available memory,
 * which includes standby) and shown honestly. If the purge fails, the
 * error is shown — never a fake "freed X MB".
 */

const { execFile } = require('child_process');
const si = require('systeminformation');
const { timedSi } = require('./telemetry');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 60000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

const PURGE_PS = `
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class Mem {
  [DllImport("ntdll.dll")] public static extern int NtSetSystemInformation(int cls, IntPtr buf, int len);
  public static int PurgeStandby() {
    byte[] buf = new byte[8];
    buf[0] = 4; // SYSTEM_MEMORY_LIST_COMMAND.MemoryPurgeStandbyList
    IntPtr p = Marshal.AllocHGlobal(8);
    Marshal.Copy(buf, 0, p, 8);
    int r = NtSetSystemInformation(80, p, 8); // 80 = SystemMemoryListInformation
    Marshal.FreeHGlobal(p);
    return r;
  }
}
'@;
[Mem]::PurgeStandby()
`;

async function purge() {
  if (process.platform !== 'win32') {
    return { ok: false, error: 'Standby memory purging is a Windows feature (NtSetSystemInformation).' };
  }
  const before = await timedSi(si.mem()).catch(() => null);
  const { err, stdout, stderr } = await execFileP('powershell', ['-NoProfile', '-Command', PURGE_PS], 60000);
  const out = (stdout || '').trim();
  const code = parseInt(out, 10);
  if (err || isNaN(code) || code !== 0) {
    return { ok: false, error: `Standby purge failed (NTSTATUS ${isNaN(code) ? 'unknown' : '0x' + code.toString(16)}). BamBoost probably needs to run as administrator. ${(stderr || '').slice(-200)}` };
  }
  const after = await timedSi(si.mem()).catch(() => null);
  const beforeAvailMB = before ? Math.round(before.available / 1024 / 1024) : null;
  const afterAvailMB = after ? Math.round(after.available / 1024 / 1024) : null;
  return {
    ok: true,
    beforeAvailMB, afterAvailMB,
    freedMB: beforeAvailMB != null && afterAvailMB != null ? Math.max(0, afterAvailMB - beforeAvailMB) : null,
    note: 'Standby cache dropped. Apps and work are untouched — only cached file data was released, and Windows rebuilds the cache as files are read again.',
  };
}

/**
 * I39 — the standby reclaimer's "auto" mode, which previously had no
 * consumer at all. Call from main's background loop (e.g. the 5-minute
 * self-heal / RAM-sampling interval) with the store's settings and the
 * store itself:
 *
 *   await standby.maybeReclaimAuto(store.data.settings, store);
 *
 * Rules (all honest, all logged by the caller if it wishes):
 *  - Runs ONLY when settings.standbyReclaimer === 'auto'. 'manual'
 *    and 'ai' never purge from here ('ai' purges inside AI Mode only).
 *  - Runs ONLY when RAM is actually tight: available memory below
 *    15% of total, or below 1 GB — whichever the machine hits first.
 *    The threshold and the reading are returned, so the UI can say
 *    why it did or didn't run.
 *  - At most once an hour (cool-down), so a tight machine isn't
 *    purged every 5 minutes. The last run is kept on the store
 *    (store.data.standbyAutoLastAt) when a store is passed, otherwise
 *    in module memory.
 *  - Returns { ok, ran, skipped, reason, freedMB, ... } — never a
 *    silent success. When RAM isn't tight it reports that plainly.
 */
const AUTO_MIN_AVAIL_PCT = 15;
const AUTO_MIN_AVAIL_MB = 1024;
const AUTO_COOLDOWN_MS = 60 * 60 * 1000;

let lastAutoPurgeAt = 0; // fallback when no store is passed

function isRamTight(mem) {
  if (!mem || !mem.total) return { tight: false, reason: 'Memory reading was unavailable, so RAM tightness could not be judged.' };
  const totalMB = mem.total / 1024 / 1024;
  const availMB = mem.available / 1024 / 1024;
  const availPct = (mem.available / mem.total) * 100;
  if (availMB < AUTO_MIN_AVAIL_MB) {
    return { tight: true, totalMB: Math.round(totalMB), availMB: Math.round(availMB), availPct: Math.round(availPct * 10) / 10, reason: `Only ${Math.round(availMB)} MB available (below the ${AUTO_MIN_AVAIL_MB} MB floor).` };
  }
  if (availPct < AUTO_MIN_AVAIL_PCT) {
    return { tight: true, totalMB: Math.round(totalMB), availMB: Math.round(availMB), availPct: Math.round(availPct * 10) / 10, reason: `Only ${Math.round(availPct * 10) / 10}% of RAM available (below ${AUTO_MIN_AVAIL_PCT}%).` };
  }
  return { tight: false, totalMB: Math.round(totalMB), availMB: Math.round(availMB), availPct: Math.round(availPct * 10) / 10, reason: `${Math.round(availMB)} MB (${Math.round(availPct)}%) of RAM available — not tight, no purge needed.` };
}

async function maybeReclaimAuto(settings, store) {
  const mode = settings ? settings.standbyReclaimer : undefined;
  if (mode !== 'auto') {
    return { ok: true, ran: false, skipped: true, reason: `Standby reclaimer is set to "${mode || 'manual'}" — automatic purging only runs on "Automatic when RAM is tight".` };
  }
  const mem = await timedSi(si.mem()).catch(() => null);
  const tight = isRamTight(mem);
  if (!tight.tight) {
    return { ok: true, ran: false, skipped: true, reason: tight.reason, availMB: tight.availMB, availPct: tight.availPct };
  }
  const lastAt = store && store.data.standbyAutoLastAt ? new Date(store.data.standbyAutoLastAt).getTime() : lastAutoPurgeAt;
  if (lastAt && Date.now() - lastAt < AUTO_COOLDOWN_MS) {
    const minsLeft = Math.ceil((AUTO_COOLDOWN_MS - (Date.now() - lastAt)) / 60000);
    return { ok: true, ran: false, skipped: true, reason: `RAM is tight (${tight.reason}) but standby was already purged within the last hour — next automatic purge in about ${minsLeft} minute(s).`, availMB: tight.availMB, availPct: tight.availPct };
  }
  const res = await purge();
  if (!res.ok) return { ok: false, ran: false, error: res.error, availMB: tight.availMB, availPct: tight.availPct };
  lastAutoPurgeAt = Date.now();
  if (store) {
    store.data.standbyAutoLastAt = new Date().toISOString();
    store.data.standbyAutoLast = { at: store.data.standbyAutoLastAt, freedMB: res.freedMB, availMB: tight.availMB, availPct: tight.availPct };
    try { store.save(); } catch (e) { /* best-effort */ }
  }
  return { ok: true, ran: true, freedMB: res.freedMB, beforeAvailMB: res.beforeAvailMB, afterAvailMB: res.afterAvailMB, availMB: tight.availMB, availPct: tight.availPct, reason: `RAM was tight (${tight.reason}) — standby cache purged, ${res.freedMB != null ? res.freedMB + ' MB' : 'an unmeasured amount'} freed.` };
}

module.exports = { purge, maybeReclaimAuto, isRamTight, AUTO_MIN_AVAIL_PCT, AUTO_MIN_AVAIL_MB, AUTO_COOLDOWN_MS };
