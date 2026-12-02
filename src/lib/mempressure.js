'use strict';
/**
 * mempressure.js — Memory pressure dashboard.
 *
 * The live, honest numbers that decide whether a PC feels smooth:
 *   - hard faults/sec — page faults that must go to disk
 *     (Windows counter \Memory\Page Reads/sec; the same source the
 *     RAM Upgrade Advisor samples).
 *   - compressed memory — how much RAM Windows is compressing to cope
 *     (perf counter \Memory\Compressed Memory; "Not available" if the
 *     counter doesn't exist on this build).
 *   - pagefile use — from systeminformation (swap used / total).
 *   - standby vs free RAM — free is truly empty; standby is cached
 *     file data Windows can give up. Standby is shown as
 *     available − free, which is how Windows defines it, and labelled
 *     as an approximation.
 *
 * Ties into the RAM Upgrade Advisor: the dashboard shows the
 * advisor's current verdict alongside the live numbers.
 */

const { runPs } = require('./powershell');
const si = require('systeminformation');
const { timedSi } = require('./telemetry');
const ram = require('./ram');

async function compressedMemoryMB() {
  if (process.platform !== 'win32') return { available: false, reason: 'Memory compression counters are a Windows feature.' };
  // Runs through the shared shell (src/lib/powershell.js): the widget
  // polls this every 2 s and the dashboard reads it too, so a fresh
  // powershell.exe per read was a steady spawn leak.
  const stdout = await runPs(`(Get-Counter '\\Memory\\Compressed Memory' -ErrorAction SilentlyContinue).CounterSamples[0].CookedValue`, { timeoutMs: 10000 });
  if (stdout == null) return { available: false, reason: 'Compressed-memory counter could not be read.' };
  const v = parseFloat((stdout || '').trim());
  if (isNaN(v)) return { available: false, reason: 'The compressed-memory counter is not present on this Windows build.' };
  return { available: true, mb: Math.round(v / 1024 / 1024) };
}

// The widget polls snapshot() every 2 s and the dashboard reads it on
// its own tick, so a snapshot is at most 5 s old — still a live
// number, sampled by a real counter, just not re-read twice a second.
let _snapshotCache = null; // { at, value }
async function snapshot() {
  const now = Date.now();
  if (_snapshotCache && now - _snapshotCache.at < 5000) return _snapshotCache.value;
  const value = await snapshotFresh();
  _snapshotCache = { at: now, value };
  return value;
}

async function snapshotFresh() {
  const [sample, mem, compressed] = await Promise.all([
    ram.sample(),
    timedSi(si.mem()).catch(() => null),
    compressedMemoryMB(),
  ]);
  const totalMB = mem ? Math.round(mem.total / 1024 / 1024) : null;
  const freeMB = mem ? Math.round(mem.free / 1024 / 1024) : null;
  const availableMB = mem ? Math.round(mem.available / 1024 / 1024) : null;
  // Standby ≈ available − free (Windows' own definition, approximately).
  const standbyMB = availableMB != null && freeMB != null ? Math.max(0, availableMB - freeMB) : null;
  return {
    hardFaultsPerSec: sample.hardFaultsPerSec,
    memPct: sample.memPct,
    totalMB, freeMB, availableMB, standbyMB,
    standbyNote: 'Standby is cached file data Windows can give up instantly — it counts as available, not used. Shown as available − free, which is an approximation of how Windows reports it.',
    pagefileUsedMB: mem ? Math.round(mem.swapused / 1024 / 1024) : null,
    pagefileTotalMB: mem ? Math.round(mem.swaptotal / 1024 / 1024) : null,
    compressedMB: compressed.available ? compressed.mb : null,
    compressedNote: compressed.available ? null : compressed.reason,
  };
}

module.exports = { snapshot, compressedMemoryMB };
