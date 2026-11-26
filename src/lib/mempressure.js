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

const { execFile } = require('child_process');
const si = require('systeminformation');
const ram = require('./ram');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function compressedMemoryMB() {
  if (process.platform !== 'win32') return { available: false, reason: 'Memory compression counters are a Windows feature.' };
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command',
    `(Get-Counter '\\Memory\\Compressed Memory' -ErrorAction SilentlyContinue).CounterSamples[0].CookedValue`], 30000);
  if (err) return { available: false, reason: 'Compressed-memory counter could not be read.' };
  const v = parseFloat((stdout || '').trim());
  if (isNaN(v)) return { available: false, reason: 'The compressed-memory counter is not present on this Windows build.' };
  return { available: true, mb: Math.round(v / 1024 / 1024) };
}

async function snapshot() {
  const [sample, mem, compressed] = await Promise.all([
    ram.sample(),
    si.mem().catch(() => null),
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
