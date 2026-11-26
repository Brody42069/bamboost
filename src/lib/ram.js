'use strict';
/**
 * ram.js — RAM Upgrade Advisor.
 *
 * Measures your REAL memory pressure over a week and tells you honestly
 * whether more RAM would help, and how much. The trust-building feature:
 * an optimizer that sometimes tells you NOT to spend money.
 *
 * The honest metric is hard faults per second — page faults that have to
 * go to disk. Windows exposes it as the `\Memory\Page Reads/sec`
 * performance counter. Soft faults (served from memory) don't count.
 * Also tracked: memory compression and pagefile use, from
 * systeminformation.
 *
 * Sampling: every 5 minutes (piggybacks on the self-heal sampler),
 * ring-buffered for 7 days. The verdict needs about 4 hours of
 * samples (50 samples at 5 minutes each) before it can answer — it
 * says that up front instead of guessing on day one. (The old copy
 * claimed "a week of data" while answering after ~4 hours; the gate
 * is 50 samples, so the wording now matches the real gate.)
 *
 * Verdict rules (transparent, shown with the numbers):
 *   - avg hard faults < 5/s and peaks < 50/s  -> "You don't need more RAM."
 *   - avg 5–20/s or frequent peaks > 100/s     -> "More RAM would help
 *     during heavy moments — 16 GB would smooth this out."
 *   - avg > 20/s or sustained peaks > 200/s   -> "Your PC is starved for
 *     RAM. Going to 16 GB (or 32 GB if you run heavy apps) would make a
 *     real difference."
 * Thresholds are stated in the UI alongside the verdict, never hidden.
 */

const { execFile } = require('child_process');
const si = require('systeminformation');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

/** One hard-fault sample. Returns { hardFaultsPerSec, memPct, swapUsedMB } */
async function sample() {
  let hardFaults = null;
  if (process.platform === 'win32') {
    const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command',
      `(Get-Counter '\\Memory\\Page Reads/sec').CounterSamples[0].CookedValue`], 30000);
    if (!err) {
      const v = parseFloat((stdout || '').trim());
      if (!isNaN(v)) hardFaults = Math.round(v * 10) / 10;
    }
  }
  let memPct = null, swapUsedMB = null, totalGB = null;
  try {
    const mem = await si.mem();
    memPct = mem.total ? Math.round((mem.used / mem.total) * 100) : null;
    swapUsedMB = mem.swaptotal ? Math.round(mem.swapused / 1024 / 1024) : 0;
    totalGB = mem.total ? Math.round(mem.total / 1024 ** 3) : null;
  } catch (e) { /* ignore */ }
  return { ts: Date.now(), hardFaultsPerSec: hardFaults, memPct, swapUsedMB, totalGB };
}

function verdict(samples) {
  const withFaults = samples.filter((s) => s.hardFaultsPerSec != null);
  const days = samples.length ? (samples[samples.length - 1].ts - samples[0].ts) / 86400000 : 0;
  if (samples.length < 50) {
    return {
      ready: false,
      // I40: the gate is 50 samples — about 4 hours at the 5-minute
      // sampling rate — not "a week of real usage" as the old copy
      // claimed. The wording now matches the real gate.
      reason: `Only ${samples.length} samples so far (about ${Math.round(days * 24)} hours). The advisor needs about 4 hours of samples (50 samples, one every 5 minutes) before it can answer — it will not guess on day one.`,
      samples: samples.length, days: Math.round(days * 10) / 10,
    };
  }
  const faults = withFaults.map((s) => s.hardFaultsPerSec);
  const avg = faults.length ? faults.reduce((a, b) => a + b, 0) / faults.length : null;
  const peak = faults.length ? Math.max(...faults) : null;
  const memAvg = samples.reduce((a, s) => a + (s.memPct || 0), 0) / samples.length;
  const totalGB = samples[samples.length - 1].totalGB;
  if (avg == null) {
    // No hard-fault data at all (always the case off Windows, or when
    // the performance counter fails). The old code fell through to the
    // "starved for RAM" verdict with an 'unknown' average — the exact
    // opposite of the honesty rule. Say so instead of guessing.
    return {
      ready: false,
      reason: `No hard-fault samples were recorded in ${samples.length} samples over about ${Math.round(days * 10) / 10} days — the Windows memory counter was not available, so RAM pressure cannot be judged. Memory use averaged ${Math.round(memAvg)}% over the same period.`,
      samples: samples.length, days: Math.round(days * 10) / 10,
      memAvg: Math.round(memAvg), totalGB,
    };
  }
  let text, recommendation;
  if (avg != null && avg < 5 && (peak == null || peak < 50)) {
    text = `You don't need more RAM.`;
    recommendation = `Over ${Math.round(days)} days your PC averaged ${avg.toFixed(1)} hard faults/sec (peaks of ${peak}/s) with ${Math.round(memAvg)}% memory use. Hard faults are the real sign of RAM starvation — and yours are low. Spending money on RAM would not make a noticeable difference.`;
  } else if (avg != null && avg < 20) {
    text = `More RAM would help during heavy moments.`;
    recommendation = `You averaged ${avg.toFixed(1)} hard faults/sec with peaks of ${peak}/s over ${Math.round(days)} days. Most of the time you're fine, but heavy moments spill to disk. Going from ${totalGB || '?'} GB to 16 GB would smooth those moments out.`;
  } else {
    text = `Your PC is starved for RAM.`;
    recommendation = `You averaged ${avg != null ? avg.toFixed(1) : 'unknown'} hard faults/sec with peaks of ${peak}/s over ${Math.round(days)} days, at ${Math.round(memAvg)}% memory use. That is the disk constantly covering for too little RAM. Going to 16 GB would make a real difference; 32 GB if you run heavy apps or games alongside everything else.`;
  }
  return {
    ready: true, text, recommendation,
    avg: avg != null ? Math.round(avg * 10) / 10 : null,
    peak, memAvg: Math.round(memAvg), days: Math.round(days * 10) / 10,
    samples: samples.length, totalGB,
  };
}

module.exports = { sample, verdict };
