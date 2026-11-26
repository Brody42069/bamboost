'use strict';
/**
 * selfheal.js — Self-healing performance.
 *
 * A lightweight watcher that detects degradation from REAL telemetry and
 * acts ONLY under rules the user approved in advance:
 *
 *   Rules (all OFF by default — the user turns each one on):
 *     - restartLeakingBrowser: restart a browser process whose memory has
 *       grown steadily for hours (leak pattern).
 *     - clearTempBelow5Pct: delete %TEMP% contents when disk free drops
 *       below 5% (same locations as honest Disk Cleanup, same reporting).
 *     - restartHighCpuProcess: restart a non-system process stuck above
 *       80% CPU for 10+ minutes.
 *
 * Detection (honest, threshold-based, no magic):
 *   - Leak: a process's memory sampled every 5 minutes; a positive linear
 *     trend of >= +50% over >= 2 hours, ending above 500 MB.
 *   - Disk: free-space samples trending down; time-to-full estimated from
 *     the slope, shown as an estimate, never a certainty.
 *   - High CPU: a non-system process above 80% CPU in 3 consecutive
 *     5-minute samples.
 *
 * Anything outside an approved rule is surfaced as a BamCoach
 * recommendation, never auto-acted on. Every action writes a quiet log
 * entry: what it did, why, and the measured before/after.
 */

const telemetry = require('./telemetry');
const cleanup = require('./cleanup');
const procInfo = require('./process-info');

const SAMPLE_INTERVAL_MS = 5 * 60 * 1000;
const LEAK_MIN_HOURS = 2;
const LEAK_GROWTH = 0.5;      // +50%
const LEAK_MIN_MB = 500;
const HIGH_CPU_PCT = 80;
const HIGH_CPU_SAMPLES = 3;   // 3 consecutive 5-min samples = 15 min
const TEMP_CLEAR_THRESHOLD_PCT = 5;

function linearSlope(xs, ys) {
  // Least-squares slope of y on x. Returns { slope, intercept } or null.
  const n = xs.length;
  if (n < 3) return null;
  const mx = xs.reduce((a, b) => a + b, 0) / n;
  const my = ys.reduce((a, b) => a + b, 0) / n;
  let num = 0, den = 0;
  for (let i = 0; i < n; i++) { num += (xs[i] - mx) * (ys[i] - my); den += (xs[i] - mx) ** 2; }
  if (den === 0) return null;
  const slope = num / den;
  return { slope, intercept: my - slope * mx };
}

/** Detect leak patterns in the memory history. history: { key: [{ts, mb}] } */
function detectLeaks(memHistory) {
  const now = Date.now();
  const leaks = [];
  for (const [key, samples] of Object.entries(memHistory)) {
    const recent = samples.filter((s) => now - s.ts < 4 * 60 * 60 * 1000);
    if (recent.length < 6) continue; // need ~30 min of samples minimum
    const hours = (recent[recent.length - 1].ts - recent[0].ts) / 3600000;
    // The documented rule, enforced exactly: +50% over >= 2 hours. The
    // old code scaled the threshold down with the window, so +25% in
    // 1 hour flagged a "leak" and could trigger an automatic restart.
    if (hours < LEAK_MIN_HOURS) continue;
    const first = recent[0].mb;
    const last = recent[recent.length - 1].mb;
    if (first < 100 || last < LEAK_MIN_MB) continue;
    const fit = linearSlope(recent.map((s) => s.ts), recent.map((s) => s.mb));
    if (!fit || fit.slope <= 0) continue;
    const growth = (last - first) / first;
    const perHour = fit.slope * 3600000;
    if (growth >= LEAK_GROWTH && perHour > 50) {
      leaks.push({ key, name: key.split('|')[0], pid: parseInt(key.split('|')[1], 10), firstMB: Math.round(first), lastMB: Math.round(last), growthPct: Math.round(growth * 100), perHourMB: Math.round(perHour), hours: Math.round(hours * 10) / 10 });
    }
  }
  return leaks;
}

/** Detect non-system processes stuck at high CPU. cpuHistory: { key: [pct,...] } */
function detectHighCpu(cpuHistory) {
  const stuck = [];
  for (const [key, samples] of Object.entries(cpuHistory)) {
    const tail = samples.slice(-HIGH_CPU_SAMPLES);
    if (tail.length < HIGH_CPU_SAMPLES) continue;
    if (tail.every((v) => v >= HIGH_CPU_PCT)) {
      const [name, pid] = key.split('|');
      if (procInfo.PROTECTED.has(name.toLowerCase())) continue;
      stuck.push({ key, name, pid: parseInt(pid, 10), cpu: Math.round(tail.reduce((a, b) => a + b, 0) / tail.length), samples: HIGH_CPU_SAMPLES });
    }
  }
  return stuck;
}

/** Disk trend: estimate hours until full from free-space samples. */
function diskTrend(diskHistory) {
  // diskHistory: [{ ts, freeGB, totalGB }]
  if (diskHistory.length < 4) return { available: false, reason: 'Not enough samples yet — the watcher needs a few hours of data.' };
  const fit = linearSlope(diskHistory.map((s) => s.ts), diskHistory.map((s) => s.freeGB));
  if (!fit || fit.slope >= 0) return { available: true, shrinking: false, freeGB: diskHistory[diskHistory.length - 1].freeGB };
  const last = diskHistory[diskHistory.length - 1];
  const hoursLeft = last.freeGB / Math.abs(fit.slope * 3600000);
  return {
    available: true, shrinking: true,
    freeGB: Math.round(last.freeGB * 10) / 10,
    freePct: Math.round((last.freeGB / last.totalGB) * 100),
    lossPerHourGB: Math.round(Math.abs(fit.slope * 3600000) * 100) / 100,
    hoursLeft: Math.round(hoursLeft),
  };
}

/** Take one sample of everything the watcher tracks. Returns the sample. */
async function sample(store) {
  const [procs, disks] = await Promise.all([telemetry.getProcesses(), telemetry.getDisks()]);
  const now = Date.now();
  const s = {
    mem: {}, cpu: {}, disk: null,
  };
  for (const p of procs.list) {
    const key = `${(p.name || '').toLowerCase()}|${p.pid}`;
    const mb = (p.memRss || 0) / 1024 / 1024;
    if (mb < 50) continue; // ignore tiny processes
    s.mem[key] = { ts: now, mb: Math.round(mb) };
    s.cpu[key] = p.cpu != null ? Math.round(p.cpu) : 0;
  }
  const sysDisk = disks.list.find((d) => d.mount === (process.platform === 'win32' ? 'C:' : '/')) || disks.list[0];
  if (sysDisk) s.disk = { ts: now, freeGB: sysDisk.free / 1024 ** 3, totalGB: sysDisk.size / 1024 ** 3 };
  return s;
}

/** Merge a sample into the store's history (ring-buffered). */
function recordSample(store, s) {
  const h = store.data.selfHealHistory;
  for (const [key, v] of Object.entries(s.mem)) {
    h.mem[key] = h.mem[key] || [];
    h.mem[key].push(v);
    if (h.mem[key].length > 288) h.mem[key] = h.mem[key].slice(-288); // 24h at 5-min samples
  }
  for (const [key, v] of Object.entries(s.cpu)) {
    h.cpu[key] = h.cpu[key] || [];
    h.cpu[key].push(v);
    if (h.cpu[key].length > 12) h.cpu[key] = h.cpu[key].slice(-12);
  }
  if (s.disk) {
    h.disk.push(s.disk);
    if (h.disk.length > 288) h.disk = h.disk.slice(-288);
  }
  store.save();
}

function evaluate(store) {
  const h = store.data.selfHealHistory;
  return {
    leaks: detectLeaks(h.mem),
    highCpu: detectHighCpu(h.cpu),
    disk: diskTrend(h.disk),
  };
}

module.exports = { sample, recordSample, evaluate, detectLeaks, detectHighCpu, diskTrend, TEMP_CLEAR_THRESHOLD_PCT, SAMPLE_INTERVAL_MS };
