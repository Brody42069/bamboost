'use strict';
/**
 * health-report.js — the First-Run Health Report.
 *
 * On first launch, BamBoost runs one full diagnostic pass and presents a
 * single page: the real PC Score, what's actually wrong, what BamBoost
 * already did about it, and what it deliberately left alone and why.
 *
 * Nothing here is a "fix" that changes the system silently. Actions
 * recorded in `fixed` are only things BamBoost itself did (e.g. starting
 * a watcher). Everything else is a finding with a recommendation.
 */

const telemetry = require('./telemetry');
const coach = require('./coach');
const security = require('./security');
const startup = require('./startup');

/**
 * Run the first-run report.
 *
 * `verified` (optional, from main.js) is what was actually confirmed
 * running when the report was made: { downloadsMonitoring, folderGuard }.
 * The `fixed` list only ever names protections verified as running —
 * a watcher that was never confirmed is never claimed. Two items are
 * verifiable from the store itself: an installed-programs baseline and
 * a driver-capsule snapshot. When nothing can be verified, `fixed` is
 * empty and `fixedNote` says so plainly instead of inventing a list.
 *
 * Every telemetry call is independent: one failing call shows
 * "Not available" for that metric instead of killing the whole report.
 */
async function run(store, verified) {
  const settled = await Promise.allSettled([
    telemetry.getOverview(), telemetry.getCpuDetail(), telemetry.getMemDetail(),
    telemetry.getDisks(), telemetry.getBattery(), telemetry.getProcesses(),
    startup.list(), telemetry.getNetwork(),
    security.defenderStatus(), security.firewallStatus(),
  ]);
  const value = (i, fallback) => (settled[i].status === 'fulfilled' ? settled[i].value : fallback);
  const overview = value(0, null);
  const cpu = value(1, {});
  const mem = value(2, {});
  const disks = value(3, { list: [] });
  const battery = value(4, { hasBattery: false });
  const procs = value(5, { list: [] });
  const st = value(6, { available: false, reason: 'Startup list could not be read.' });
  const net = value(7, {});
  const def = value(8, { available: false, reason: 'Defender status could not be read.' });
  const fw = value(9, { available: false, reason: 'Firewall status could not be read.' });
  const o = overview || {};
  let score, mood, recs;
  try {
    const { computeScore, computeMood } = require('./score');
    const ctx = { overview: o, cpuDetail: cpu, disks, network: net, defender: def, startup: st };
    score = computeScore(ctx);
    mood = computeMood(ctx, score.score);
  } catch (e) {
    score = { score: null, penalties: [] };
    mood = { label: 'Not available', detail: 'The PC Score could not be computed from the readings available.' };
  }
  try {
    recs = coach.evaluate({
      overview: o, cpuDetail: cpu, memDetail: mem, disks, battery,
      processes: procs, startup: st, network: net,
    });
  } catch (e) {
    recs = [];
  }
  const problems = recs.filter((r) => r.id !== 'all-good');

  const findings = [];
  findings.push({ label: 'PC Score', value: score.score != null ? `${score.score}/100` : 'Not available', detail: mood.label + ' — ' + mood.detail });
  findings.push({ label: 'CPU', value: o.cpuLoad != null ? Math.round(o.cpuLoad) + '%' : 'Not available', detail: cpu.model || '' });
  findings.push({ label: 'Memory', value: o.memTotal ? `${((o.memUsed / o.memTotal) * 100).toFixed(0)}% used` : 'Not available', detail: o.memTotal ? `${(o.memUsed / 1024 ** 3).toFixed(1)} GB of ${(o.memTotal / 1024 ** 3).toFixed(1)} GB` : '' });
  findings.push({ label: 'Disk free', value: o.diskFree != null ? (o.diskFree / 1024 ** 3).toFixed(1) + ' GB' : 'Not available', detail: o.diskMount ? `on ${o.diskMount}` : '' });
  findings.push({ label: 'Uptime', value: o.uptimeSec != null ? Math.round(o.uptimeSec / 3600) + 'h' : 'Not available', detail: '' });
  findings.push({ label: 'Startup apps', value: st.available ? String(st.entries.filter((e) => e.enabled).length) : 'Not available', detail: st.available ? 'enabled at sign-in' : (st.reason || '') });
  findings.push({ label: 'Defender', value: def.available ? (def.realTimeProtection ? 'Real-time ON' : 'Real-time OFF') : 'Not available', detail: def.available ? '' : (def.reason || '') });
  // N36: telemetry.getBattery() returns null when the read itself
  // failed — that is "Not available", not "No battery" (a null would
  // also throw on battery.hasBattery below and kill the whole report).
  findings.push({ label: 'Battery', value: battery && battery.hasBattery ? `${battery.percent}%${battery.healthPct != null ? ` · health ${battery.healthPct}%` : ''}` : (battery ? 'No battery' : 'Not available'), detail: '' });

  // Only list protections actually verified as running. Watcher state
  // comes from main.js (it owns the watcher instances); the baselines
  // are checked in the store, where they are actually recorded.
  const v = verified || {};
  const fixed = [];
  if (v.downloadsMonitoring) fixed.push('Started BamShield real-time Downloads monitoring.');
  if (v.folderGuard) fixed.push('Started folder-guard burst monitoring on Documents, Pictures and Desktop.');
  const data = (store && store.data) || {};
  if (data.baselines && Array.isArray(data.baselines.programs) && data.baselines.programs.length > 0) {
    fixed.push('Recorded a baseline of installed programs for Time Machine.');
  }
  if (Array.isArray(data.capsuleRecords) && data.capsuleRecords.length > 0) {
    fixed.push('Recorded a driver snapshot with the Driver Time Capsule.');
  }

  return {
    generatedAt: new Date().toISOString(),
    score: score.score,
    penalties: score.penalties,
    mood,
    findings,
    problems,
    fixed,
    fixedNote: fixed.length
      ? null
      : 'Nothing is listed here because BamBoost could not verify any protection was running when this report was made — nothing is claimed that was not checked.',
    leftAlone: [
      'No startup items were changed — you decide those.',
      'No files were deleted — Disk Cleanup shows you sizes first and only deletes what you tick.',
      'No processes were ended.',
      'No settings were changed on your PC.',
    ],
  };
}

module.exports = { run };
