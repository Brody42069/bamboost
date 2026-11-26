'use strict';
/**
 * autopilot.js — Autopilot mode.
 *
 * A single master toggle (off by default). When ON, BamBoost runs quiet:
 *   - No constant notices. One weekly digest instead (generated Sundays).
 *   - Cleanup prompts only when the machine is idle AND disk is low.
 *   - Threat quarantine still always asks before acting — Autopilot never
 *     quarantines or deletes anything on its own.
 *   - The digest is a plain-English summary stored locally and shown on
 *     the Dashboard: what changed, what's healthy, what needs a decision.
 *
 * Nothing in Autopilot takes an irreversible action. It only changes WHEN
 * BamBoost speaks, never WHAT it is allowed to do.
 */

const telemetry = require('./telemetry');
const coach = require('./coach');
const security = require('./security');
const startup = require('./startup');
const updates = require('./updates');
const score = require('./score');

/**
 * Free-space % of a filesystem entry. The real fields from
 * telemetry.getDisks() are `available`/`size` (and `usePct`) — there
 * is no `.list`, no `.free`, and no `.freePct`, which is why this
 * function used to throw on every call.
 */
function freePctOf(d) {
  if (d.size && d.available != null) return (d.available / d.size) * 100;
  if (d.usePct != null) return 100 - d.usePct;
  return null;
}

async function generateDigest(store) {
  const [overview, disks, st, def] = await Promise.all([
    telemetry.getOverview(), telemetry.getDisks(), startup.list(), security.defenderStatus(),
  ]);
  const events = store.data.events || [];
  const weekAgo = Date.now() - 7 * 24 * 3600 * 1000;
  const recent = events.filter((e) => new Date(e.ts).getTime() > weekAgo);
  const threats = recent.filter((e) => e.kind === 'threat').length;
  const actions = recent.filter((e) => e.kind === 'action').length;
  const lines = [];
  // getOverview() has no score — compute the real one (null when
  // nothing could be measured, and we say so instead of printing blank).
  const sc = score.computeScore({ overview, disks, defender: def, startup: st });
  const scoreText = sc.score != null ? `PC Score ${sc.score}` : 'PC Score unknown';
  lines.push(`${scoreText} — ${overview.cpuLoad != null ? Math.round(overview.cpuLoad) + '% CPU' : 'CPU unknown'}, ${overview.memTotal ? Math.round((overview.memUsed / overview.memTotal) * 100) + '% memory' : 'memory unknown'}.`);
  const filesystems = (disks && disks.filesystems) || [];
  const lowDisk = filesystems.find((d) => { const f = freePctOf(d); return f != null && f < 10; });
  if (lowDisk) lines.push(`Disk ${lowDisk.mount} is low on space (${(lowDisk.available / 1024 ** 3).toFixed(1)} GB free). Disk Cleanup can help.`);
  if (def.available && !def.realTimeProtection) lines.push('Windows Defender real-time protection is OFF — turn it back on in Security.');
  if (threats) lines.push(`${threats} threat-related event(s) this week — see the Security page.`);
  if (actions) lines.push(`${actions} action(s) you took in BamBoost this week.`);
  if (!lines.length || lines.length === 1) lines.push('Nothing needs your attention. Everything looks healthy.');
  return {
    generatedAt: new Date().toISOString(),
    summary: lines,
    counts: { threats, actions, events: recent.length },
  };
}

/**
 * Should Autopilot prompt about cleanup right now? Only when idle + low disk.
 * (No caller yet — kept as a working export for the Autopilot prompt job.)
 * The returned `disk` is a real filesystem entry: { mount, size, available, usePct }.
 */
async function cleanupPromptDue(store) {
  if (!store.data.settings.autopilot) return { due: false, reason: 'Autopilot is off.' };
  const disks = await telemetry.getDisks();
  const filesystems = (disks && disks.filesystems) || [];
  const low = filesystems.find((d) => { const f = freePctOf(d); return f != null && f < 15; });
  if (!low) return { due: false, reason: 'Disk space is fine.' };
  const idle = require('./idle');
  const allowed = await idle.scanAllowed();
  if (!allowed.ok) return { due: false, reason: 'Not idle right now — Autopilot waits.' };
  return { due: true, disk: low };
}

module.exports = { generateDigest, cleanupPromptDue };
