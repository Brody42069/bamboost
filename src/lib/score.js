'use strict';
/**
 * score.js — the PC Score, computed from REAL metrics only.
 *
 * The formula is shown inside the app (Dashboard > "How is this scored?"),
 * because a score you can't explain is a score you can't trust.
 *
 * Start at 100 and subtract honestly-measured penalties:
 *  - CPU load right now:          up to -15  (load% * 0.15)
 *  - Memory pressure:             up to -15  (used% * 0.15)
 *  - Disk nearly full:            up to -15  (free% below 20% scales)
 *  - Uptime over 7 days:          -5
 *  - CPU temperature >= 85°C:     -10 (only when a sensor reading exists)
 *  - Startup items enabled:       -1 each, capped at -10
 *  - Defender real-time off:      -10 (Windows only, when readable)
 *
 * Hibernation readiness (F3 idea 5) is a SUB-SCORE, not a headline
 * penalty: hibernation being off does not make a PC unhealthy, but
 * whether it can hibernate is a real, checkable fact, so it replaces
 * the old "unknown" with a measured band. ctx.hibernate is the shape
 * hibernationcheck.check() returns ({ available, hibernateSupported,
 * spaceOk, reason } — from `powercfg /a`): available + supported +
 * space -> 95; available + supported + space unknown -> 80;
 * available + supported + too little space -> 60; available + not
 * supported -> 55; check unavailable (or ctx.hibernate missing) ->
 * null, shown as "Not available" with the reason — never a fabricated
 * score contribution.
 *
 * Mood is derived from the same real telemetry.
 */

/**
 * Hibernation readiness as a rough band (F3 idea 5), from the real
 * hibernationcheck.check() shape ({ available, hibernateSupported,
 * spaceOk, reason } — `powercfg /a` plus the disk read). The bands
 * follow the same coarse ladder as the other sub-scores (95/80/60,
 * 55 for a hard no). When the check itself could not run, the score
 * is null and the reason says why — the caller shows "Not available",
 * never a number. Pure and testable.
 */
function hibernationSubScore(hibernate) {
  if (!hibernate || hibernate.available !== true) {
    return {
      score: null,
      reason: (hibernate && hibernate.reason)
        || 'Hibernation readiness has not been checked yet.',
    };
  }
  if (hibernate.hibernateSupported === false) {
    return {
      score: 55,
      reason: hibernate.reason || 'Hibernation is not available on this PC.',
    };
  }
  if (hibernate.spaceOk === false) {
    return {
      score: 60,
      reason: hibernate.reason || 'Not enough free disk space to hibernate.',
    };
  }
  if (hibernate.spaceOk == null) {
    return {
      score: 80,
      reason: 'Hibernation is available, but free disk space could not be read, so readiness is not certain.',
    };
  }
  return {
    score: 95,
    reason: 'Hibernation is available and there is enough free disk space.',
  };
}

function computeScore(ctx) {
  const o = ctx.overview || {};
  const penalties = [];
  let score = 100;

  if (o.cpuLoad != null) {
    const p = Math.round(o.cpuLoad * 0.15);
    if (p > 0) { score -= p; penalties.push({ label: 'CPU load', points: -p }); }
  }
  if (o.memTotal && o.memUsed != null) {
    const usedPct = (o.memUsed / o.memTotal) * 100;
    const p = Math.round(usedPct * 0.15);
    if (p > 0) { score -= p; penalties.push({ label: 'Memory pressure', points: -p }); }
  }
  if (o.diskTotal && o.diskFree != null) {
    const freePct = (o.diskFree / o.diskTotal) * 100;
    if (freePct < 20) {
      const p = Math.round((20 - freePct) * 0.75);
      score -= p; penalties.push({ label: 'Low disk space', points: -p });
    }
  }
  if (o.uptimeSec != null && o.uptimeSec > 7 * 86400) {
    score -= 5; penalties.push({ label: 'Long uptime (no restart in 7+ days)', points: -5 });
  }
  if (ctx.cpuDetail && ctx.cpuDetail.temperatureC != null && ctx.cpuDetail.temperatureC >= 85) {
    score -= 10; penalties.push({ label: 'High CPU temperature', points: -10 });
  }
  if (ctx.startup && ctx.startup.available) {
    // M21: entries may be missing even when the data says "available" —
    // a missing list is zero enabled items, not a crash.
    const entries = Array.isArray(ctx.startup.entries) ? ctx.startup.entries : [];
    const n = entries.filter((e) => e.enabled).length;
    const p = Math.min(n, 10);
    if (p > 0) { score -= p; penalties.push({ label: `${n} startup apps`, points: -p }); }
  }
  if (ctx.defender && ctx.defender.available && ctx.defender.realTimeProtection === false) {
    score -= 10; penalties.push({ label: 'Real-time protection off', points: -10 });
  }

  score = Math.max(5, Math.min(100, Math.round(score)));

  // Sub-scores (each 0–100) for the Dashboard chips.
  // M20: these are a ROUGH ladder, not precise measurements — a yes/no
  // reading (Defender on/off) maps to a coarse band (96/55), a
  // temperature maps to a band (95/80/60), and only CPU/memory use a
  // formula. The UI labels them as rough bands; a missing reading is
  // NEVER a number: an unavailable sub-score comes back null, and the
  // renderer shows "Not available" with the reason.
  // (Review fix 2026-11-24: security/health/network used to default to
  // 80/85 when unreadable — a made-up score standing in for a missing
  // measurement. That is exactly what this app must never do.)
  const hasCpu = o.cpuLoad != null;
  const hasMem = !!(o.memTotal && o.memUsed != null);
  const hib = hibernationSubScore(ctx.hibernate);
  const sub = {
    performance: (hasCpu || hasMem)
      ? Math.max(0, 100
        - (hasCpu ? Math.round(o.cpuLoad * 0.4) : 0)
        - (hasMem ? Math.round((o.memUsed / o.memTotal) * 30) : 0))
      : null,
    security: ctx.defender && ctx.defender.available
      ? (ctx.defender.realTimeProtection ? 96 : 55)
      : null,
    health: ctx.cpuDetail && ctx.cpuDetail.temperatureC != null
      ? (ctx.cpuDetail.temperatureC >= 85 ? 60 : ctx.cpuDetail.temperatureC >= 75 ? 80 : 95)
      : null,
    gaming: hasCpu
      ? Math.max(0, 100 - Math.round(o.cpuLoad * 0.5))
      : null,
    network: ctx.network && ctx.network.pingMs != null
      ? (ctx.network.pingMs < 30 ? 95 : ctx.network.pingMs < 80 ? 80 : 60)
      : null,
    hibernation: hib.score,
  };
  // If literally nothing was measurable, the headline score is unknown too.
  const nothingMeasured = o.cpuLoad == null && o.memTotal == null && o.diskTotal == null;
  // The hibernation band + its real reason, so the Dashboard chip can
  // show "Not available — <reason>" instead of a generic line. The
  // headline score is untouched by hibernation: being unable to
  // hibernate is not a health penalty, and a failed check contributes
  // nothing at all.
  return { score: nothingMeasured ? null : score, penalties, sub, hibernation: hib };
}

function computeMood(ctx, score) {
  const o = ctx.overview || {};
  if (ctx.cpuDetail && ctx.cpuDetail.temperatureC != null && ctx.cpuDetail.temperatureC >= 85) {
    return { emoji: '🥵', label: 'Overheating', detail: 'CPU temperature is high — check airflow and load.' };
  }
  if (o.cpuLoad != null && o.cpuLoad > 85) {
    return { emoji: '⚠', label: 'Under Pressure', detail: 'CPU is working near its limit right now.' };
  }
  if (o.uptimeSec != null && o.uptimeSec > 7 * 86400) {
    return { emoji: '😴', label: 'Needs Restart', detail: 'Running for over a week without a restart.' };
  }
  if (o.cpuLoad != null && o.cpuLoad < 5 && o.uptimeSec != null && o.uptimeSec < 3600) {
    return { emoji: '🌙', label: 'Idle', detail: 'Quiet right now — barely anything running.' };
  }
  // M20: when nothing was measurable the score is null — and a null
  // score must never fall through to "Protected". Callers used to turn
  // null into 0 first, which read as "Protected" (the mood lied when
  // nothing was measured). Unknown is unknown.
  if (score == null) {
    return { emoji: '❓', label: 'Unknown', detail: 'Not enough could be measured to judge how the PC is doing.' };
  }
  if (score >= 90) return { emoji: '🚀', label: 'Flying', detail: 'Everything is running smoothly.' };
  if (score >= 75) return { emoji: '😁', label: 'Happy', detail: 'Healthy and responsive.' };
  if (score >= 60) return { emoji: '😌', label: 'Healthy', detail: 'Doing fine, with a little room to improve.' };
  return { emoji: '🛡', label: 'Protected', detail: 'BamBoost is watching over things — a few items need attention.' };
}

module.exports = { computeScore, computeMood, hibernationSubScore };
