'use strict';
/**
 * coach.js — BamCoach rules engine.
 *
 * BamCoach looks at REAL telemetry and produces calm, honest guidance.
 * Every recommendation carries: what, why, impact, risk, expected result,
 * and — where possible — a working action.
 *
 * Rules NEVER nag, NEVER exaggerate, NEVER invent a problem. If nothing
 * is wrong, BamCoach says so. Each rule returns null when it doesn't apply.
 */

function gb(b) { return b / 1024 ** 3; }

/**
 * ctx = {
 *   overview, cpuDetail, memDetail, disks, battery, processes,
 *   startup: { entries, available }, uptimeDays, os
 * }
 * Returns an array of recommendations, most important first.
 */
// N15: the argument defaults to an empty object — the old code threw
// ("cannot read 'overview' of undefined") when called with no data.
// All live callers pass an object; this only makes the no-data call
// return "couldn't check" instead of crashing.
function evaluate(ctx = {}) {
  const recs = [];
  const o = ctx.overview || {};
  const mem = ctx.memDetail || {};
  const procs = (ctx.processes && ctx.processes.list) || [];

  // I34: track what was ACTUALLY measurable. The old all-good card
  // fired whenever no rule matched — including when every input was
  // null, so no rule could have matched — and then claimed "CPU,
  // memory, disk and startup all look normal". Nothing measured means
  // "couldn't check", never "everything looks healthy".
  const measured = [];
  if (o.uptimeSec != null || o.cpuLoad != null) measured.push('CPU');
  if (mem.total && mem.used != null) measured.push('memory');
  if (ctx.disks && Array.isArray(ctx.disks.filesystems) && ctx.disks.filesystems.length) measured.push('disk');
  if (ctx.startup && ctx.startup.available && Array.isArray(ctx.startup.entries)) measured.push('startup');
  if (Array.isArray(ctx.processes && ctx.processes.list)) measured.push('processes');
  if (ctx.battery && ctx.battery.hasBattery && ctx.battery.healthPct != null) measured.push('battery');
  if (ctx.cpuDetail && ctx.cpuDetail.temperatureC != null) measured.push('temperature');

  // 1. Long uptime — a restart genuinely helps clear driver/memory state.
  if (o.uptimeSec != null && o.uptimeSec > 7 * 86400) {
    const days = Math.floor(o.uptimeSec / 86400);
    recs.push({
      id: 'uptime',
      title: `Your PC has been running for ${days} days without a restart`,
      what: 'Windows has been up continuously for over a week.',
      why: 'Long sessions let memory fragment, drivers hold stale state, and updates wait to finish installing. A restart clears all of it.',
      impact: 'Moderate',
      risk: 'Low — save open work first, then restart normally.',
      expected: 'Fresher memory, pending updates applied, small responsiveness improvement.',
      action: { type: 'restart-pc', label: 'Restart now' },
      severity: 'info',
    });
  }

  // 2. Disk nearly full — the single most common real slowdown cause.
  const disk = ctx.disks && ctx.disks.filesystems
    ? ctx.disks.filesystems.find((d) => d.mount === o.diskMount) || ctx.disks.filesystems[0]
    : null;
  if (disk && disk.size && disk.available != null) {
    const freePct = (disk.available / disk.size) * 100;
    if (freePct < 10) {
      recs.push({
        id: 'disk-full',
        title: `Your main drive is ${Math.round(100 - freePct)}% full — only ${gb(disk.available).toFixed(1)} GB free`,
        what: 'Windows needs free space for updates, the page file, and temporary files.',
        why: 'Below ~10% free, Windows slows down noticeably and updates can fail.',
        impact: 'High',
        risk: 'Low — freeing space is safe; start with large files you recognise.',
        expected: 'Faster updates, fewer slowdowns, room for the page file to work properly.',
        action: { type: 'open-storage', label: 'See what is using space' },
        severity: 'warning',
      });
    }
  }

  // 3. A single process using a lot of memory.
  for (const p of procs) {
    if (!p.memRss) continue;
    if (p.memRss > 1024 * 1024 * 1024 && !/^(svchost|system|registry)$/i.test(p.name)) {
      const name = p.name;
      const gbUsed = (p.memRss / 1024 ** 3).toFixed(1);
      const isBrowser = /^(chrome|firefox|msedge)\.exe$/i.test(name);
      recs.push({
        id: `heavy-${p.pid}`,
        title: `${name} is using ${gbUsed} GB of memory`,
        what: `One process is holding ${gbUsed} GB of RAM right now.`,
        why: isBrowser
          ? 'Browsers keep every open tab and extension in memory. Long sessions grow steadily.'
          : 'This app is holding a large working set. It may be normal for what it does — check what it is before closing it.',
        impact: 'Moderate',
        risk: isBrowser ? 'Low — your tabs restore on relaunch.' : 'Medium — only close it if you know what it is and have saved your work.',
        expected: isBrowser ? `Up to ~${gbUsed} GB of memory back.` : `Up to ~${gbUsed} GB of memory back if the app is closed.`,
        action: isBrowser
          ? { type: 'kill-process', pid: p.pid, name, label: `Restart ${name}` }
          : { type: 'inspect-process', pid: p.pid, name, label: 'Why is this running?' },
        severity: 'info',
      });
      break; // one heavy-process recommendation at a time
    }
  }

  // 4. Many startup items.
  if (ctx.startup && ctx.startup.available) {
    const enabled = ctx.startup.entries.filter((e) => e.enabled);
    if (enabled.length >= 8) {
      recs.push({
        id: 'startup-many',
        title: `${enabled.length} apps start with Windows`,
        what: 'Every one of these launches at sign-in and competes for CPU and disk.',
        why: 'Most apps add themselves to startup during install, whether you asked or not. Many are not needed immediately.',
        impact: 'Moderate — slower sign-in and a busier first minutes.',
        risk: 'Low — disabling a startup item does not uninstall anything; you can re-enable it any time.',
        expected: 'Faster sign-in, quieter first minutes after boot.',
        action: { type: 'open-startup', label: 'Review startup apps' },
        severity: 'info',
      });
    }
  }

  // 5. Sustained high CPU.
  if (o.cpuLoad != null && o.cpuLoad > 85) {
    const top = procs[0];
    recs.push({
      id: 'cpu-high',
      title: `CPU is at ${Math.round(o.cpuLoad)}% right now`,
      what: 'The processor is working near its limit.',
      why: top
        ? `The heaviest process right now is ${top.name}${top.cpu != null ? ` (${Math.round(top.cpu)}% CPU)` : ' (CPU reading unavailable)'}.`
        : 'No single process stands out — several apps are sharing the load.',
      impact: 'Moderate — apps may feel sluggish while this lasts.',
      risk: 'Low — check what is busy before closing anything.',
      expected: 'If the busy process is finished with its work, load drops back on its own.',
      action: top ? { type: 'inspect-process', pid: top.pid, name: top.name, label: 'Why is this running?' } : null,
      severity: 'info',
    });
  }

  // 6. Memory pressure.
  if (mem.total && mem.used != null) {
    const pct = (mem.used / mem.total) * 100;
    if (pct > 90) {
      recs.push({
        id: 'mem-pressure',
        title: `Memory is ${Math.round(pct)}% full`,
        what: 'Almost all RAM is in use, so Windows leans on the much slower page file.',
        why: 'Too many apps open at once, or one app holding a lot of memory.',
        impact: 'High — switching apps gets slow.',
        risk: 'Low — closing apps you are not using is safe.',
        expected: 'Snappier app switching once memory frees up.',
        action: { type: 'open-performance', label: 'See what is using memory' },
        severity: 'warning',
      });
    }
  }

  // 7. Battery health degraded (laptops).
  if (ctx.battery && ctx.battery.hasBattery && ctx.battery.healthPct != null && ctx.battery.healthPct < 70) {
    recs.push({
      id: 'battery-health',
      title: `Battery health is at ${ctx.battery.healthPct}% of its original capacity`,
      what: 'The battery now holds noticeably less charge than when it was new.',
      why: 'Lithium batteries wear with charge cycles and age. This is normal wear, not a fault.',
      impact: 'Moderate — shorter time away from the charger.',
      risk: 'None — this is information only; no action required.',
      expected: 'No fix from software. A replacement battery restores original runtime.',
      action: null,
      severity: 'info',
    });
  }

  // 8. High temperature.
  if (ctx.cpuDetail && ctx.cpuDetail.temperatureC != null && ctx.cpuDetail.temperatureC >= 85) {
    recs.push({
      id: 'cpu-hot',
      title: `CPU temperature is ${Math.round(ctx.cpuDetail.temperatureC)}°C`,
      what: 'The processor is running hot.',
      why: 'Heavy load, dust in vents/fans, or poor airflow. Sustained heat makes the CPU slow itself down to protect itself.',
      impact: 'Moderate — thermal throttling reduces performance.',
      risk: 'Low — check vents are clear and the PC has airflow. Never open a laptop you are not comfortable servicing.',
      expected: 'Cooler running and full speed restored if airflow is the cause.',
      action: null,
      severity: 'warning',
    });
  }

  // Nothing wrong? Say so — honestly, and only about what was checked.
  if (recs.length === 0) {
    if (measured.length === 0) {
      recs.push({
        id: 'could-not-check',
        title: "BamCoach couldn't check your PC right now",
        what: 'No telemetry was available in the latest check — CPU, memory, disk, startup, processes, battery and temperature all came back unreadable, so nothing could be judged.',
        why: 'BamCoach only speaks up when there is something real to say, and it will not call a PC healthy when it measured nothing.',
        impact: 'None',
        risk: 'None',
        expected: 'Try again in a moment — if this keeps happening, the telemetry itself needs looking at.',
        action: null,
        severity: 'info',
      });
    } else {
      recs.push({
        id: 'all-good',
        title: 'Everything looks healthy right now',
        what: `No problems found in the latest check — ${measured.join(', ')} ${measured.length === 1 ? 'looks' : 'look'} normal.`,
        why: 'BamCoach only speaks up when there is something real to say.',
        impact: 'None',
        risk: 'None',
        expected: 'Keep enjoying a healthy PC.',
        action: null,
        severity: 'success',
      });
    }
  }

  return recs;
}

module.exports = { evaluate };
