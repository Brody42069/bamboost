'use strict';
/**
 * widget.js — Always-on desktop widget (next wave).
 *
 * The widget is a small always-on-top window (created in main.js)
 * showing live CPU, RAM, network and battery without opening the
 * main app. This module is the data side: a light snapshot the
 * widget polls every 2 seconds, plus the widget's settings.
 *
 * Deliberately small: one snapshot, no history, no charts. The
 * widget is a glance, not a dashboard. It is toggleable in the
 * Control Centre and in Settings, off by default (a window that
 * sits on top of everything is a choice, not a default).
 *
 * The widget shows the same honest numbers as the main app: CPU load,
 * memory pressure (hard faults/sec when Windows exposes it), network
 * up/down, battery %, and the current Shield status. If a value is
 * not available, the widget says "—" rather than inventing one.
 */

const telemetry = require('./telemetry');
const mempressure = require('./mempressure');

// Adaptive cadence (perf sprint, 2026-12-02): how often the main
// process pushes a fresh snapshot to the widget window. While the
// machine is in use the widget is a live glance — every 2 s. Once
// the machine has sat without input for 10 minutes, nobody is
// looking at it, so 30 s is plenty; the snapshot itself is only
// cached reads (system 10 min, battery 30 s, network 5 s), so the
// saving is the IPC round-trip + render + timer wakeup, not spawns.
// main.js owns the visibility check (minimised/hidden widget gets no
// push at all); this function only maps idle time to a gap.
const WIDGET_IDLE_MS = 10 * 60 * 1000;
function snapshotGapMs(idleSec) {
  return (idleSec || 0) * 1000 >= WIDGET_IDLE_MS ? 30000 : 2000;
}

// M51: the old snapshot() awaited telemetry, memory, battery and
// network one after another with no timeout — one hung source stalled
// the 2-second widget refresh and the intervals piled up. All four
// now run at once, each capped at 5 s (a timed-out source reads as
// unknown, never as a stall), so a snapshot always finishes in ~5 s.
//
// Wrong-fields fix (perf sprint, 2026-12-02): the old snapshot read
// its CPU/memory lines off getSystem(), which returns neither field
// (system/os/cpu-brand only) — so CPU and memory were always null —
// and it called mempressure.sample(), which does not exist
// (mempressure exports snapshot()). That call threw on every
// snapshot, so the whole snapshot rejected and the widget showed
// nothing at all, on either update path. The live numbers come from
// getOverview() (cpuLoad, memUsed/memTotal, 1.5 s cache — the same
// read the dashboard tick uses) and mempressure.snapshot()
// (hardFaultsPerSec, 5 s cache). The network lines had the same
// class of bug: getNetwork() returns upBps/downBps, not up/down.
function withTimeout(promise, ms) {
  return Promise.race([
    Promise.resolve(promise).catch(() => null),
    new Promise((resolve) => setTimeout(() => resolve(null), ms)),
  ]);
}

async function snapshot(store) {
  const [ov, mp, bat, net] = await Promise.all([
    withTimeout(telemetry.getOverview(), 5000),
    withTimeout(mempressure.snapshot(), 5000),
    withTimeout(telemetry.getBattery(), 5000),
    withTimeout(telemetry.getNetwork(), 5000),
  ]);
  const shield = store && store.data && store.data.settings
    ? {
        behavioralShield: !!store.data.settings.behavioralShield,
        // M51: the old code read a guard key that does not exist in
        // the store — the real key is `folderGuard` (store.js).
        folderGuard: !!store.data.settings.folderGuard,
      }
    : { behavioralShield: false, folderGuard: false };
  return {
    at: new Date().toISOString(),
    cpu: ov ? (ov.cpuLoad != null ? ov.cpuLoad : null) : null,
    memUsedPct: ov && ov.memTotal ? Math.round((ov.memUsed / ov.memTotal) * 100) : null,
    hardFaultsPerSec: mp && mp.hardFaultsPerSec != null ? mp.hardFaultsPerSec : null,
    netUp: net && net.upBps != null ? net.upBps : null,
    netDown: net && net.downBps != null ? net.downBps : null,
    batteryPct: bat && bat.hasBattery ? (bat.percent != null ? bat.percent : null) : null,
    batteryCharging: bat && bat.hasBattery ? !!bat.isCharging : null,
    shield,
  };
}

function settings(store) {
  const s = (store && store.data && store.data.settings) || {};
  return {
    enabled: !!s.desktopWidget,
    alwaysOnTop: s.widgetAlwaysOnTop !== false,
    position: (store && store.data && store.data.widgetPosition) || { x: null, y: null },
  };
}

module.exports = { snapshot, settings, snapshotGapMs, WIDGET_IDLE_MS };
