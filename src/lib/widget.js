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

async function snapshot(store) {
  let sys = null;
  try { sys = await telemetry.getSystem(); } catch (e) { sys = null; }
  let mp = null;
  try { mp = await mempressure.sample(); } catch (e) { mp = null; }
  let bat = null;
  try { bat = await telemetry.getBattery(); } catch (e) { bat = null; }
  let net = null;
  try { net = await telemetry.getNetwork(); } catch (e) { net = null; }
  const shield = store && store.data && store.data.settings
    ? {
        behavioralShield: !!store.data.settings.behavioralShield,
        folderGuard: !!(store.data.settings.folderGuard || store.data.settings.ransomwareGuard),
      }
    : { behavioralShield: false, folderGuard: false };
  return {
    at: new Date().toISOString(),
    cpu: sys ? (sys.cpuLoad != null ? sys.cpuLoad : null) : null,
    memUsedPct: sys && sys.mem ? (sys.mem.usedPct != null ? sys.mem.usedPct : null) : null,
    hardFaultsPerSec: mp && mp.hardFaultsPerSec != null ? mp.hardFaultsPerSec : null,
    netUp: net && net.up != null ? net.up : null,
    netDown: net && net.down != null ? net.down : null,
    batteryPct: bat && bat.percent != null ? bat.percent : null,
    batteryCharging: bat ? !!bat.isCharging : null,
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

module.exports = { snapshot, settings };
