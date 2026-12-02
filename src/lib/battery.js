'use strict';
/**
 * battery.js — Battery Brain.
 *
 * Real numbers from systeminformation (designed vs current capacity,
 * cycle count where the OS exposes it, health %). Plus honest guidance:
 * staying plugged in at 100% all day wears a lithium battery — BamBoost
 * says so and shows how long the battery has sat at full charge while
 * plugged in (tracked in the local store).
 *
 * Power plans: real Windows power plans via powercfg /list and
 * powercfg /setactive (GUID). Switching only happens when the user picks
 * a plan — never automatic, never silent.
 */

const { execFile } = require('child_process');
const telemetry = require('./telemetry');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 15000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function batteryInfo() {
  try {
    // One cached read (telemetry.getBattery, 30 s TTL) shared by
    // Battery Brain, the 60 s profile checker, the 5 min full-charge
    // tracker and the widget — instead of each of them running its
    // own si.battery() (a fresh powershell.exe each). Field-for-field
    // the same values as the old direct read, same units
    // (timeRemaining in minutes, as systeminformation reports it).
    // N36 contract: getBattery() returns null when the read itself
    // failed (unknown — never cached, next caller retries) and
    // { hasBattery: false } only when the read SUCCEEDED on a machine
    // with genuinely no battery. The two never share a shape.
    const bat = await telemetry.getBattery();
    if (!bat) return { available: false, reason: 'Could not read battery state.' };
    if (bat.reason) return { available: false, reason: bat.reason };
    if (!bat.hasBattery) return { available: true, hasBattery: false };
    return {
      available: true,
      hasBattery: true,
      percent: bat.percent,
      isCharging: bat.isCharging,
      acConnected: bat.acConnected,
      designedCapacity: bat.designedCapacity,
      maxCapacity: bat.maxCapacity,
      healthPct: bat.healthPct,
      cycleCount: bat.cycleCount,
      timeRemaining: bat.timeRemainingMin,
      model: bat.model || '',
    };
  } catch (e) {
    return { available: false, reason: e.message };
  }
}

function guidance(bat, fullChargeMinutes) {
  const tips = [];
  if (!bat.hasBattery) return tips;
  if (bat.healthPct != null && bat.healthPct < 80) {
    tips.push({ title: 'Battery health is below 80%', detail: `Your battery now holds about ${bat.healthPct}% of what it held when new. That's normal wear — but if the laptop dies quickly unplugged, a replacement battery is the real fix, not software.` });
  }
  if (bat.healthPct != null && bat.healthPct >= 80) {
    tips.push({ title: 'Battery health looks good', detail: `Holding about ${bat.healthPct}% of its original capacity.` });
  }
  if (bat.isCharging && bat.percent >= 99 && fullChargeMinutes >= 60) {
    tips.push({ title: 'Sitting at 100% while plugged in', detail: `The battery has been full and charging for about ${Math.round(fullChargeMinutes)} minutes. Lithium batteries wear faster when held at full charge all day. If you mostly use the laptop plugged in, unplugging for a while — or using your manufacturer's charge-limit setting if it has one — will slow the wear.` });
  }
  if (bat.cycleCount != null && bat.cycleCount > 500) {
    tips.push({ title: `High cycle count (${bat.cycleCount})`, detail: 'Most laptop batteries are rated for roughly 300–500 full cycles. Past that, capacity drops faster. This is wear, not damage — the battery is still safe to use.' });
  }
  return tips;
}

async function powerPlans() {
  if (process.platform !== 'win32') return { available: false, reason: 'Power plans are a Windows feature (powercfg).' };
  const { err, stdout } = await execFileP('powercfg', ['/list']);
  if (err) return { available: false, reason: 'Could not list power plans.' };
  const plans = [];
  for (const line of stdout.split('\n')) {
    const m = /Power Scheme GUID:\s*([0-9a-f-]+)\s*\(([^)]+)\)(\s*\*)?/i.exec(line);
    if (m) plans.push({ guid: m[1], name: m[2], active: !!m[3] });
  }
  return { available: true, plans };
}

async function setPowerPlan(guid, name) {
  if (process.platform !== 'win32') return { ok: false, error: 'Power plans are a Windows feature.' };
  const { err, stderr } = await execFileP('powercfg', ['/setactive', guid]);
  if (err) return { ok: false, error: (stderr || 'Failed to switch power plan. Try running BamBoost as administrator.').trim() };
  return { ok: true, name };
}

module.exports = { batteryInfo, guidance, powerPlans, setPowerPlan };
