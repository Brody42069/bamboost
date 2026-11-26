'use strict';
/**
 * predictive.js — Predictive health timeline (AI Threat Shield #9).
 *
 * Unifies the SSD Health Forecaster, Battery Brain and fan signals
 * into one "What breaks next" timeline: every forecast is a DATE RANGE
 * with the evidence behind it, never a colour.
 *
 * How each forecast is made (all labelled as estimates):
 *  - DRIVE WORN OUT — from the SSD Forecaster's wear-per-hour slope:
 *    P50 = now + yearsLeft, P10 = now + yearsLeft × 0.6, P90 = now +
 *    yearsLeft × 1.6. The band is a rough uncertainty range around the
 *    slope, NOT a trained survival model (DriveSentinel's P10/P50/P90
 *    is the model to aim for; until one exists, the band is labelled
 *    as a slope projection).
 *  - DRIVE FULL — from the storage forecast's least-squares slope over
 *    recorded daily disk-free history (needs a week of data first).
 *  - BATTERY END OF LIFE — from health % and cycle count: wear per
 *    cycle = (100 − health%) / cycles; cycles left to 80% (the usual
 *    end-of-life definition) = (health% − 80) / wear-per-cycle. The
 *    date assumes roughly one full cycle a day — that assumption is
 *    stated, because BamBoost does not record cycles-per-day yet.
 *    Below 80% already = at end of life by that definition.
 *  - FAN FAILURE — from live temperature + fan-control probe. There is
 *    NO date here yet: BamBoost records no temperature history today,
 *    so it says so and starts recording from now (daily temp samples
 *    in the store). A sustained 90 °C+ reading is a "check the vents
 *    and the fan now" signal, not a forecast.
 *
 * A drive can still fail suddenly — every forecast says so. A date you
 * can plan around beats a red icon you cannot, but only if the date is
 * honest about how it was made.
 */

const ssd = require('./ssd');
const battery = require('./battery');
const fan = require('./fan');
const storage = require('./storage');

function addDays(date, days) {
  const d = new Date(date);
  d.setDate(d.getDate() + Math.round(days));
  return d;
}

function iso(d) { return d.toISOString().slice(0, 10); }

async function timeline(store) {
  const now = new Date();
  const items = [];
  const pending = [];

  // Drive wear (SSD Forecaster slope). Each source below is wrapped on
  // its own: one failed source used to kill the whole timeline, so the
  // user got nothing instead of the other forecasts plus a "pending"
  // entry saying why this one is missing.
  let ssdRes;
  try {
    ssdRes = await ssd.forecast();
  } catch (e) {
    // A failed source must not kill the whole timeline — report it as
    // pending with the reason and keep the other forecasts.
    ssdRes = { available: false, reason: 'Drive wear data could not be read: ' + (e && e.message ? e.message : 'unknown error') };
  }
  if (ssdRes.available) {
    for (const d of ssdRes.disks) {
      if (d.yearsLeft != null && d.yearsLeft > 0) {
        const days = d.yearsLeft * 365;
        items.push({
          id: 'drive-wear-' + d.name,
          what: 'Drive "' + d.name + '" wears out',
          earliest: iso(addDays(now, days * 0.6)),
          likely: iso(addDays(now, days)),
          latest: iso(addDays(now, days * 1.6)),
          confidence: 'estimate',
          evidence: [
            'Wear ' + (d.wearPct != null ? d.wearPct + '%' : 'unknown') + ' after ' + (d.powerOnHours != null ? d.powerOnHours.toLocaleString() + ' power-on hours' : 'unknown hours'),
            'Projected ' + d.yearsLeft + ' years left at the current wear rate',
            d.readErrors != null || d.writeErrors != null ? 'Read errors: ' + (d.readErrors ?? '—') + ' · Write errors: ' + (d.writeErrors ?? '—') : null,
          ].filter(Boolean),
          note: 'Slope projection, not a trained model. The band is wide on purpose — a drive can still fail suddenly, so keep backups current regardless.',
          action: 'Back it up',
          actionHint: 'Make sure your real backup is current — that is what saves you if the date is wrong.',
        });
      } else {
        pending.push({
          id: 'drive-wear-' + d.name,
          what: 'Drive "' + d.name + '" wears out',
          reason: d.verdict || 'Wear data is not exposed for this drive, so no remaining-life date can be projected.',
        });
      }
    }
  } else {
    pending.push({ id: 'drive-wear', what: 'Drive wears out', reason: ssdRes.reason });
  }

  // Drive full (storage forecast slope).
  const history = (store && store.data && store.data.diskHistory) || [];
  let fc;
  try {
    fc = storage.forecast(history);
  } catch (e) {
    fc = { ready: false, reason: 'Storage forecast could not be read: ' + (e && e.message ? e.message : 'unknown error') };
  }
  if (fc.ready && fc.daysLeft != null) {
    items.push({
      id: 'drive-full',
      what: 'Drive C: fills up',
      earliest: iso(addDays(now, fc.daysLeft * 0.8)),
      likely: iso(addDays(now, fc.daysLeft)),
      latest: iso(addDays(now, fc.daysLeft * 1.25)),
      confidence: 'estimate',
      evidence: ['Fill rate ' + (fc.slopeGBPerDay != null ? Math.abs(fc.slopeGBPerDay) + ' GB/day' : 'unknown') + ' from ' + history.length + ' days of recorded history'],
      note: 'A projection from real history — it changes if your habits change.',
      action: 'Free space',
      actionHint: 'Run the honest disk cleanup, or move big files to another drive.',
    });
  } else if (fc.ready) {
    pending.push({ id: 'drive-full', what: 'Drive fills up', reason: fc.verdict || 'Free space is stable or growing — no fill-up date to project.' });
  } else {
    pending.push({ id: 'drive-full', what: 'Drive fills up', reason: fc.reason });
  }

  // Battery end of life.
  let bat;
  try {
    bat = await battery.batteryInfo();
  } catch (e) {
    bat = { available: false, reason: 'Battery data could not be read: ' + (e && e.message ? e.message : 'unknown error') };
  }
  if (bat.available && bat.hasBattery) {
    if (bat.healthPct != null && bat.healthPct < 80) {
      items.push({
        id: 'battery-eol',
        what: 'Battery reaches end of life',
        earliest: iso(now), likely: iso(now), latest: iso(now),
        confidence: 'fact',
        evidence: ['Health ' + bat.healthPct + '% of original capacity' + (bat.cycleCount != null ? ' · ' + bat.cycleCount + ' cycles' : '')],
        note: 'By the usual definition (80% of original capacity), this battery is already at end of life. It is still safe to use — it just holds less charge.',
        action: 'Plan a replacement',
        actionHint: 'A replacement battery is the real fix here, not software.',
      });
    } else if (bat.healthPct != null && bat.cycleCount != null && bat.cycleCount > 50 && bat.healthPct < 100) {
      const wearPerCycle = (100 - bat.healthPct) / bat.cycleCount;
      const cyclesLeft = wearPerCycle > 0 ? (bat.healthPct - 80) / wearPerCycle : null;
      if (cyclesLeft != null && cyclesLeft > 0) {
        // One full cycle a day is the stated assumption.
        items.push({
          id: 'battery-eol',
          what: 'Battery reaches end of life (80% capacity)',
          earliest: iso(addDays(now, cyclesLeft * 0.7)),
          likely: iso(addDays(now, cyclesLeft)),
          latest: iso(addDays(now, cyclesLeft * 1.4)),
          confidence: 'estimate',
          evidence: ['Health ' + bat.healthPct + '% · ' + bat.cycleCount + ' cycles · wear about ' + wearPerCycle.toFixed(2) + '% per cycle'],
          note: 'Assumes roughly one full charge cycle a day. If you cycle less often, the date is later; more often, sooner.',
          action: 'Plan a replacement',
          actionHint: 'Start budgeting for a battery when the likely date gets close.',
        });
      } else {
        pending.push({ id: 'battery-eol', what: 'Battery reaches end of life', reason: 'Not enough wear measured yet to project a date.' });
      }
    } else {
      pending.push({ id: 'battery-eol', what: 'Battery reaches end of life', reason: bat.healthPct == null ? 'Battery health could not be read.' : 'Battery is at ' + bat.healthPct + '% with too few cycles recorded to project wear.' });
    }
  } else if (bat.available && !bat.hasBattery) {
    pending.push({ id: 'battery-eol', what: 'Battery reaches end of life', reason: 'This PC has no battery.' });
  } else {
    pending.push({ id: 'battery-eol', what: 'Battery reaches end of life', reason: bat.reason || 'Battery data could not be read.' });
  }

  // Fan failure — no date yet (no temperature history recorded).
  let fanRes = null;
  try {
    fanRes = await fan.probe();
  } catch (e) {
    pending.push({ id: 'fan-failure', what: 'Fan fails', reason: 'Fan data could not be read: ' + (e && e.message ? e.message : 'unknown error') });
  }
  const tempHistory = (store && store.data && store.data.tempHistory) || [];
  if (fanRes && fanRes.danger) {
    items.push({
      id: 'fan-failure',
      what: 'Fan or cooling problem — check now',
      earliest: iso(now), likely: iso(now), latest: iso(now),
      confidence: 'signal',
      evidence: ['CPU temperature ' + (fanRes.cpuTemp != null ? fanRes.cpuTemp + ' °C' : 'unknown') + ' — 90 °C+ is the danger line'],
      note: 'This is a signal, not a forecast: sustained heat means blocked vents, dried thermal paste or a dying fan. Clean the vents first; if temps stay high, the fan may need replacing.',
      action: 'Check cooling',
      actionHint: 'Clean the vents and check the fan spins freely.',
    });
  } else if (fanRes) {
    // fanRes null means probe() threw — its pending entry is already above.
    pending.push({
      id: 'fan-failure',
      what: 'Fan fails',
      reason: tempHistory.length >= 7
        ? 'No fan-failure signal in ' + tempHistory.length + ' days of recorded temperatures.'
        : 'No date yet — BamBoost records no temperature history today, so it cannot see a trend. Daily temperature samples start recording from now (' + tempHistory.length + ' day(s) so far).',
    });
  }

  items.sort((a, b) => a.likely.localeCompare(b.likely));
  return {
    available: true,
    items,
    pending,
    note: 'Every date here is an estimate from real measurements on this PC, with the method stated. A drive or battery can still fail suddenly — forecasts plan the replacement, backups save the data.',
  };
}

module.exports = { timeline };
