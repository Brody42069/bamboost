'use strict';
/**
 * ssd.js — SSD Health Forecaster.
 *
 * Tells you how long your drive has left, in plain English — "about 4
 * more years at your current use" — and warns months before failure.
 *
 * Real data (Windows): Get-StorageReliabilityCounter gives wear level
 * (%), power-on hours, read/write error counts, and temperature for each
 * physical disk. systeminformation's diskLayout gives SMART status as a
 * second signal. The projection is wear-per-hour × hours used → years
 * left at the current rate, and is ALWAYS labelled an estimate: a drive
 * can still fail suddenly, and the feature says that plainly.
 *
 * If wear data isn't exposed (some drives, some controllers), BamBoost
 * reports what it can and says the rest is "Not available" — it never
 * invents a lifespan.
 */

const { execFile } = require('child_process');
const si = require('systeminformation');
const { timedSi } = require('./telemetry');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 60000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function forecast() {
  const disks = [];
  // Signal 1: systeminformation SMART status.
  let layout = [];
  try { layout = await timedSi(si.diskLayout()); } catch (e) { /* ignore */ }

  if (process.platform === 'win32') {
    const ps = `
Get-PhysicalDisk | ForEach-Object {
  $c = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
  @{ DeviceId = $_.DeviceId; FriendlyName = $_.FriendlyName; MediaType = $_.MediaType.ToString(); SizeGB = [math]::Round($_.Size / 1GB, 1);
     Wear = if ($c) { $c.Wear } else { $null }; PowerOnHours = if ($c) { $c.PowerOnHours } else { $null };
     Temperature = if ($c) { $c.Temperature } else { $null };
     ReadErrors = if ($c) { $c.ReadErrorsTotal } else { $null }; WriteErrors = if ($c) { $c.WriteErrorsTotal } else { $null } }
} | ConvertTo-Json -Depth 2 -Compress
`;
    const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 60000);
    if (!err) {
      try {
        let arr = JSON.parse(stdout);
        if (!arr) arr = [];
        if (!Array.isArray(arr)) arr = [arr];
        for (const d of arr) {
          const wear = d.Wear != null ? d.Wear : null;
          const hours = d.PowerOnHours != null ? d.PowerOnHours : null;
          let yearsLeft = null, verdict = null;
          if (wear != null && wear > 0 && hours != null && hours > 100) {
            // M28: wear over 100% used to give a negative "years left" —
            // a worn-out drive has 0 years left, not minus two.
            const wearClamped = Math.min(wear, 100);
            const wearPerHour = wearClamped / hours;
            const hoursLeft = (100 - wearClamped) / wearPerHour;
            yearsLeft = Math.max(0, Math.round((hoursLeft / 24 / 365) * 10) / 10);
            verdict = wear >= 90 ? 'Replace this drive soon — it is nearly worn out.'
              : wear >= 70 ? 'This drive is wearing down. Start planning a replacement within the year and make sure your backups are current.'
              : yearsLeft < 2 ? 'Under two years left at your current use — keep backups current.'
              : 'Healthy — years of life left at your current use.';
          } else if (wear === 0) {
            verdict = 'No measurable wear yet — the drive is essentially new, or wear reporting is not exposed.';
          } else if (wear != null && wear > 0) {
            // M28: a little wear with too few power-on hours to project
            // from used to leave the verdict blank entirely.
            verdict = 'A little wear so far, but too few power-on hours to project a lifespan yet — check again after the drive has run longer.';
          } else {
            verdict = 'Wear data is not exposed for this drive, so BamBoost cannot project its remaining life. The SMART status below is the only signal available.';
          }
          // M28: the SMART map built above was never used, so the
          // Windows branch always reported no SMART status. Match the
          // drive by model name (FriendlyName) against the layout data;
          // no match means genuinely unknown, not "no SMART".
          const layoutMatch = layout.find((l) => (l.name || '').trim().toLowerCase() === (d.FriendlyName || '').trim().toLowerCase());
          disks.push({
            name: d.FriendlyName || ('Disk ' + d.DeviceId),
            mediaType: d.MediaType, sizeGB: d.SizeGB,
            wearPct: wear, powerOnHours: hours,
            temperatureC: d.Temperature, readErrors: d.ReadErrors, writeErrors: d.WriteErrors,
            yearsLeft, verdict,
            smartStatus: layoutMatch ? layoutMatch.smartStatus : null,
          });
        }
      } catch (e) { /* fall through to layout-only data */ }
    }
  }

  // Fallback / supplement: systeminformation layout data.
  if (!disks.length) {
    for (const d of layout) {
      disks.push({
        name: d.name || d.device || 'Unknown drive',
        mediaType: d.type || '', sizeGB: d.size ? Math.round(d.size / 1024 ** 3 * 10) / 10 : null,
        wearPct: null, powerOnHours: null, temperatureC: null,
        readErrors: null, writeErrors: null, yearsLeft: null,
        verdict: 'Wear data is not exposed for this drive, so BamBoost cannot project its remaining life. The SMART status below is the only signal available.',
        smartStatus: d.smartStatus,
      });
    }
  }
  if (!disks.length) {
    return { available: false, reason: 'No disk health data could be read on this system.' };
  }
  return {
    available: true,
    disks,
    note: 'Projections are estimates from your actual wear rate, not a generic guess. A drive can still fail suddenly — keep backups current regardless of what this says.',
  };
}

module.exports = { forecast };
