'use strict';
/**
 * miccam.js — Mic / Camera Guard with history.
 *
 * A live indicator plus a full log of every app that accessed your mic
 * or camera, with one-click block.
 *
 * Real data (Windows): the ConsentStore keeps, per app, the last time it
 * used the capability — registry values LastUsedTimeStart / LastUsedTimeStop
 * under HKCU\...\CapabilityAccessManager\ConsentStore\<capability>\<app>.
 * Those FILETIME values are real access history. Block is the real
 * Windows permission toggle (same registry value Windows Settings writes).
 *
 * Two things the first version missed, fixed here:
 *   - Packaged (Store) apps live directly under the capability key, but
 *     classic desktop apps (Zoom, Chrome, OBS, ...) live under the
 *     NonPackaged subkey — one child key per exe path. Skipping
 *     NonPackaged hid most real mic/camera users, so it is enumerated
 *     too. Its display name is the exe file name from the key path —
 *     a derivation from the real key, never a guessed app name.
 *   - ConsentStore keeps only the LAST use per app. buildLog() folds
 *     each poll into a persisted log (store.miccamLog) so uses are not
 *     lost when the next use overwrites the timestamp: a new entry is
 *     added only when an app's LastUsedTimeStart is one the log has
 *     not seen. A use that starts and ends between two polls is still
 *     collapsed to one entry — the log says that plainly.
 *
 * Catch, stated honestly: Windows doesn't log every access perfectly.
 * Where the record is incomplete, the UI says "access may have happened
 * — Windows doesn't log this one" instead of inventing a log entry.
 */

const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

// Only these exact words are ever a capability. Anything else is
// refused before it can reach the PowerShell command — a crafted value
// containing a quote could otherwise break out of the quoted string and
// run its own commands. 'location' is a real ConsentStore capability
// too, so it is allowed for a future caller; today only the first two
// are used.
const ALLOWED_CAPABILITIES = ['microphone', 'webcam', 'location'];

async function accessHistory(capability) {
  if (!ALLOWED_CAPABILITIES.includes(capability)) {
    return { available: false, reason: `Unknown capability "${String(capability).slice(0, 50)}" — only microphone, webcam and location are allowed.` };
  }
  if (process.platform !== 'win32') return { available: false, reason: 'Mic/camera access history is a Windows feature.' };
  const base = `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\${capability}`;
  const ps = `
$base = '${base}'
$out = @()
function Add-App($k, $packaged) {
  $vals = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
  $start = $null; $stop = $null
  if ($vals.LastUsedTimeStart) { $start = [DateTime]::FromFileTime($vals.LastUsedTimeStart).ToString('o') }
  if ($vals.LastUsedTimeStop) { $stop = [DateTime]::FromFileTime($vals.LastUsedTimeStop).ToString('o') }
  $script:out += @{ App = $k.PSChildName; Value = $vals.Value; LastStart = $start; LastStop = $stop; Packaged = $packaged }
}
foreach ($k in (Get-ChildItem "Registry::$base" -ErrorAction SilentlyContinue)) {
  if ($k.PSChildName -eq 'NonPackaged') { continue }
  Add-App $k $true
}
foreach ($k in (Get-ChildItem "Registry::$base\\NonPackaged" -ErrorAction SilentlyContinue)) {
  Add-App $k $false
}
$out | ConvertTo-Json -Depth 2 -Compress
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 30000);
  if (err) return { available: false, reason: `Could not read ${capability} access history.` };
  try {
    let arr = JSON.parse(stdout);
    if (!arr) return { available: true, capability, apps: [] };
    if (!Array.isArray(arr)) arr = [arr];
    return {
      available: true, capability,
      apps: arr.map((a) => {
        // NonPackaged keys are exe paths (C:\...\zoom.exe). The display
        // name is the file name from that real path — a derivation,
        // never a guessed app name. Packaged keys are package names.
        const packaged = a.Packaged !== false;
        const displayName = packaged ? a.App : String(a.App || '').split(/[\\/]/).pop() || a.App;
        return {
          name: a.App,
          displayName,
          packaged,
          allowed: a.Value === 'Allow',
          lastStart: a.LastStart || null,
          lastStop: a.LastStop || null,
          used: !!(a.LastStart || a.LastStop),
        };
      }),
      note: 'Windows logs the last use per app. It does not log every single access — an app with no timestamp may still have used the device; Windows just didn\'t record it.',
    };
  } catch (e) {
    return { available: false, reason: 'Access history came back unreadable.' };
  }
}

async function allHistory() {
  const [mic, cam] = await Promise.all([accessHistory('microphone'), accessHistory('webcam')]);
  return { microphone: mic, webcam: cam };
}

const MAX_LOG = 500;

/**
 * Pure: fold a fresh ConsentStore history into the persisted access
 * log (store.miccamLog). One entry per (device, app, lastStart) —
 * Windows only keeps the last use per app, so a use is new only
 * when its LastUsedTimeStart is one the log has not seen. If the
 * same use is still in the log with no stop time and the fresh read
 * now has one, the stop time is filled in — the entry is updated,
 * not duplicated.
 *
 * An entry is `attributed: false` with app null only when a use was
 * recorded but no app name could be read at all — in practice the
 * registry key always names the app, but the shape refuses to guess.
 * Apps with no timestamp produce no entry: Windows recorded no use,
 * and the log never invents one.
 *
 * Returns { log, added } — `log` capped at MAX_LOG (oldest fall off),
 * `added` the entries this poll contributed.
 */
function buildLog(prevLog, history, nowIso) {
  const log = Array.isArray(prevLog) ? [...prevLog] : [];
  const byKey = new Map(log.map((e) => [`${e.device}|${e.app || ''}|${e.at}`, e]));
  const added = [];
  const caps = [['microphone', history && history.microphone], ['webcam', history && history.webcam]];
  for (const [device, cap] of caps) {
    if (!cap || !cap.available || !Array.isArray(cap.apps)) continue;
    for (const a of cap.apps) {
      if (!a.lastStart) continue; // Windows recorded no use — nothing to log.
      const key = `${device}|${a.name || ''}|${a.lastStart}`;
      const existing = byKey.get(key);
      if (existing) {
        if (!existing.stopped && a.lastStop) existing.stopped = a.lastStop;
        continue;
      }
      const entry = {
        app: a.name || null,
        displayName: a.displayName || a.name || null,
        device,
        at: a.lastStart,
        stopped: a.lastStop || null,
        attributed: !!a.name,
        source: a.packaged === false ? 'nonpackaged' : 'packaged',
        loggedAt: nowIso || new Date().toISOString(),
      };
      log.push(entry);
      byKey.set(key, entry);
      added.push(entry);
    }
  }
  return { log: log.slice(-MAX_LOG), added };
}

module.exports = { accessHistory, allHistory, buildLog, ALLOWED_CAPABILITIES, MAX_LOG };
