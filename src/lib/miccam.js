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
 * Windows permission toggle (same registry value Windows Settings writes):
 * setAppAccess() blocks/unblocks one app, setMasterAccess() the whole
 * capability — both verify the write by reading the value back, so a
 * block is never claimed without the value actually changing.
 * liveStatus() answers "mic/camera live RIGHT NOW" from the last-use
 * windows (liveNow is pure, so the classification is testable);
 * trayLabel() turns that into one short tray-menu line.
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

const { runPs } = require('./powershell');

// Only these exact words are ever a capability. Anything else is
// refused before it can reach the PowerShell command — a crafted value
// containing a quote could otherwise break out of the quoted string and
// run its own commands. 'location' is a real ConsentStore capability
// too, so it is allowed for a future caller; today only the first two
// are used.
const ALLOWED_CAPABILITIES = ['microphone', 'webcam', 'location'];

// The only values Windows Settings ever writes for a ConsentStore
// Value. Anything else is refused — writing an unknown value would
// leave the permission in a state Windows itself never produces.
const ALLOWED_ACCESS_VALUES = ['Allow', 'Deny'];

/**
 * Pure: is this registry key name safe to embed in a single-quoted
 * PowerShell string? Rejects quotes, $, backtick, semicolon and
 * control characters (any of which could break out of the string),
 * and anything absurdly long. NonPackaged keys are real exe paths
 * (C:\Program Files\...\zoom.exe) — those pass; a crafted key with
 * an apostrophe is refused honestly instead of escaped and hoped.
 */
function isSafeKeyName(name) {
  if (typeof name !== 'string') return false;
  const s = name.trim();
  if (!s || s.length > 260) return false;
  // eslint-disable-next-line no-control-regex
  if (/['"$`;]/.test(s) || /[\u0000-\u001F\u007F]/.test(s)) return false;
  return true;
}

async function accessHistory(capability) {
  if (!ALLOWED_CAPABILITIES.includes(capability)) {
    return { available: false, reason: `Unknown capability "${String(capability).slice(0, 50)}" — only microphone, webcam and location are allowed.` };
  }
  if (process.platform !== 'win32') return { available: false, reason: 'Mic/camera access history is a Windows feature.' };
  const base = `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\${capability}`;
  // Runs through the shared powershell.js shell (never a fresh
  // powershell.exe per poll — this is read every 5 minutes). The
  // collection is inlined, not a helper function, so no $script:
  // scoping is needed — the shared shell runs each snippet at the
  // top level, where a plain $apps variable is visible throughout.
  const ps = `
$base = '${base}'
$apps = @()
foreach ($k in (Get-ChildItem "Registry::$base" -ErrorAction SilentlyContinue)) {
  if ($k.PSChildName -eq 'NonPackaged') { continue }
  $vals = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
  $start = $null; $stop = $null
  if ($vals.LastUsedTimeStart) { $start = [DateTime]::FromFileTime($vals.LastUsedTimeStart).ToString('o') }
  if ($vals.LastUsedTimeStop) { $stop = [DateTime]::FromFileTime($vals.LastUsedTimeStop).ToString('o') }
  $apps += @{ App = $k.PSChildName; Value = $vals.Value; LastStart = $start; LastStop = $stop; Packaged = $true }
}
foreach ($k in (Get-ChildItem "Registry::$base\\NonPackaged" -ErrorAction SilentlyContinue)) {
  $vals = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
  $start = $null; $stop = $null
  if ($vals.LastUsedTimeStart) { $start = [DateTime]::FromFileTime($vals.LastUsedTimeStart).ToString('o') }
  if ($vals.LastUsedTimeStop) { $stop = [DateTime]::FromFileTime($vals.LastUsedTimeStop).ToString('o') }
  $apps += @{ App = $k.PSChildName; Value = $vals.Value; LastStart = $start; LastStop = $stop; Packaged = $false }
}
$apps | ConvertTo-Json -Depth 2 -Compress
`;
  const stdout = await runPs(ps);
  if (stdout == null) return { available: false, reason: `Could not read ${capability} access history.` };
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

const LIVE_RECENT_MS = 10 * 60 * 1000;

/**
 * Pure: is the mic / camera live RIGHT NOW, from one allHistory()
 * result? An app counts as live when Windows recorded a use that
 * started and never recorded it stopping (LastUsedTimeStart set,
 * LastUsedTimeStop empty). Honest limits, stated in the result:
 *   - The answer is only as fresh as the last poll — `checkedAt`
 *     says when. Between polls, an app can start or stop unseen.
 *   - A use that started long ago with no stop is `uncertain`, not
 *     `live`: it may still be running, or Windows may simply never
 *     have written the stop time. Only a start within the last 10
 *     minutes with no stop reads as `live`.
 *   - `unknown` means the history read itself failed — never "idle".
 * Returns { microphone: {state, apps, note}, webcam: {...},
 * checkedAt } where state is 'live' | 'uncertain' | 'idle' |
 * 'unknown' and apps are display names.
 */
function liveNow(history, nowMs) {
  const now = typeof nowMs === 'number' ? nowMs : Date.now();
  const checkedAt = new Date(now).toISOString();
  const cap = (h) => {
    if (!h || !h.available || !Array.isArray(h.apps)) {
      return { state: 'unknown', apps: [], note: (h && h.reason) || 'Access history could not be read.' };
    }
    const live = [];
    const uncertain = [];
    for (const a of h.apps) {
      if (!a.lastStart || a.lastStop) continue; // stopped, or never recorded
      const startedMs = new Date(a.lastStart).getTime();
      if (Number.isNaN(startedMs)) { uncertain.push(a.displayName || a.name); continue; }
      if (now - startedMs <= LIVE_RECENT_MS) live.push(a.displayName || a.name);
      else uncertain.push(a.displayName || a.name);
    }
    if (live.length) return { state: 'live', apps: live, note: `In use as of the last check at ${checkedAt}.` };
    if (uncertain.length) return { state: 'uncertain', apps: uncertain, note: 'A use started a while ago with no stop recorded — it may still be running, or Windows never wrote the stop time.' };
    return { state: 'idle', apps: [], note: 'No app has a use open as of the last check.' };
  };
  return { microphone: cap(history && history.microphone), webcam: cap(history && history.webcam), checkedAt };
}

/**
 * Live status in one call: reads the history fresh, then classifies
 * it. available:false only when BOTH reads failed; a single failed
 * read leaves that side `unknown` and the other side honest.
 */
async function liveStatus() {
  const h = await allHistory();
  const live = liveNow(h, Date.now());
  const available = !!(h.microphone && h.microphone.available) || !!(h.webcam && h.webcam.available);
  return {
    available,
    reason: available ? null : 'Mic/camera access history could not be read.',
    checkedAt: live.checkedAt,
    microphone: live.microphone,
    webcam: live.webcam,
    pollNote: 'Live means "in use at the last check" — the history is re-read on demand, not watched continuously.',
  };
}

/**
 * Pure: a short tray-menu / tooltip label for a liveStatus() result.
 * Never longer than a glance, and never claims more than the status
 * supports — an unknown side reads as "unknown", never "idle".
 */
function trayLabel(status) {
  // `available === false` means the read itself failed (liveStatus
  // shape). A liveNow() result carries no `available` field, so
  // only an explicit false counts as unknown here — otherwise a
  // live mic would read as "status unknown".
  if (!status || status.available === false) return 'Mic & camera: status unknown';
  const bits = [];
  for (const [key, label] of [['microphone', 'Mic'], ['webcam', 'Camera']]) {
    const s = status[key];
    if (!s) continue;
    if (s.state === 'live') bits.push(`${label} in use: ${s.apps.slice(0, 2).join(', ')}${s.apps.length > 2 ? ` +${s.apps.length - 2} more` : ''}`);
    else if (s.state === 'uncertain') bits.push(`${label} maybe in use: ${s.apps.slice(0, 2).join(', ')}`);
    else if (s.state === 'unknown') bits.push(`${label} unknown`);
  }
  if (!bits.length) return 'Mic & camera idle';
  return bits.join(' · ');
}

/** Read back one ConsentStore Value through the shared shell. */
async function readConsentValue(regPath) {
  const out = await runPs(`(Get-ItemProperty -Path 'Registry::${regPath}' -ErrorAction SilentlyContinue).Value`);
  if (out == null) return null;
  const v = String(out).trim();
  return v || null;
}

/**
 * One-click block / unblock for ONE app — the real Windows
 * permission toggle, the same registry value Windows Settings
 * writes (ConsentStore\<capability>\<app> Value = 'Allow' | 'Deny',
 * or ...\NonPackaged\<exe path> for classic desktop apps).
 *
 * `allow` true = Allow, false = Deny (block). The write is VERIFIED
 * by reading the value back: applied is only true when the re-read
 * matches, so a silent failure is never reported as a block. The
 * function never pretends to block without writing the value.
 * Note for the UI: an app that is already running may need a
 * restart before the new permission takes effect — Windows applies
 * it on next access, and some apps cache the old grant.
 */
async function setAppAccess(capability, appKey, allow) {
  if (!ALLOWED_CAPABILITIES.includes(capability)) {
    return { available: false, applied: false, reason: `Unknown capability "${String(capability).slice(0, 50)}" — only microphone, webcam and location are allowed.` };
  }
  if (!isSafeKeyName(appKey)) {
    return { available: false, applied: false, reason: 'That app could not be blocked: its registry name contains a character BamBoost refuses to write (quote, $ or similar). Nothing was changed.' };
  }
  if (typeof allow !== 'boolean') return { available: false, applied: false, reason: 'Block or allow was not specified.' };
  if (process.platform !== 'win32') return { available: false, applied: false, reason: 'Mic/camera permissions are a Windows feature.' };
  const value = allow ? 'Allow' : 'Deny';
  const base = `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\${capability}`;
  // The app key itself decides the subkey: NonPackaged keys are exe
  // paths (contain a backslash or drive colon), packaged keys are
  // package family names. A caller that already knows which it is
  // can pass a path starting with 'NonPackaged\\' explicitly.
  const sub = String(appKey).startsWith('NonPackaged\\') ? String(appKey) : (/[\\:]/.test(String(appKey)) ? `NonPackaged\\${appKey}` : String(appKey));
  const regPath = `${base}\\${sub}`;
  const out = await runPs(`Set-ItemProperty -Path 'Registry::${regPath}' -Name 'Value' -Value '${value}' -ErrorAction SilentlyContinue; 'DONE'`);
  if (out == null || !String(out).includes('DONE')) {
    return { available: false, applied: false, capability, app: String(appKey), allowed: allow, reason: 'The permission could not be written.' };
  }
  const back = await readConsentValue(regPath);
  if (back !== value) {
    return { available: true, applied: false, capability, app: String(appKey), allowed: allow, reason: `The write did not stick — Windows still reports "${back || 'no value'}". Nothing was changed.` };
  }
  return { available: true, applied: true, capability, app: String(appKey), allowed: allow, reason: null, note: allow ? null : 'Blocked. An app that is already running may need a restart before the block takes effect.' };
}

/**
 * Master block / unblock for a whole capability — the Value on the
 * capability key itself, the same switch as the master toggle in
 * Windows Settings → Privacy → Microphone / Camera. Same rules as
 * setAppAccess: validated inputs, verified by re-read, never a
 * claimed block without the write.
 */
async function setMasterAccess(capability, allow) {
  if (!ALLOWED_CAPABILITIES.includes(capability)) {
    return { available: false, applied: false, reason: `Unknown capability "${String(capability).slice(0, 50)}" — only microphone, webcam and location are allowed.` };
  }
  if (typeof allow !== 'boolean') return { available: false, applied: false, reason: 'Block or allow was not specified.' };
  if (process.platform !== 'win32') return { available: false, applied: false, reason: 'Mic/camera permissions are a Windows feature.' };
  const value = allow ? 'Allow' : 'Deny';
  const regPath = `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\${capability}`;
  const out = await runPs(`Set-ItemProperty -Path 'Registry::${regPath}' -Name 'Value' -Value '${value}' -ErrorAction SilentlyContinue; 'DONE'`);
  if (out == null || !String(out).includes('DONE')) {
    return { available: false, applied: false, capability, allowed: allow, reason: 'The permission could not be written.' };
  }
  const back = await readConsentValue(regPath);
  if (back !== value) {
    return { available: true, applied: false, capability, allowed: allow, reason: `The write did not stick — Windows still reports "${back || 'no value'}". Nothing was changed.` };
  }
  return { available: true, applied: true, capability, allowed: allow, reason: null, note: allow ? null : 'Blocked for every app. Apps already running may need a restart before the block takes effect.' };
}

module.exports = { accessHistory, allHistory, buildLog, ALLOWED_CAPABILITIES, MAX_LOG, LIVE_RECENT_MS, isSafeKeyName, liveNow, liveStatus, trayLabel, setAppAccess, setMasterAccess };
