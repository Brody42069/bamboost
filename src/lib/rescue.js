'use strict';
/**
 * rescue.js — Rescue Mode.
 *
 * Reads the real Windows error logs and explains them in plain English:
 *   - Application + System event logs (Get-WinEvent, Error/Critical, recent)
 *   - Reliability records (Win32_ReliabilityRecords) — app crashes,
 *     Windows failures, misc failures, with real timestamps.
 *
 * Explanations come from a small dictionary of well-known event IDs.
 * Anything not in the dictionary gets an honest "I don't know what's
 * causing this yet" instead of a guessed diagnosis.
 *
 * Safe fixes offered are only things that cannot make the PC worse:
 * restart the PC, run System File Checker (sfc /scannow, with confirm),
 * check for Windows updates. BamBoost never edits the registry or
 * deletes system files as a "fix".
 */

const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 60000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

const EXPLAIN = {
  1000: { what: 'An app crashed', detail: 'A program stopped working unexpectedly. Usually a bug in that app, or a bad update. Updating or reinstalling the app normally fixes it.' },
  1001: { what: 'Windows hit a serious error (blue screen report)', detail: 'Windows recovered from a crash and wrote a report. Often a driver or hardware issue — check the date and whether it repeats.' },
  41: { what: 'The PC lost power or restarted without shutting down', detail: 'The system rebooted without a clean shutdown. Usually a power cut, a forced restart, or a crash. If it keeps happening, check the power supply and overheating.' },
  6008: { what: 'Unexpected shutdown', detail: 'Windows noticed the last shutdown was unexpected — same family as Event 41.' },
  7000: { what: 'A service failed to start', detail: 'A background Windows service could not start. Often harmless after an update; if the same service keeps failing, its program may need a reinstall.' },
  7001: { what: 'A service depends on another service that failed', detail: 'A knock-on failure — find the first service that failed, not this one.' },
  10010: { what: 'A system component timed out (DCOM)', detail: 'A Windows component took too long to respond. Usually harmless one-offs.' },
  1014: { what: 'DNS could not resolve a name', detail: 'The PC asked the network for a website or server address and got no answer. Usually a network or DNS hiccup, not a PC problem.' },
  10016: { what: 'A permission warning (DCOM)', detail: 'A program tried to use a Windows feature without the right permission. Almost always harmless noise — Microsoft documents this as safe to ignore.' },
  55: { what: 'A file system problem was found', detail: 'Windows found a problem with the file system on a drive. Run a disk check — this one is worth acting on.' },
  154: { what: 'A disk reported an I/O error', detail: 'A drive had trouble reading or writing. If it repeats, back up that drive — it may be failing.' },
  153: { what: 'A disk reported an I/O error', detail: 'A drive had trouble reading or writing. If it repeats, back up that drive — it may be failing.' },
  4101: { what: 'The graphics driver stopped responding and recovered', detail: 'The display driver crashed and Windows restarted it. Usually a driver bug — updating the graphics driver normally fixes it.' },
};

function explainEvent(id, source) {
  if (EXPLAIN[id]) return EXPLAIN[id];
  return { what: `Event ${id} from ${source || 'Windows'}`, detail: "I don't know what's causing this yet. This event isn't one BamBoost recognizes, so it won't guess. Look the event ID up, or ask in the forum — don't let any tool sell you a fix for an unknown error." };
}

/** Coerce an IPC-supplied day count into a safe number, or null if it is not one. */
function validDays(days, fallback) {
  if (days == null) return fallback;
  if (typeof days !== 'number' && typeof days !== 'string') return null;
  if (typeof days === 'string' && days.trim() === '') return null;
  const d = Number(days);
  if (!Number.isFinite(d) || d < 0 || d > 3650) return null;
  return d;
}

async function recentErrors(days) {
  if (process.platform !== 'win32') return { available: false, reason: 'Event Viewer logs are a Windows feature.' };
  const d = validDays(days, 7);
  if (d == null) return { available: false, reason: 'The number of days to look back must be a number between 0 and 3650.' };
  const ps = `
$start = (Get-Date).AddDays(-${d})
$evts = Get-WinEvent -FilterHashtable @{ LogName='System','Application'; Level=1,2; StartTime=$start } -MaxEvents 100 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, LevelDisplayName, LogName, ProviderName, Message
$evts | ConvertTo-Json -Depth 3 -Compress
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 60000);
  if (err) return { available: false, reason: 'Could not read the event logs.' };
  try {
    // Empty output means "nothing found", not an error (a clean PC has
    // no recent errors). ConvertTo-Json emits nothing for zero rows.
    let arr = JSON.parse(stdout || '[]');
    if (!arr) return { available: true, events: [] };
    if (!Array.isArray(arr)) arr = [arr];
    return {
      available: true,
      events: arr.map((e) => {
        const ex = explainEvent(e.Id, e.ProviderName);
        return {
          time: e.TimeCreated, id: e.Id, level: e.LevelDisplayName,
          log: e.LogName, source: e.ProviderName,
          message: (e.Message || '').slice(0, 300),
          what: ex.what, detail: ex.detail, known: !!EXPLAIN[e.Id],
        };
      }),
    };
  } catch (e) {
    return { available: false, reason: 'Event log data came back unreadable.' };
  }
}

async function reliability(days) {
  if (process.platform !== 'win32') return { available: false, reason: 'Reliability Monitor data is a Windows feature.' };
  const d = validDays(days, 7);
  if (d == null) return { available: false, reason: 'The number of days to look back must be a number between 0 and 3650.' };
  const ps = `
$start = (Get-Date).AddDays(-${d})
Get-CimInstance Win32_ReliabilityRecords | Where-Object { $_.TimeGenerated -ge $start } | Sort-Object TimeGenerated -Descending | Select-Object -First 50 TimeGenerated, SourceName, EventIdentifier, ProductName, Message | ConvertTo-Json -Depth 2 -Compress
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 60000);
  if (err) return { available: false, reason: 'Could not read reliability records.' };
  try {
    // Empty output means "nothing found", not an error.
    let arr = JSON.parse(stdout || '[]');
    if (!arr) return { available: true, records: [] };
    if (!Array.isArray(arr)) arr = [arr];
    return {
      available: true,
      records: arr.map((r) => {
        const ex = explainEvent(r.EventIdentifier, r.SourceName);
        return { time: r.TimeGenerated, source: r.SourceName, id: r.EventIdentifier, product: r.ProductName || '', message: (r.Message || '').slice(0, 300), what: ex.what, detail: ex.detail, known: !!EXPLAIN[r.EventIdentifier] };
      }),
    };
  } catch (e) {
    return { available: false, reason: 'Reliability data came back unreadable.' };
  }
}

async function runSfc() {
  // sfc /scannow — safe, built-in, read-only repair. Needs admin.
  if (process.platform !== 'win32') return { ok: false, error: 'System File Checker is a Windows tool.' };
  const { err, stdout, stderr } = await execFileP('sfc', ['/scannow'], 600000);
  const out = (stdout + '\n' + stderr).trim();
  if (err && !/Windows Resource Protection/i.test(out)) {
    return { ok: false, error: 'sfc did not complete: ' + out.slice(-300) };
  }
  return { ok: true, output: out.slice(-1500) };
}

module.exports = { recentErrors, reliability, runSfc, explainEvent, validDays };
