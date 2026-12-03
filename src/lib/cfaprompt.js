'use strict';
/**
 * cfaprompt.js — Controlled Folder Access prompt.
 *
 * The one-liner in Control Centre: "Offers to switch on Windows' own
 * protected-folders shield when it's off."
 *
 * What this file does:
 *   - readCfaState(): the REAL CFA state (Get-MpPreference) through
 *     the shared powershell.js shell — never a fresh powershell.exe
 *     per check (the prompt check runs every 5 minutes, so a fresh
 *     spawn each time would be the spawn storm all over again).
 *     Same shape as updates.controlledFolderAccess() so the two agree:
 *     { available, mode, enabled, label }.
 *   - promptDue(lastPromptAt, now): pure — the prompt is offered at
 *     most once per 24 hours, so it nags once a day at most, never
 *     every 5 minutes.
 *
 * What it does NOT do: it never switches CFA on by itself. The
 * offer is surfaced by main.js (timeline event + renderer push);
 * the actual switch is the existing guard:cfa-set handler, which
 * asks the user in a dialog first and only then calls
 * updates.setControlledFolderAccess(). When CFA is on, the check
 * says so and stays quiet. When the read fails, it says
 * "could not be read" — never "off", never "on".
 *
 * Honest limits: Get-MpPreference needs Windows Defender to be the
 * active antivirus. With a third-party AV in charge, Defender's
 * preference read fails and this reports "could not be read" — that
 * does not mean CFA is off, only that BamBoost cannot see it.
 *
 * BLOCKED ATTEMPTS (2026-12-02): readBlockedAttempts() counts real
 * CFA blocks from the Defender event log
 * (Microsoft-Windows-Windows Defender/Operational, Event ID 1123 =
 * "Controlled folder access blocked ...", 1124 = the audit-mode
 * near-miss). The count is capped (default 1,000 most recent) and
 * says so when it hits the cap. An unreadable log is
 * { available:false, reason } — never a 0 presented as a real count:
 * zero events in a readable log is a genuine 0, and the result says
 * which of the two it is.
 */

const { runPs } = require('./powershell');

const PROMPT_COOLDOWN_MS = 24 * 60 * 60 * 1000;

async function readCfaState() {
  if (process.platform !== 'win32') {
    return { available: false, reason: 'Controlled Folder Access is a Windows feature. This system is not Windows.' };
  }
  const out = await runPs('(Get-MpPreference).EnableControlledFolderAccess');
  if (out == null) return { available: false, reason: 'Controlled Folder Access status could not be read.' };
  const v = parseInt(String(out).trim(), 10);
  // M45 (same trap as updates.controlledFolderAccess): an unparseable
  // value is NaN, and NaN must be "unknown", never "Disabled".
  if (Number.isNaN(v)) return { available: false, reason: 'Controlled Folder Access status came back unreadable.' };
  // 0 = Disabled, 1 = Enabled, 2 = Audit mode.
  return {
    available: true,
    mode: v,
    enabled: v === 1,
    label: v === 1 ? 'Enabled — Windows blocks untrusted apps from changing files in Documents, Pictures, Desktop and other protected folders.'
      : v === 2 ? 'Audit mode — Windows logs blocked attempts but does not block them.'
      : 'Disabled — Windows is not guarding your folders against ransomware-style changes.',
  };
}

/**
 * Pure: is a CFA prompt due? True when there is no previous prompt
 * on record, when the stored value is not a readable date, or when
 * at least PROMPT_COOLDOWN_MS has passed since the last one.
 */
function promptDue(lastPromptAt, nowMs) {
  const now = typeof nowMs === 'number' ? nowMs : Date.now();
  if (!lastPromptAt) return true;
  const last = new Date(lastPromptAt).getTime();
  if (Number.isNaN(last)) return true;
  return now - last >= PROMPT_COOLDOWN_MS;
}

const CFA_LOG_NAME = 'Microsoft-Windows-Windows Defender/Operational';
const CFA_BLOCKED_EVENT_ID = 1123; // "Controlled folder access blocked ..."
const CFA_AUDIT_EVENT_ID = 1124;   // audit mode: would have blocked
const BLOCKED_MAX_EVENTS = 1000;

/**
 * Pure: parse the JSON the blocked-attempts query emits
 * ({ Blocked, BlockedLatest, Audit, AuditLatest }) into counts.
 * Non-numeric or missing counts are null (unreadable), never 0 —
 * the caller turns that into available:false.
 */
function parseBlockedAttempts(jsonText, maxEvents) {
  const max = typeof maxEvents === 'number' && maxEvents > 0 ? Math.floor(maxEvents) : BLOCKED_MAX_EVENTS;
  let obj = null;
  try { obj = JSON.parse(jsonText || 'null'); } catch (e) { return null; }
  if (!obj || typeof obj !== 'object') return null;
  const num = (v) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : null);
  const blocked = num(obj.Blocked);
  const audit = num(obj.Audit);
  if (blocked === null || audit === null) return null;
  const isoOrNull = (v) => (typeof v === 'string' && v && !Number.isNaN(new Date(v).getTime()) ? v : null);
  return {
    count: blocked,
    latest: isoOrNull(obj.BlockedLatest),
    auditCount: audit,
    auditLatest: isoOrNull(obj.AuditLatest),
    capped: blocked >= max || audit >= max,
    maxEvents: max,
  };
}

/**
 * Count real CFA blocked attempts from the Defender event log, via
 * the shared shell. Two reads: first the log itself must prove it
 * is readable (Get-WinEvent -ListLog) — only then does an empty
 * event query honestly mean "0 blocks". If the log cannot be read
 * (Defender not active, no permission, log missing), the result is
 * { available:false, reason } — never 0 dressed up as a count.
 * `opts.maxEvents` caps how many recent events are counted
 * (default 1,000); a hit cap reports capped:true, i.e. "at least
 * this many". No new loop owns this — the caller runs it on demand
 * (Security page / Monday digest), never on a schedule.
 */
async function readBlockedAttempts(opts) {
  const maxEvents = (opts && typeof opts.maxEvents === 'number' && opts.maxEvents > 0) ? Math.floor(opts.maxEvents) : BLOCKED_MAX_EVENTS;
  if (process.platform !== 'win32') {
    return { available: false, reason: 'Controlled Folder Access history is a Windows Defender feature.' };
  }
  const logOk = await runPs(`if ($null -ne (Get-WinEvent -ListLog '${CFA_LOG_NAME}' -ErrorAction SilentlyContinue)) { 'YES' } else { 'NO' }`);
  if (logOk == null || String(logOk).trim() !== 'YES') {
    return { available: false, reason: 'The Windows Defender event log could not be read — Defender may not be the active antivirus, or BamBoost has no permission to read the log.' };
  }
  const ps = `
$b = @(Get-WinEvent -FilterHashtable @{LogName='${CFA_LOG_NAME}'; Id=${CFA_BLOCKED_EVENT_ID}} -MaxEvents ${maxEvents} -ErrorAction SilentlyContinue)
$a = @(Get-WinEvent -FilterHashtable @{LogName='${CFA_LOG_NAME}'; Id=${CFA_AUDIT_EVENT_ID}} -MaxEvents ${maxEvents} -ErrorAction SilentlyContinue)
$bl = $null; if ($b.Count -gt 0) { $bl = ($b | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated.ToString('o') }
$al = $null; if ($a.Count -gt 0) { $al = ($a | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated.ToString('o') }
@{ Blocked = $b.Count; BlockedLatest = $bl; Audit = $a.Count; AuditLatest = $al } | ConvertTo-Json -Compress
`;
  const out = await runPs(ps);
  if (out == null) return { available: false, reason: 'The Defender event log query could not be run.' };
  const parsed = parseBlockedAttempts(out, maxEvents);
  if (!parsed) return { available: false, reason: 'The blocked-attempts count came back unreadable.' };
  return {
    available: true,
    at: new Date().toISOString(),
    logName: CFA_LOG_NAME,
    count: parsed.count,
    latest: parsed.latest,
    auditCount: parsed.auditCount,
    auditLatest: parsed.auditLatest,
    capped: parsed.capped,
    maxEvents: parsed.maxEvents,
    note: parsed.capped
      ? `Showing the most recent ${parsed.maxEvents} events per type — the true total may be higher.`
      : (parsed.count === 0 ? 'No blocked attempts recorded in the Defender event log.' : null),
  };
}

module.exports = { readCfaState, promptDue, PROMPT_COOLDOWN_MS, readBlockedAttempts, parseBlockedAttempts, CFA_LOG_NAME, CFA_BLOCKED_EVENT_ID, CFA_AUDIT_EVENT_ID, BLOCKED_MAX_EVENTS };
