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

module.exports = { readCfaState, promptDue, PROMPT_COOLDOWN_MS };
