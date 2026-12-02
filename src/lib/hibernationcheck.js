'use strict';
/**
 * hibernationcheck.js — Hibernation availability check (Control
 * Centre: hibernationCheck, Power & Battery).
 *
 * The honest one-line check: `powercfg /a` says, in one line, whether
 * Hibernate is available — and when it is not, the line underneath
 * gives the real reason (e.g. "Hibernation has not been enabled.").
 * This module runs it through the persistent PowerShell shell
 * (powershell.runPs — no fresh powershell.exe per check) and parses
 * the real output. It never guesses:
 *   - powercfg gives no answer  -> available: false, reason says so
 *   - Hibernate in the "not available" section -> supported: false
 *     with powercfg's own reason line
 *   - Hibernate not listed at all -> supported: false, reason says so
 *   - free disk < RAM -> spaceOk: false, with the real numbers
 *
 * Return shape matches hibernate.availability() (and the renderer's
 * loadHibernate), so the Power page needs no change to read it:
 *   { available, hibernateSupported, ramGB, freeGB, spaceOk, reason }
 * where `available` means the check itself succeeded.
 *
 * hibernate.availability() keeps its job as the pre-flight check
 * inside hibernateNow(); this module is the surfaced, toggle-gated
 * check the user sees. The toggle check
 * (settings.hibernationCheck === false) lives in the IPC handler in
 * main.js.
 */

/**
 * Parse raw `powercfg /a` output.
 *
 * powercfg lists states under two headers — "The following sleep
 * states are available on this system:" and "The following sleep
 * states are not available on this system:". A state line is indented
 * one level; its reason (when unavailable) is indented one level
 * further on the lines beneath it. So: find the Hibernate line in the
 * unavailable section and take the deeper-indented lines under it as
 * the reason. (The same section-split trick hibernate.js uses — the
 * word "not available" never appears on the Hibernate line itself.)
 */
function parsePowercfgA(out) {
  const text = out || '';
  const lines = text.split(/\r?\n/);
  const headerIdx = lines.findIndex((l) => /not available/i.test(l));
  const availableLines = headerIdx === -1 ? lines : lines.slice(0, headerIdx);
  const unavailableLines = headerIdx === -1 ? [] : lines.slice(headerIdx + 1);

  const indentOf = (line) => (line.match(/^\s*/) || [''])[0].length;
  const inAvailable = availableLines.some((l) => /hibernate/i.test(l));
  const unIdx = unavailableLines.findIndex((l) => /^\s*hibernate\b/i.test(l));

  if (inAvailable && unIdx === -1) {
    return { hibernateSupported: true, reason: null };
  }
  if (unIdx !== -1) {
    // Reason = deeper-indented lines directly under the Hibernate line.
    const baseIndent = indentOf(unavailableLines[unIdx]);
    const reasonLines = [];
    for (let i = unIdx + 1; i < unavailableLines.length; i += 1) {
      const line = unavailableLines[i];
      if (!line.trim()) break;
      if (indentOf(line) <= baseIndent) break;
      reasonLines.push(line.trim());
    }
    return {
      hibernateSupported: false,
      reason: reasonLines.length
        ? reasonLines.join(' ')
        : 'Hibernation is listed as not available, but powercfg gave no reason.',
    };
  }
  return {
    hibernateSupported: false,
    reason: 'powercfg did not list Hibernate at all — this PC may not support hibernation.',
  };
}

/**
 * Run the check.
 *   runPs: powershell.runPs (injected, so tests can pass a stub).
 *   disk: { ramGB, freeGB } | null — from telemetry (getOverview mem +
 *     getDisks); null when the disk read failed, and then spaceOk is
 *     null ("unknown"), never guessed.
 */
async function check(runPs, disk) {
  if (typeof runPs !== 'function') {
    return { available: false, reason: 'No PowerShell helper was provided to run the check.' };
  }
  const out = await runPs('powercfg /a', { timeoutMs: 10000 });
  if (out == null) {
    return { available: false, reason: 'Could not read hibernation state — powercfg gave no answer.' };
  }
  const parsed = parsePowercfgA(out);
  const ramGB = disk && disk.ramGB != null ? Math.round(disk.ramGB * 10) / 10 : null;
  const freeGB = disk && disk.freeGB != null ? Math.round(disk.freeGB * 10) / 10 : null;
  const spaceOk = ramGB != null && freeGB != null ? freeGB >= ramGB : null;
  return {
    available: true,
    hibernateSupported: parsed.hibernateSupported,
    ramGB,
    freeGB,
    spaceOk,
    reason: !parsed.hibernateSupported ? parsed.reason
      : spaceOk === false ? `Not enough free disk space: hibernation needs about ${Math.round(ramGB)} GB free (your RAM size) and only ${Math.round(freeGB)} GB is free.`
      : null,
  };
}

module.exports = { check, parsePowercfgA };
