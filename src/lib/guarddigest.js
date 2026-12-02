'use strict';
/**
 * guarddigest.js — the five Protection guards, folded into the
 * Monday Threat Intel Digest.
 *
 * This file does NOT build the digest and does NOT touch
 * threatdigest.js (another workstream feeds it too). It exposes one
 * pure function, guardDigestLines(), which turns the five guards'
 * latest results into honest one-line strings. The coordinator
 * (main.js, Monday digest branch) calls it with whatever it has and
 * appends the lines to the stored digest.
 *
 * Input contract — every field is optional; a guard that never ran
 * (null/undefined) contributes NO line, because "never ran" is not
 * a finding and not an all-clear either:
 *   {
 *     cfa:    { available, enabled } | null,          // cfaprompt.readCfaState()
 *     cfaBlocked: { available, count, latest, capped } | null, // readBlockedAttempts()
 *     usb:    { brandNew: [{ name, deviceId }] } | null,        // last usb check diff
 *     miccam: { recent: [{ device, displayName, app, at }] } | null, // log entries since last digest
 *     ports:  { available, findings: [...], newListeners: [...] } | null, // last runAudit()
 *     lan:    { available, brandNewUnknown: [{ ip, mac, vendor }], securityOpen, ssid } | null,
 *     scopeLabel: 'this week' (default) — the period the caller scoped the inputs to
 *   }
 *
 * Rules, all honesty-first:
 *   - Only FINDINGS get lines. An all-clear guard is silent — the
 *     digest's own verdict already says "nothing happened".
 *   - An UNREADABLE guard gets one line saying it could not be
 *     read, never a 0 or an "off" it did not measure. (Exception:
 *     miccam/usb/ports/lan with no data at all get no line — the
 *     coordinator passes null when the guard never ran.)
 *   - Counts come from the arrays handed in; nothing is counted
 *     here that the caller did not scope. Names are capped (5) with
 *     "+N more" so one chatty week cannot flood the digest.
 */

const MAX_NAMES = 5;

function namesList(items, pick) {
  const names = (items || []).map(pick).filter(Boolean);
  if (!names.length) return '';
  const shown = names.slice(0, MAX_NAMES);
  const extra = names.length - shown.length;
  return shown.join(', ') + (extra > 0 ? ` (+${extra} more)` : '');
}

function guardDigestLines(input) {
  const parts = input || {};
  const scope = typeof parts.scopeLabel === 'string' && parts.scopeLabel ? parts.scopeLabel : 'this week';
  const lines = [];

  // 1. Controlled Folder Access — off is a standing state worth one
  // line; unreadable is worth one line too. On is silent.
  if (parts.cfa) {
    if (!parts.cfa.available) {
      lines.push('Controlled Folder Access status could not be read — Defender may not be the active antivirus, so this week\'s folder-guard state is unknown.');
    } else if (!parts.cfa.enabled) {
      lines.push('Controlled Folder Access is off — Windows is not guarding Documents, Pictures and Desktop against ransomware-style changes.');
    }
  }

  // 2. CFA blocked attempts — a real count from the Defender log.
  // Zero in a readable log is a genuine 0 and stays silent; an
  // unreadable log says so.
  if (parts.cfaBlocked) {
    if (!parts.cfaBlocked.available) {
      lines.push('Controlled Folder Access blocked-attempts count could not be read — the Defender event log was unreadable.');
    } else if (typeof parts.cfaBlocked.count === 'number' && parts.cfaBlocked.count > 0) {
      lines.push(`Controlled Folder Access blocked ${parts.cfaBlocked.count} attempt${parts.cfaBlocked.count === 1 ? '' : 's'}${parts.cfaBlocked.capped ? ' (or more — the count is capped)' : ''} ${scope}${parts.cfaBlocked.latest ? `, most recently ${parts.cfaBlocked.latest}` : ''}.`);
    }
  }

  // 3. USB guardian — brand-new devices only.
  if (parts.usb && Array.isArray(parts.usb.brandNew) && parts.usb.brandNew.length) {
    const n = parts.usb.brandNew.length;
    lines.push(`${n} brand-new USB device${n === 1 ? '' : 's'} appeared ${scope}: ${namesList(parts.usb.brandNew, (d) => d.name || d.deviceId)}.`);
  }

  // 4. Mic/camera guard — recent uses, grouped by device + app so
  // one chatty app is one clause, not twenty lines.
  if (parts.miccam && Array.isArray(parts.miccam.recent) && parts.miccam.recent.length) {
    const groups = new Map();
    for (const e of parts.miccam.recent) {
      const key = `${e.device || 'unknown'}|${e.displayName || e.app || 'Unattributed use'}`;
      groups.set(key, (groups.get(key) || 0) + 1);
    }
    const clauses = [...groups.entries()].map(([key, count]) => {
      const [device, app] = key.split('|');
      const devLabel = device === 'microphone' ? 'microphone' : device === 'webcam' ? 'camera' : device;
      return `${app} used the ${devLabel} ${count} time${count === 1 ? '' : 's'}`;
    });
    const shown = clauses.slice(0, MAX_NAMES);
    const extra = clauses.length - shown.length;
    lines.push(`Mic/camera uses ${scope}: ${shown.join('; ')}${extra > 0 ? ` (+${extra} more app${extra === 1 ? '' : 's'})` : ''}.`);
  }

  // 5. Port auditor — warnings each get a line (capped), new
  // listeners get one shared line, info findings stay silent.
  if (parts.ports && parts.ports.available) {
    const warnings = (parts.ports.findings || []).filter((f) => f.severity === 'warning');
    for (const f of warnings.slice(0, 3)) {
      lines.push(`Port audit: ${f.title}.`);
    }
    if (warnings.length > 3) lines.push(`Port audit: ${warnings.length - 3} more warning(s) — see the Network page.`);
    if (Array.isArray(parts.ports.newListeners) && parts.ports.newListeners.length) {
      const n = parts.ports.newListeners.length;
      lines.push(`${n} new listening port${n === 1 ? '' : 's'} appeared since the last audit: ${namesList(parts.ports.newListeners, (p) => `${p.protocol} ${p.port}${p.process ? ` (${p.process})` : ''}`)}.`);
    }
  } else if (parts.ports && !parts.ports.available) {
    lines.push('Port audit could not be read — the listening-ports list was unreadable.');
  }

  // 6. Network guardian — brand-new unknown devices + open Wi-Fi.
  if (parts.lan) {
    if (!parts.lan.available) {
      lines.push('Network guardian sweep could not be read — the local-network sweep was unreadable.');
    } else {
      if (parts.lan.securityOpen) {
        lines.push(`Wi-Fi network "${parts.lan.ssid || 'unknown'}" has no encryption — anyone nearby can read traffic on it.`);
      }
      if (Array.isArray(parts.lan.brandNewUnknown) && parts.lan.brandNewUnknown.length) {
        const n = parts.lan.brandNewUnknown.length;
        lines.push(`${n} new unknown device${n === 1 ? '' : 's'} appeared on your network ${scope}: ${namesList(parts.lan.brandNewUnknown, (d) => `${d.ip}${d.vendor ? ` (${d.vendor})` : ''}`)}.`);
      }
    }
  }

  return lines;
}

module.exports = { guardDigestLines, MAX_NAMES };
