'use strict';
/**
 * repairqueue.js — Background repair queue.
 *
 * The Repair Centre can apply safe fixes in the background; fixes
 * that need a restart wait for the user's say-so. This module is the
 * queue itself — a persisted list (store.data.repairQueue) plus the
 * rules for what may enter it and the runner that applies entries.
 *
 * Entry shape:
 *   { id, at, kind, deviceId, deviceName, label, note, needsRestart,
 *     heldForRestart, status, approvedBy, approvedAt,
 *     snapshot: null | { path, capsuleId }, result: null | { ok, detail, error, at },
 *     appliedAt, undoneAt, undoneVia,
 *     recheckDueAt: null | ISO, recheck: null | { at, ran, cleared, detail, error },
 *     recheckAttempts: number }
 * Status: queued | applying | applied | failed | waiting-for-restart
 *         | undone | cancelled.
 *
 * What may enter the queue — the rule, enforced twice (here at
 * enqueue, and again in the runner before anything runs):
 *   - AUTO-SAFE kinds ('restart-service', 'enable-device'): genuinely
 *     safe + reversible + snapshot-first (repair.runFix() snapshots
 *     before EVERY fix). They may enter with approvedBy 'auto-safe'.
 *   - Every other kind: only with approvedBy 'user' — i.e. the user
 *     already confirmed this exact fix in the Repair Centre. A
 *     destructive fix (repair.isDestructiveFix) with anything other
 *     than explicit user approval is refused, never queued silently.
 *   - Unknown fix kinds are refused outright.
 *   - The same fix for the same device cannot be queued twice.
 *
 * Restarts — two different waits, kept separate on purpose:
 *   - heldForRestart: the entry must not RUN until the user releases
 *     it (releaseEntry). The coordinator sets this when queueing a
 *     fix whose fixesFor entry says needsRestart, unless the user
 *     picked "run it now, restart later". The runner never runs a
 *     held entry, and nothing in this module ever restarts the PC.
 *   - waiting-for-restart: the fix RAN fine, but only takes effect
 *     after a restart (repair.runFix() reported needsRestart). The
 *     entry sits in this status until the user restarts (or undoes
 *     it). The queue never triggers the restart itself.
 *
 * Undo: every fix runs through repair.runFix(), which snapshots the
 * drivers first and records the capsule in its log entry. undoEntry()
 * restores that capsule (one click) — the capsule id is carried on
 * the snapshot (repairCapsuleSnapshot returns it alongside the path;
 * the log entry carries it too) and only falls back to the path
 * basename when the caller did not pass it. A fix that ran without a
 * snapshot (a failed snapshot only ever lets non-destructive fixes
 * through) cannot be undone this way, and undoEntry() says so instead
 * of pretending.
 * Some fixes have a LIGHTWEIGHT undo that is the honest inverse and
 * needs no capsule at all: enable-device is undone by disabling the
 * device again — that IS the prior state (undoEntryLight() +
 * inverseUndoFor()). Restarting a service has nothing to undo: the
 * service is running again and no state changed, and the code says
 * so instead of offering theatre. Every other kind has no lightweight
 * inverse — the capsule restore is still its undo.
 *
 * Re-diagnose: when a fix is applied, processQueue() schedules a
 * re-diagnosis ~5 minutes later (recheckDueAt) — runRechecks(), driven
 * from the existing 60 s Control Centre checker (no new loop), runs
 * repair.diagnose() once and records per entry whether the error
 * actually cleared (recheck: { at, ran, cleared, detail, error }).
 * A fix that needs a restart gets NO re-check: it has not taken
 * effect yet, so re-diagnosing would still show the error and report
 * a false "still broken". A re-diagnosis that cannot run says so
 * (ran: false + reason), retried twice at 5-minute gaps before the
 * failure is recorded for good — one busy moment must not lose the
 * check. A service fix with no device id cannot be verified from the
 * device list (except bthserv, whose service state diagnose() does
 * report) — that outcome is recorded as cleared: null, unknown,
 * never claimed either way.
 *
 * Settings-free by design: the toggle check lives at the IPC /
 * scheduler layer (main.js), not here. All functions take explicit
 * arguments (the queue array is never mutated — a new array is
 * returned) so they are testable without Windows or a store.
 */

const path = require('path');
const repair = require('./repair');

/** Fix kinds repair.runFix() knows how to run. Anything else is refused. */
const KNOWN_FIX_KINDS = new Set([
  'restart-service', 'enable-device', 'disable-device', 'uninstall-rescan', 'rollback-driver',
  'reinstall-driver', 'disable-bt-device', 'remove-bt-device', 'reset-usb-hub',
]);
/** Genuinely safe + reversible + snapshot-first: may queue without a fresh confirmation. */
const AUTO_SAFE_KINDS = new Set(['restart-service', 'enable-device']);
/** At most this many fixes per background run — never churn the machine. */
const DEFAULT_MAX_PER_RUN = 3;
/** Re-diagnose this long after a fix is applied — long enough for the fix to take effect, short enough to still mean something. */
const RECHECK_DELAY_MS = 5 * 60 * 1000;
/** How many times a failed re-diagnosis is retried (at RECHECK_DELAY_MS gaps) before the failure is recorded for good. */
const RECHECK_MAX_ATTEMPTS = 3;

function newId() {
  return 'rq-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
}

/** The capsule id is the last segment of its folder path. */
function snapshotIdFromPath(snapshotPath) {
  if (!snapshotPath || typeof snapshotPath !== 'string') return null;
  const base = path.basename(snapshotPath.replace(/\\/g, '/'));
  return base || null;
}

function cloneQueue(queue) {
  return (Array.isArray(queue) ? queue : []).map((e) => ({ ...e }));
}

/**
 * Queue one approved fix. Returns { ok, queue, entry?, error?, existingId? }.
 * `fix` is a fixesFor() entry ({ kind, label, note, needsRestart, ... })
 * plus deviceId/deviceName/device/service attached by the caller.
 * `opts`: { approvedBy: 'user' | 'auto-safe', approvedAt?,
 *           holdForRestart?: boolean } — holdForRestart defaults to
 * true when the fix itself says needsRestart (a restart-needing fix
 * waits for the user's say-so before it runs); pass false explicitly
 * for "run it now, restart later".
 * The queue is never mutated: the returned `queue` is the new array.
 */
function enqueue(queue, fix, opts) {
  const q = cloneQueue(queue);
  const o = opts || {};
  const f = fix || {};
  if (!f.kind || typeof f.kind !== 'string' || !KNOWN_FIX_KINDS.has(f.kind)) {
    return { ok: false, queue: q, error: 'Unknown fix kind: ' + String(f.kind || '(none)') + ' — refusing to queue a fix BamBoost does not know how to run.' };
  }
  const approvedBy = o.approvedBy || null;
  if (repair.isDestructiveFix(f.kind) && approvedBy !== 'user') {
    return { ok: false, queue: q, error: `The fix "${f.label || f.kind}" changes device/driver state, so it needs your explicit approval first — queue it from the Repair Centre after confirming it. It was not queued.` };
  }
  if (!AUTO_SAFE_KINDS.has(f.kind) && approvedBy !== 'user') {
    return { ok: false, queue: q, error: `The fix "${f.label || f.kind}" needs your approval first — queue it from the Repair Centre after confirming it. It was not queued.` };
  }
  const key = f.deviceId || f.service || f.deviceName || null;
  const dupe = q.find((e) => e.kind === f.kind && (e.deviceId || e.service || e.deviceName || null) === key
    && (e.status === 'queued' || e.status === 'applying'));
  if (dupe) {
    return { ok: false, queue: q, error: `That fix is already queued for ${f.deviceName || f.deviceId || f.service || 'this device'}.`, existingId: dupe.id };
  }
  const entry = {
    id: newId(),
    at: new Date().toISOString(),
    kind: f.kind,
    deviceId: f.deviceId || null,
    deviceName: f.deviceName || null,
    service: f.service || null,
    label: f.label || f.kind,
    note: f.note || null,
    needsRestart: !!f.needsRestart,
    heldForRestart: o.holdForRestart != null ? !!o.holdForRestart : !!f.needsRestart,
    status: 'queued',
    approvedBy: approvedBy === 'user' ? 'user' : 'auto-safe',
    approvedAt: o.approvedAt || new Date().toISOString(),
    snapshot: null,
    result: null,
    appliedAt: null,
    undoneAt: null,
    undoneVia: null,
    recheckDueAt: null,
    recheck: null,
    recheckAttempts: 0,
  };
  q.push(entry);
  return { ok: true, queue: q, entry };
}

/**
 * Apply due entries in the background. `repairCtx` is the context
 * repair.runFix() takes ({ capsuleSnapshot, logRepair }) — the same
 * one main.js passes for foreground fixes, so background fixes get
 * the same snapshot-first safety and the same log entries.
 * `opts`: { runFix?, maxPerRun?, nowMs? } — runFix defaults to
 * repair.runFix and is injectable for tests.
 * Returns { queue, attempted, applied, failed, waitingForRestart,
 *   skipped, results } — results: [{ id, kind, device, status, detail, error }].
 * A single failed fix never stops the run, and never throws: the
 * failure is recorded on its entry and the runner moves on.
 */
async function processQueue(queue, repairCtx, opts) {
  const o = opts || {};
  const runFix = o.runFix || repair.runFix;
  const maxPerRun = typeof o.maxPerRun === 'number' ? o.maxPerRun : DEFAULT_MAX_PER_RUN;
  const nowMs = o.nowMs || Date.now();
  const q = cloneQueue(queue);
  const results = [];
  let attempted = 0, applied = 0, failed = 0, waitingForRestart = 0, skipped = 0;

  for (const entry of q) {
    if (attempted >= maxPerRun) break;
    if (entry.status !== 'queued') continue;
    const device = entry.deviceName || entry.deviceId || entry.service || 'device';
    if (entry.heldForRestart) {
      skipped += 1;
      results.push({ id: entry.id, kind: entry.kind, device, status: 'skipped', detail: 'Waiting for your say-so — this fix needs a restart before it runs.', error: null });
      continue;
    }
    // Defence in depth: the runner re-checks the approval rule even
    // though enqueue() already enforced it. A queue loaded from disk
    // must not smuggle an unreviewed destructive fix into a run.
    if (repair.isDestructiveFix(entry.kind) && entry.approvedBy !== 'user') {
      skipped += 1;
      results.push({ id: entry.id, kind: entry.kind, device, status: 'skipped', detail: null, error: 'Skipped: this fix changes device/driver state and has no recorded user approval. It stays queued until you approve it.' });
      continue;
    }
    if (!KNOWN_FIX_KINDS.has(entry.kind)) {
      entry.status = 'failed';
      entry.result = { ok: false, detail: null, error: 'Unknown fix kind: ' + entry.kind + ' — refusing to run a fix BamBoost does not know.', at: new Date().toISOString() };
      failed += 1;
      results.push({ id: entry.id, kind: entry.kind, device, status: 'failed', detail: null, error: entry.result.error });
      continue;
    }
    attempted += 1;
    entry.status = 'applying';
    const fix = {
      kind: entry.kind,
      deviceId: entry.deviceId,
      deviceName: entry.deviceName,
      service: entry.service,
      label: entry.label,
      note: entry.note,
      needsRestart: entry.needsRestart,
    };
    let res;
    try {
      res = await runFix(repairCtx, fix);
    } catch (e) {
      res = { ok: false, error: 'Fix threw an unexpected error: ' + (e && e.message ? e.message : String(e)) };
    }
    const snapPath = res && res.log && res.log.snapshot ? res.log.snapshot : null;
    // The capsule id, explicitly when the fix log carries it (the
    // snapshot caller returns it alongside the path), else recovered
    // from the path basename as before — the path field stays, the id
    // is now carried with it instead of re-derived by every reader.
    const snapId = (res && res.log && res.log.snapshotId) || snapshotIdFromPath(snapPath);
    entry.snapshot = snapPath ? { path: snapPath, capsuleId: snapId } : null;
    entry.result = { ok: !!res.ok, detail: res.detail || null, error: res.error || null, at: new Date().toISOString() };
    if (res.ok && res.needsRestart) {
      entry.status = 'waiting-for-restart';
      entry.appliedAt = new Date().toISOString();
      // No re-check for a restart-needing fix: it has not taken
      // effect yet, so re-diagnosing now would still show the error
      // and report a false "still broken".
      waitingForRestart += 1;
      results.push({ id: entry.id, kind: entry.kind, device, status: 'waiting-for-restart', detail: res.detail || 'Fix applied — it takes effect after a restart.', error: null });
    } else if (res.ok) {
      entry.status = 'applied';
      entry.appliedAt = new Date().toISOString();
      // Schedule the re-diagnosis ~5 min later. The 60 s Control
      // Centre checker runs it (runRechecks) — no new loop.
      entry.recheckDueAt = new Date(nowMs + RECHECK_DELAY_MS).toISOString();
      applied += 1;
      results.push({ id: entry.id, kind: entry.kind, device, status: 'applied', detail: res.detail || 'Fix applied.', error: null });
    } else {
      entry.status = 'failed';
      failed += 1;
      results.push({ id: entry.id, kind: entry.kind, device, status: 'failed', detail: null, error: res.error || 'Fix failed for an unknown reason.' });
    }
  }
  return { queue: q, attempted, applied, failed, waitingForRestart, skipped, results };
}

/**
 * Entries whose re-diagnosis is due. Pure. Only 'applied' entries
 * with no recheck recorded yet and a due time that has passed — a
 * 'waiting-for-restart' entry never qualifies (its fix has not taken
 * effect yet), and neither does an entry whose recheck already ran.
 * Returns the entries themselves, not copies — callers that mutate
 * must own the array (runRechecks clones first).
 */
function dueRechecks(queue, nowMs) {
  const now = nowMs || Date.now();
  return (Array.isArray(queue) ? queue : []).filter((e) => {
    if (!e || e.status !== 'applied' || e.recheck || !e.recheckDueAt) return false;
    const due = new Date(e.recheckDueAt).getTime();
    return !Number.isNaN(due) && due <= now;
  });
}

/**
 * Run the re-diagnoses that are due. `diagnoseFn` defaults to
 * repair.diagnose and is injectable for tests. One diagnose call
 * covers every due entry: each entry's device is looked up in the
 * problem list, so the check answers "did the error actually clear?"
 * per fix instead of re-running the whole diagnosis per fix.
 * `opts`: { nowMs? }.
 * Returns { queue, checked, cleared, stillBroken, unknown,
 *   couldNotRun, results } — results: [{ id, kind, device, cleared,
 *   detail, error }], where cleared is true (error gone), false
 *   (error still there), or null (the re-check ran but the outcome
 *   cannot be verified, or it could not run at all — the detail /
 *   error says which). A single failed re-check never throws and
 *   never touches any other entry.
 * The queue is never mutated: the returned `queue` is the new array.
 */
async function runRechecks(queue, diagnoseFn, opts) {
  const o = opts || {};
  const diagnose = diagnoseFn || repair.diagnose;
  const nowMs = o.nowMs || Date.now();
  const q = cloneQueue(queue);
  const due = dueRechecks(q, nowMs);
  const results = [];
  let checked = 0, cleared = 0, stillBroken = 0, unknown = 0, couldNotRun = 0;
  if (!due.length) return { queue: q, checked, cleared, stillBroken, unknown, couldNotRun, results };

  let base = null;
  try { base = await diagnose(); } catch (e) { base = null; }

  for (const entry of due) {
    const device = entry.deviceName || entry.deviceId || entry.service || 'device';
    const at = new Date(nowMs).toISOString();
    if (!base || !base.available) {
      entry.recheckAttempts = (entry.recheckAttempts || 0) + 1;
      const reason = (base && base.reason) || 'The re-diagnosis could not run.';
      if (entry.recheckAttempts < RECHECK_MAX_ATTEMPTS) {
        // Transient failure — try again in 5 minutes rather than
        // losing the re-check to one busy moment. Nothing is recorded
        // as a verdict yet; the next attempt decides.
        entry.recheckDueAt = new Date(nowMs + RECHECK_DELAY_MS).toISOString();
        results.push({ id: entry.id, kind: entry.kind, device, cleared: null, detail: null, error: `Re-diagnosis could not run (${reason}) — trying again in 5 minutes (attempt ${entry.recheckAttempts} of ${RECHECK_MAX_ATTEMPTS}).` });
      } else {
        entry.recheck = { at, ran: false, cleared: null, detail: null, error: `Re-diagnosis could not run: ${reason} Tried ${RECHECK_MAX_ATTEMPTS} times — the fix may still be fine, but BamBoost could not verify it. Re-diagnose from the Repair Centre to check by hand.` };
        entry.recheckDueAt = null;
        couldNotRun += 1;
        results.push({ id: entry.id, kind: entry.kind, device, cleared: null, detail: null, error: entry.recheck.error });
      }
      continue;
    }
    checked += 1;
    const problems = Array.isArray(base.problems) ? base.problems : [];
    let clearedFlag = null;
    let detail = null;
    if (entry.deviceId) {
      const match = problems.find((p) => p.deviceId && p.deviceId === entry.deviceId);
      clearedFlag = !match;
      detail = clearedFlag
        ? 'Re-diagnosed after the fix: the device no longer reports an error.'
        : `Re-diagnosed after the fix: the device still reports an error${match && match.errorCode != null ? ' (code ' + match.errorCode + ')' : ''}${match && match.title ? ' — ' + match.title : ''}.`;
    } else if (entry.service === 'bthserv' && base.bluetooth) {
      clearedFlag = !!base.bluetooth.serviceRunning;
      detail = clearedFlag
        ? 'Re-diagnosed after the fix: the Bluetooth Support Service is running again.'
        : 'Re-diagnosed after the fix: the Bluetooth Support Service is still not running.';
    } else {
      // A service fix with no device id (other than bthserv) cannot
      // be verified from the device list — the re-check ran, the
      // outcome is unknown, and that is what is recorded.
      clearedFlag = null;
      detail = 'Re-diagnosed after the fix, but this fix restarted a service and the device list cannot confirm whether a service stayed up — the re-check ran, the outcome is unknown.';
    }
    entry.recheck = { at, ran: true, cleared: clearedFlag, detail, error: null };
    entry.recheckDueAt = null;
    if (clearedFlag === true) {
      cleared += 1;
      results.push({ id: entry.id, kind: entry.kind, device, cleared: true, detail, error: null });
    } else if (clearedFlag === false) {
      stillBroken += 1;
      results.push({ id: entry.id, kind: entry.kind, device, cleared: false, detail, error: null });
    } else {
      unknown += 1;
      results.push({ id: entry.id, kind: entry.kind, device, cleared: null, detail, error: null });
    }
  }
  return { queue: q, checked, cleared, stillBroken, unknown, couldNotRun, results };
}

/**
 * One-click undo for an applied fix. `restoreCapsule` is injected —
 * main.js passes (id) => capsule.restore(app.getPath('userData'), id).
 * Only 'applied' and 'waiting-for-restart' entries can be undone, and
 * only when a snapshot capsule was recorded. Returns { ok, queue, error? }.
 */
async function undoEntry(queue, entryId, restoreCapsule) {
  const q = cloneQueue(queue);
  const entry = q.find((e) => e.id === entryId);
  if (!entry) return { ok: false, queue: q, error: 'That queue entry no longer exists.' };
  if (entry.status !== 'applied' && entry.status !== 'waiting-for-restart') {
    return { ok: false, queue: q, error: `Only a fix that was applied can be undone — this one is ${entry.status}.` };
  }
  const capsuleId = entry.snapshot && entry.snapshot.capsuleId ? entry.snapshot.capsuleId : null;
  if (!capsuleId) {
    return { ok: false, queue: q, error: 'No driver snapshot was recorded for this fix, so there is nothing to restore. To undo it by hand, use Device Manager — the Repair Centre log says what the fix changed.' };
  }
  let res;
  try {
    res = await restoreCapsule(capsuleId);
  } catch (e) {
    res = { ok: false, error: 'Restore threw an unexpected error: ' + (e && e.message ? e.message : String(e)) };
  }
  if (!res || !res.ok) {
    return { ok: false, queue: q, error: 'Could not restore the driver snapshot: ' + ((res && res.error) || 'unknown error') + ' The fix stays applied — try the restore again from the Updates page, where the capsule is listed.' };
  }
  entry.status = 'undone';
  entry.undoneAt = new Date().toISOString();
  return { ok: true, queue: q, entry };
}

/**
 * Lightweight per-kind undo. A capsule restore is heavy for a fix
 * whose honest inverse is one small action: enabling a device is
 * undone by disabling it again — that IS the prior state, no driver
 * files involved. Restarting a service has nothing to undo at all:
 * the service is running again and no state changed, so claiming an
 * undo would be theatre. Every other kind has no lightweight inverse
 * and says so — the capsule restore (undoEntry) is still its undo.
 * Returns { undoable, fix?, reason? }. Pure. `entry` is a queue entry.
 */
const INVERSE_UNDO_KINDS = {
  'enable-device': (entry) => ({
    kind: 'disable-device',
    deviceId: entry.deviceId || null,
    deviceName: entry.deviceName || null,
    label: 'Disable the device again',
    note: 'Undoes the enable fix by switching the device back off — the state it was in before the fix. No drivers are touched.',
  }),
};

function inverseUndoFor(entry) {
  const e = entry || {};
  if (e.kind === 'restart-service') {
    return { undoable: false, reason: 'Restarting a service leaves nothing to undo — the service is running again and no device or driver state changed.' };
  }
  const build = INVERSE_UNDO_KINDS[e.kind];
  if (build) {
    const fix = build(e);
    if (!fix.deviceId) return { undoable: false, reason: 'This fix has no device recorded, so its inverse cannot name what to switch back off. Use the driver snapshot restore instead.' };
    return { undoable: true, fix };
  }
  return { undoable: false, reason: `The fix "${e.label || e.kind}" has no lightweight inverse — use the driver snapshot restore to undo it.` };
}

/**
 * Run the lightweight inverse undo for an applied fix. `runFix`
 * defaults to repair.runFix and is injectable for tests; `repairCtx`
 * is the same context processQueue uses ({ capsuleSnapshot,
 * logRepair }). Only 'applied' and 'waiting-for-restart' entries can
 * be undone. On success the entry is marked undone with
 * undoneVia: 'inverse' (so the record shows HOW it was undone, not
 * just that it was); the original apply result is kept as the audit
 * trail. On failure the entry is left exactly as it was and the
 * error is returned — the capsule restore stays available as the
 * fallback. Never claims an undo that did not restore the prior
 * state: the inverse fix must report ok, or nothing is marked undone.
 */
async function undoEntryLight(queue, entryId, runFix, repairCtx) {
  const q = cloneQueue(queue);
  const entry = q.find((e) => e.id === entryId);
  if (!entry) return { ok: false, queue: q, error: 'That queue entry no longer exists.' };
  if (entry.status !== 'applied' && entry.status !== 'waiting-for-restart') {
    return { ok: false, queue: q, error: `Only a fix that was applied can be undone — this one is ${entry.status}.` };
  }
  const inverse = inverseUndoFor(entry);
  if (!inverse.undoable) return { ok: false, queue: q, error: inverse.reason };
  const run = runFix || repair.runFix;
  let res;
  try {
    res = await run(repairCtx, inverse.fix);
  } catch (e) {
    res = { ok: false, error: 'Undo threw an unexpected error: ' + (e && e.message ? e.message : String(e)) };
  }
  if (!res || !res.ok) {
    return { ok: false, queue: q, error: 'Could not undo the fix: ' + ((res && res.error) || 'unknown error') + ' The fix stays applied — the driver snapshot restore is still available.' };
  }
  entry.status = 'undone';
  entry.undoneAt = new Date().toISOString();
  entry.undoneVia = 'inverse';
  return { ok: true, queue: q, entry };
}

/** User say-so: release a restart-held entry so the runner may run it. Pure. */
function releaseEntry(queue, entryId) {
  const q = cloneQueue(queue);
  const entry = q.find((e) => e.id === entryId);
  if (!entry) return { ok: false, queue: q, error: 'That queue entry no longer exists.' };
  if (!entry.heldForRestart) return { ok: false, queue: q, error: 'That fix is not waiting for a restart — nothing to release.' };
  if (entry.status !== 'queued') return { ok: false, queue: q, error: `Only a queued fix can be released — this one is ${entry.status}.` };
  entry.heldForRestart = false;
  return { ok: true, queue: q, entry };
}

/** Cancel a queued entry (it never runs). Pure. */
function cancelEntry(queue, entryId) {
  const q = cloneQueue(queue);
  const entry = q.find((e) => e.id === entryId);
  if (!entry) return { ok: false, queue: q, error: 'That queue entry no longer exists.' };
  if (entry.status !== 'queued') return { ok: false, queue: q, error: `Only a queued fix can be cancelled — this one is ${entry.status}.` };
  entry.status = 'cancelled';
  return { ok: true, queue: q, entry };
}

/**
 * Remove an entry from the list. Only terminal, non-applied entries
 * (failed / undone / cancelled) may be removed — applied and
 * waiting-for-restart entries stay as the audit trail until they are
 * undone, so a fix can never be erased while it is still in effect.
 */
function removeEntry(queue, entryId) {
  const q = cloneQueue(queue);
  const idx = q.findIndex((e) => e.id === entryId);
  if (idx === -1) return { ok: false, queue: q, error: 'That queue entry no longer exists.' };
  const entry = q[idx];
  if (!['failed', 'undone', 'cancelled'].includes(entry.status)) {
    return { ok: false, queue: q, error: `A fix that is ${entry.status} cannot be removed from the list — undo it first if it is still in effect, so the record of what changed is not lost.` };
  }
  q.splice(idx, 1);
  return { ok: true, queue: q, entry };
}

/** Counts by status, for the Repair Centre page header. Pure. */
function queueSummary(queue) {
  const q = Array.isArray(queue) ? queue : [];
  const counts = { queued: 0, applying: 0, applied: 0, failed: 0, waitingForRestart: 0, undone: 0, cancelled: 0 };
  for (const e of q) {
    if (e.status === 'waiting-for-restart') counts.waitingForRestart += 1;
    else if (counts[e.status] != null) counts[e.status] += 1;
  }
  return { total: q.length, ...counts };
}

module.exports = {
  enqueue, processQueue, undoEntry, undoEntryLight, inverseUndoFor, dueRechecks, runRechecks,
  releaseEntry, cancelEntry, removeEntry,
  queueSummary, snapshotIdFromPath, KNOWN_FIX_KINDS, AUTO_SAFE_KINDS, DEFAULT_MAX_PER_RUN,
  RECHECK_DELAY_MS, RECHECK_MAX_ATTEMPTS,
};
