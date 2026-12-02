'use strict';
/**
 * undo.js — Time Machine one-click undo.
 *
 * Every change BamBoost records is either reversible or honestly labelled
 * as not reversible. No fake "undo" buttons.
 *
 * Reversible:
 *   - startup disabled/enabled  -> flip it back (recorded backup in store)
 *   - file quarantined           -> restore from quarantine folder, matched
 *                                    by the finding id / vault path stored on
 *                                    the event — never by guessing from the
 *                                    event title (undoing "app.exe" must not
 *                                    match "myapp.exe"). Title matching is
 *                                    kept only for old events that carry
 *                                    neither field.
 *   - staged startup app removed -> NOT auto-undoable: the timeline
 *                                    event carries no command/delay to
 *                                    re-add it with, so re-staging is
 *                                    done from the Startup page (the
 *                                    undo button says so instead of
 *                                    pretending). The old header here
 *                                    claimed a re-add that never existed.
 *   - driver changed             -> open Device Manager at that device so
 *                                    the user can use Windows' own Roll Back
 *                                    Driver (BamBoost does not guess at
 *                                    driver surgery; the OS owns rollback)
 * Not reversible (labelled, never faked):
 *   - cleanup deletions          -> files are gone; undo says so
 *   - app uninstalled            -> reinstall from original source if known
 *   - process ended              -> the process is gone; relaunching is the
 *                                    user's call, not an "undo"
 *
 * Undo entries are themselves recorded as new Time Machine events, so the
 * timeline always tells the truth about what happened.
 */

const startup = require('./startup');

/** Describe what undo is possible for a timeline event. */
function undoInfo(event) {
  const d = event.detail || '';
  switch (event.kind) {
    case 'startup': {
      // Title format: "Startup disabled: X" / "Startup enabled: X"
      const m = event.title.match(/^Startup (disabled|enabled): (.+)$/);
      if (!m) return { possible: false, reason: 'BamBoost cannot tell what startup entry this event changed.' };
      const wasDisabled = m[1] === 'disabled';
      return {
        possible: true,
        label: wasDisabled ? `Re-enable ${m[2]}` : `Disable ${m[2]} again`,
        action: 'startup-flip',
        target: m[2],
        toEnabled: wasDisabled,
      };
    }
    case 'threat': {
      if (/quarantined/i.test(event.title)) {
        // I11: the event may carry the exact finding id / vault path
        // (main.js stores them when it logs the quarantine). They are
        // passed through so performUndo restores exactly that file
        // instead of guessing from the title.
        return {
          possible: true, label: 'Restore file from quarantine', action: 'quarantine-restore', detail: d,
          findingId: event.findingId || null,
          quarantinePath: event.quarantinePath || null,
        };
      }
      return { possible: false, reason: 'Threat findings are records, not changes — there is nothing to undo.' };
    }
    case 'action': {
      if (/Disk cleanup freed/i.test(event.title)) {
        return { possible: false, reason: 'Deleted files cannot be restored — cleanup is permanent. This is why BamBoost shows sizes and asks first.' };
      }
      if (/Deleted .*large\/duplicate/i.test(event.title)) {
        return { possible: false, reason: 'Deleted files cannot be restored. This is why BamBoost asks for confirmation first.' };
      }
      if (/Controlled Folder Access/i.test(event.title)) {
        const enabling = /enabled/i.test(event.title);
        return { possible: true, label: enabling ? 'Disable Controlled Folder Access again' : 'Enable Controlled Folder Access again', action: 'cfa-flip', toEnabled: !enabling };
      }
      if (/Staged startup/i.test(event.title)) {
        return { possible: false, reason: 'Staging changes are managed on the Startup page — remove the staged entry there.' };
      }
      return { possible: false, reason: 'This action has no safe automatic reversal.' };
    }
    case 'install': {
      return { possible: false, reason: 'An installed app can only be brought back by reinstalling it from its original source. BamBoost will not reinstall software on your behalf.' };
    }
    case 'uninstall': {
      return { possible: false, reason: 'An uninstalled app can only be brought back by reinstalling it from its original source.' };
    }
    case 'driver': {
      return {
        possible: true,
        label: 'Open Device Manager for this device',
        action: 'devmgmt',
        detail: 'Windows owns driver rollback. BamBoost opens Device Manager at the device so you can use "Roll Back Driver" — it will not guess at driver surgery.',
      };
    }
    default:
      return { possible: false, reason: 'This kind of event has no safe automatic reversal.' };
  }
}

async function performUndo(event, ctx) {
  // ctx: { downloadsWatcher, setCFA } — main supplies live objects.
  const info = undoInfo(event);
  if (!info.possible) return { ok: false, error: info.reason };
  if (info.action === 'startup-flip') {
    // startup.js exports setEnabled(entry, enable) — it needs the full
    // entry (source + current state), not just a name, and there is no
    // startup.set(). Look the entry up fresh so the flip is computed
    // from its current state; a missing entry means it was already
    // removed, so say so instead of failing silently.
    const st = await startup.list();
    if (!st.available) return { ok: false, error: 'Could not read the startup list: ' + (st.reason || 'unknown error') };
    const entry = (st.entries || []).find((e) => e.name === info.target);
    if (!entry) return { ok: false, error: `Startup entry "${info.target}" was not found — it may have been removed already.` };
    return startup.setEnabled(entry, info.toEnabled);
  }
  if (info.action === 'quarantine-restore') {
    if (!ctx.downloadsWatcher) return { ok: false, error: 'Downloads watcher is not running.' };
    const findings = ctx.downloadsWatcher.findings || [];
    // I11: match by the stored finding id first, then by the stored
    // vault path — never by substring on the title when the event
    // carries an exact id/path. Undoing "app.exe" must not match
    // "myapp.exe" first.
    if (event.findingId) {
      const f = findings.find((x) => x.id === event.findingId);
      if (f && f.status === 'quarantined') return ctx.downloadsWatcher.restore(f.id);
    }
    if (event.quarantinePath) {
      const f = findings.find((x) => x.quarantinePath === event.quarantinePath);
      if (f && f.status === 'quarantined') return ctx.downloadsWatcher.restore(f.id);
      // The finding is gone from memory (e.g. after a restart) but the
      // vault path is on the event — restore straight from the vault.
      if (typeof ctx.downloadsWatcher.restoreByVaultPath === 'function') {
        return ctx.downloadsWatcher.restoreByVaultPath(event.quarantinePath);
      }
    }
    if (event.findingId || event.quarantinePath) {
      // The event named an exact file and it could not be found — do
      // NOT fall back to title matching, or the wrong file could come
      // back. Say so plainly instead.
      return { ok: false, error: 'The quarantined file record could not be matched. Check the quarantine list on the Security page.' };
    }
    // Legacy events carry neither field — title matching is the only
    // option left, and only for those old events.
    const f = findings.find((x) => x.status === 'quarantined' && event.title.includes(x.file));
    if (!f) return { ok: false, error: 'The quarantined file record could not be matched. Check the quarantine list on the Security page.' };
    return ctx.downloadsWatcher.restore(f.id);
  }
  if (info.action === 'cfa-flip') {
    return ctx.setCFA(info.toEnabled);
  }
  if (info.action === 'devmgmt') {
    // Device Manager is a Windows feature, and launching it used to
    // always report success even when it failed to open (M13).
    // execFile's callback only fires when mmc exits (when the user
    // closes Device Manager), so launch success is judged from the
    // spawn event instead: 'spawn' means it opened, 'error' means it
    // did not.
    if (process.platform !== 'win32') return { ok: false, error: 'Device Manager is a Windows feature.' };
    const { execFile } = require('child_process');
    return new Promise((resolve) => {
      let done = false;
      const child = execFile('mmc', ['devmgmt.msc'], { windowsHide: true }, () => {});
      child.once('spawn', () => { if (!done) { done = true; resolve({ ok: true, opened: true }); } });
      child.once('error', (e) => { if (!done) { done = true; resolve({ ok: false, error: 'Could not open Device Manager: ' + e.message }); } });
      // If neither event fires promptly, do not hang the undo — the
      // spawn either happened or it did not; a short grace covers it.
      setTimeout(() => { if (!done) { done = true; resolve({ ok: false, error: 'Could not confirm Device Manager opened.' }); } }, 5000);
    });
  }
  return { ok: false, error: 'Unknown undo action.' };
}

module.exports = { undoInfo, performUndo };
