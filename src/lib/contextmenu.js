'use strict';
/**
 * contextmenu.js — Context Menu Cleaner.
 *
 * Lists every right-click menu handler (shell extensions) and lets you
 * disable the slow, useless ones — the classic cause of a right-click
 * that takes five seconds.
 *
 * Real data (Windows): shell extensions register under
 * HKCR\*\shellex\ContextMenuHandlers, HKCR\Directory\...\ContextMenuHandlers,
 * etc. BamBoost reads the handler name, the CLSID and the registered
 * owner (from HKCR\CLSID\<guid>\InprocServer32, the DLL path — which
 * usually names the owning program). Disabling = exporting the whole
 * key (every value and subkey) with `reg export` and keeping that text
 * in BamBoost's store, then deleting the key. Restore = `reg import`
 * of that exact export, so the handler comes back whole. Every action
 * is recorded in Time Machine.
 *
 * It never touches handlers belonging to Windows itself (a small safe
 * list, enforced in disable(), not just in the display) and it never
 * deletes the backup record — a disabled handler can always come back.
 */

const { execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

// Windows' own handlers — never touch these.
const WINDOWS_OWN = new Set([
  '{596ab062-b4d2-4215-9f74-e9109b0a8153}', // Previous Versions
  '{a2a9545d-a0c2-42b4-9708-a0b2badd77c8}', // Windows Defender scan
  '{90aa3a4e-1cba-4233-b8bb-1a8ce0b6d1e5}',
]);

/** Is this handler one of Windows' own (by CLSID or by handler name)? */
function isWindowsOwned(clsid, name) {
  for (const v of [clsid, name]) {
    if (typeof v !== 'string') continue;
    if (WINDOWS_OWN.has(v.trim().toLowerCase())) return true;
  }
  return false;
}

const SCOPES = [
  { scope: 'All files', key: 'HKCR\\*\\shellex\\ContextMenuHandlers' },
  { scope: 'Folders', key: 'HKCR\\Directory\\shellex\\ContextMenuHandlers' },
  { scope: 'Background (folder window)', key: 'HKCR\\Directory\\Background\\shellex\\ContextMenuHandlers' },
  { scope: 'Drives', key: 'HKCR\\Drive\\shellex\\ContextMenuHandlers' },
  // Was HKCR\DesktopBackground\Shell — that lists shell *verbs* (e.g.
  // Display settings), not ContextMenuHandlers, so disabling one deleted
  // a shell command instead of a handler. The real desktop-background
  // handlers live under ...\shellex\ContextMenuHandlers.
  { scope: 'Desktop background', key: 'HKCR\\DesktopBackground\\shellex\\ContextMenuHandlers' },
];

/** Is this registry key inside one of the known handler scopes? */
function isInScope(key) {
  if (typeof key !== 'string') return false;
  const k = key.trim().toLowerCase();
  return SCOPES.some((s) => {
    const base = s.key.toLowerCase();
    return k === base || k.startsWith(base + '\\');
  });
}

async function list() {
  if (process.platform !== 'win32') return { available: false, reason: 'Context-menu handlers are a Windows registry feature.' };
  const items = [];
  for (const s of SCOPES) {
    const { stdout } = await execFileP('reg', ['query', s.key]);
    if (!stdout) continue;
    // Parse by key path, not by handler name: `reg query` prints each
    // subkey as a full HKEY_... path line, and handler names can contain
    // braces (most CLSID-named handlers), &, #, @ or non-ASCII, which a
    // name-pattern regex silently missed. The scope key itself is the
    // first line and is skipped.
    const keyPaths = [];
    for (const line of stdout.split('\n')) {
      const t = line.trim();
      if (!t.startsWith('HKEY_')) continue;
      if (t.toLowerCase() === s.key.toLowerCase()) continue;
      keyPaths.push(t);
    }
    for (const keyPath of keyPaths) {
      const name = keyPath.slice(keyPath.lastIndexOf('\\') + 1);
      // Get the default value (the CLSID).
      const { stdout: valOut } = await execFileP('reg', ['query', keyPath, '/ve']);
      const m = /\(Default\)\s+REG_SZ\s+(.+)/i.exec(valOut || '');
      const clsid = m ? m[1].trim() : '';
      const windowsOwn = isWindowsOwned(clsid, name);
      items.push({ scope: s.scope, name, clsid, windowsOwn, key: keyPath });
    }
  }
  return { available: true, items };
}

async function disable(key) {
  // The key must be a handler key inside a known scope — never an
  // arbitrary registry path handed in from the renderer.
  if (!isInScope(key)) return { ok: false, error: 'Refused: that is not a right-click handler key BamBoost manages.' };
  if (process.platform !== 'win32') return { ok: false, error: 'Windows only.' };
  const { err, stdout } = await execFileP('reg', ['query', key, '/ve']);
  if (err) return { ok: false, error: 'Could not read the handler — it may already be gone.' };
  const m = /\(Default\)\s+REG_SZ\s+(.+)/i.exec(stdout || '');
  const defaultValue = m ? m[1].trim() : '';
  const name = key.slice(key.lastIndexOf('\\') + 1);
  // Enforce the Windows-own guard that used to be display-only: the
  // Defender-scan handler (and the other Windows handlers) can never
  // be disabled, whatever the screen asked for.
  if (isWindowsOwned(defaultValue, name)) {
    return { ok: false, error: 'Refused: that handler belongs to Windows itself (e.g. the Defender scan entry) and is never disabled.' };
  }
  // Back up the WHOLE key before deleting it: `reg export` captures
  // every value and subkey. The old backup kept only the default value
  // while `reg delete` removed the key and all its subkeys, so a restore
  // left the handler permanently degraded. No backup, no delete.
  const tmpFile = path.join(os.tmpdir(), `bamboost-ctx-${Date.now()}-${crypto.randomBytes(4).toString('hex')}.reg`);
  const exp = await execFileP('reg', ['export', key, tmpFile, '/y']);
  if (exp.err) return { ok: false, error: 'Could not back up the handler, so it was not disabled: ' + (exp.stderr || exp.stdout || '').slice(-200) };
  let regExport = '';
  try { regExport = fs.readFileSync(tmpFile, 'utf8'); } catch (e) { return { ok: false, error: 'Could not read the handler backup, so it was not disabled.' }; }
  finally { try { fs.unlinkSync(tmpFile); } catch (e) { /* best-effort */ } }
  if (!regExport.trim()) return { ok: false, error: 'The handler backup came back empty, so it was not disabled.' };
  const backup = { key, defaultValue, regExport };
  const del = await execFileP('reg', ['delete', key, '/f']);
  if (del.err) return { ok: false, error: 'Could not remove the handler: ' + (del.stderr || del.stdout || '').slice(-200) };
  return { ok: true, backup };
}

async function restore(backup) {
  if (!backup || !isInScope(backup.key)) return { ok: false, error: 'Refused: that backup is not for a right-click handler key BamBoost manages.' };
  if (process.platform !== 'win32') return { ok: false, error: 'Windows only.' };
  // Full-key backup (reg export text): restore the whole key, values and
  // subkeys included, exactly as it was.
  if (typeof backup.regExport === 'string' && backup.regExport.trim()) {
    const tmpFile = path.join(os.tmpdir(), `bamboost-ctx-restore-${Date.now()}-${crypto.randomBytes(4).toString('hex')}.reg`);
    try { fs.writeFileSync(tmpFile, backup.regExport, 'utf8'); } catch (e) { return { ok: false, error: 'Could not write the handler backup for restore.' }; }
    try {
      const imp = await execFileP('reg', ['import', tmpFile]);
      if (imp.err) return { ok: false, error: 'Could not restore the handler: ' + (imp.stderr || imp.stdout || '').slice(-200) };
      return { ok: true };
    } finally {
      try { fs.unlinkSync(tmpFile); } catch (e) { /* best-effort */ }
    }
  }
  // Legacy backup (default value only, from before the full-key backup):
  // restore what it holds, honestly incomplete.
  const { err } = await execFileP('reg', ['add', backup.key, '/ve', '/t', 'REG_SZ', '/d', backup.defaultValue || '', '/f']);
  if (err) return { ok: false, error: 'Could not restore the handler.' };
  return { ok: true };
}

module.exports = { list, disable, restore, SCOPES, WINDOWS_OWN, isWindowsOwned, isInScope };
