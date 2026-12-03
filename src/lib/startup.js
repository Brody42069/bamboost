'use strict';
/**
 * startup.js — real Windows startup management.
 *
 * Windows sources:
 *  1. Registry Run keys (HKCU and HKLM):
 *     HKCU\Software\Microsoft\Windows\CurrentVersion\Run
 *     HKLM\Software\Microsoft\Windows\CurrentVersion\Run
 *     (plus RunOnce is read-only here — BamBoost never touches it)
 *  2. Startup folders:
 *     %APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup
 *     %ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp
 *
 * Disable = rename the registry value to "<name>.bamboost-disabled" and
 * record the original in the store (backup), so enabling restores it exactly.
 * For shortcuts, append ".disabled" to the filename and record it.
 * BamBoost never deletes a startup entry and never touches anything else
 * in the registry.
 *
 * On Linux/macOS this module returns an empty list with an honest reason —
 * the Startup Manager page says so instead of faking entries.
 */

const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

function execFileP(file, args) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: 15000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

const RUN_KEYS = [
  { hive: 'HKCU', path: 'Software\\Microsoft\\Windows\\CurrentVersion\\Run' },
  { hive: 'HKLM', path: 'Software\\Microsoft\\Windows\\CurrentVersion\\Run' },
];

/** Parse `reg query` output. Values look like:
 *      Name    REG_SZ    C:\path\to\app.exe --args
 *
 * The registry type is captured with each entry: disabling an entry
 * rewrites it under a new name, and writing it back with the wrong type
 * corrupts its meaning (a REG_EXPAND_SZ "%ProgramFiles%\…" path stops
 * expanding if it is rewritten as REG_SZ). REG_MULTI_SZ and REG_BINARY
 * are recognised too so those entries are listed instead of invisible;
 * their values are passed back verbatim on a rename.
 */
const REG_TYPES = ['REG_SZ', 'REG_EXPAND_SZ', 'REG_DWORD', 'REG_MULTI_SZ', 'REG_BINARY', 'REG_QWORD'];
function parseRegQuery(stdout) {
  const entries = [];
  const typeAlt = REG_TYPES.join('|');
  for (const line of stdout.split(/\r?\n/)) {
    const m = line.match(new RegExp('^\\s+(\\S.*?)\\s+(' + typeAlt + ')\\s+(.*)$'));
    if (m) entries.push({ name: m[1].trim(), type: m[2], command: m[3].trim() });
  }
  return entries;
}

async function listWindows() {
  const out = [];
  for (const key of RUN_KEYS) {
    const { stdout } = await execFileP('reg', ['query', `${key.hive}\\${key.path}`]);
    for (const e of parseRegQuery(stdout)) {
      const disabled = e.name.endsWith('.bamboost-disabled');
      out.push({
        id: `reg:${key.hive}:${e.name}`,
        source: 'registry',
        hive: key.hive,
        name: disabled ? e.name.replace(/\.bamboost-disabled$/, '') : e.name,
        command: e.command,
        type: e.type,
        enabled: !disabled,
        location: `${key.hive}\\${key.path}`,
      });
    }
  }
  // Startup folders
  const folders = [
    path.join(os.homedir(), 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'),
    path.join(process.env.ProgramData || 'C:\\ProgramData', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'StartUp'),
  ];
  for (const folder of folders) {
    let files = [];
    try { files = fs.readdirSync(folder); } catch (e) { continue; }
    for (const f of files) {
      if (!/\.lnk$/i.test(f) && !/\.lnk\.disabled$/i.test(f)) continue;
      const disabled = /\.disabled$/i.test(f);
      out.push({
        id: `folder:${path.join(folder, f)}`,
        source: 'folder',
        name: f.replace(/\.lnk(\.disabled)?$/i, ''),
        command: path.join(folder, f),
        enabled: !disabled,
        location: folder,
      });
    }
  }
  return out;
}

async function setRegistryEnabled(entry, enable) {
  const keyPath = `${entry.hive}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run`;
  const currentName = entry.enabled ? entry.name : `${entry.name}.bamboost-disabled`;
  const targetName = enable ? entry.name : `${entry.name}.bamboost-disabled`;
  // Rename by reading the value, writing it under the new name, deleting old.
  const q = await execFileP('reg', ['query', keyPath, '/v', currentName]);
  const parsed = parseRegQuery(q.stdout);
  if (!parsed.length) return { ok: false, error: 'Could not read the current startup value.' };
  const value = parsed[0].command;
  // Write it back with its ORIGINAL registry type — a REG_EXPAND_SZ
  // "%ProgramFiles%\…" path (or a DWORD) must not come back as REG_SZ.
  // REG_BINARY is written as a continuous hex string (reg query shows it
  // space-separated); other types are passed back verbatim.
  const type = parsed[0].type || 'REG_SZ';
  const writeValue = type === 'REG_BINARY' ? value.replace(/\s+/g, '') : value;
  const add = await execFileP('reg', ['add', keyPath, '/v', targetName, '/t', type, '/d', writeValue, '/f']);
  if (add.err) return { ok: false, error: add.stderr || 'Failed to write the startup value.' };
  const del = await execFileP('reg', ['delete', keyPath, '/v', currentName, '/f']);
  if (del.err) {
    // Roll back: remove the new value we just created.
    await execFileP('reg', ['delete', keyPath, '/v', targetName, '/f']);
    return { ok: false, error: 'Failed to remove the old startup value — nothing was changed.' };
  }
  return { ok: true, backup: { hive: entry.hive, name: entry.name, value, type } };
}

async function setFolderEnabled(entry, enable) {
  const src = entry.command;
  const dst = enable
    ? src.replace(/\.lnk\.disabled$/i, '.lnk')
    : src.replace(/\.lnk$/i, '.lnk.disabled');
  try {
    fs.renameSync(src, dst);
    return { ok: true, backup: { path: src } };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

async function list() {
  if (process.platform !== 'win32') {
    return {
      entries: [],
      available: false,
      reason: 'Startup management reads Windows registry Run keys and the Startup folder. This system is not Windows, so there are no Windows startup entries to manage.',
    };
  }
  return listCached();
}

// Startup entries change only when the user (or an installer) adds or
// removes one — not every 2 seconds. Cache the list 5 minutes so the
// dashboard tick stops running two `reg query` spawns per tick.
// invalidate() is called after every mutation below, so the list the
// user sees after toggling an entry is always the fresh one.
let _listCache = null; // { at, value }
async function listCached() {
  const now = Date.now();
  if (_listCache && now - _listCache.at < 5 * 60 * 1000) return _listCache.value;
  let value;
  try {
    const entries = await listWindows();
    value = { entries, available: true, reason: null };
  } catch (e) {
    value = { entries: [], available: false, reason: `Could not read startup entries: ${e.message}` };
  }
  if (value.available) _listCache = { at: now, value };
  return value;
}
function invalidate() { _listCache = null; }

async function setEnabled(entry, enable) {
  if (process.platform !== 'win32') return { ok: false, error: 'Startup management is only available on Windows.' };
  let res;
  if (entry.source === 'registry') res = await setRegistryEnabled(entry, enable);
  else if (entry.source === 'folder') res = await setFolderEnabled(entry, enable);
  else return { ok: false, error: 'Unknown startup entry source.' };
  if (res && res.ok) invalidate();
  return res;
}

module.exports = { list, setEnabled, parseRegQuery, invalidate };
