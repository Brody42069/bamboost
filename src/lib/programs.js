'use strict';
/**
 * programs.js — real installed-program list (Windows registry).
 *
 * Reads the Uninstall keys:
 *   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall
 *   HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall
 *   HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall
 *
 * Fields come straight from the registry: DisplayName, DisplayVersion,
 * Publisher, InstallDate, EstimatedSize (KB). No guessing.
 *
 * On Linux/macOS returns an empty list with an honest reason.
 */

const { execFile } = require('child_process');

function execFileP(file, args) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: 30000 }, (err, stdout) => {
      resolve({ err, stdout: stdout || '' });
    });
  });
}

const KEYS = [
  'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
  'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
  'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
];

function parseUninstallDump(stdout) {
  // `reg query <key> /s` dumps every subkey with its values.
  const programs = [];
  let current = null;
  const flush = () => {
    if (current && current.DisplayName && !current.SystemComponent) {
      // Normalise: callers (fan vendor detection, telemetry notes) read
      // `p.name`. Keep DisplayName too — the renderer and Time Machine
      // baseline diff read that field.
      current.name = current.DisplayName;
      programs.push(current);
    }
    current = null;
  };
  for (const line of stdout.split(/\r?\n/)) {
    const keyMatch = line.match(/^HKEY_[^\r\n]+$/);
    if (keyMatch) {
      flush();
      current = { key: keyMatch[0] };
      continue;
    }
    if (!current) continue;
    const m = line.match(/^\s+(DisplayName|DisplayVersion|Publisher|InstallDate|EstimatedSize|SystemComponent|UninstallString)\s+REG_\w+\s+(.*)$/);
    if (m) {
      const k = m[1];
      const v = m[2].trim();
      if (k === 'EstimatedSize') current.sizeKB = parseInt(v, 10) || null;
      else if (k === 'SystemComponent') current.SystemComponent = v === '0x1';
      else current[k] = v;
    }
  }
  flush();
  // Dedupe by name (32-bit and 64-bit keys can repeat).
  const seen = new Set();
  return programs
    .filter((p) => { const k = p.DisplayName.toLowerCase(); if (seen.has(k)) return false; seen.add(k); return true; })
    .sort((a, b) => a.DisplayName.localeCompare(b.DisplayName));
}

async function listPrograms() {
  if (process.platform !== 'win32') {
    return {
      programs: [], available: false,
      reason: 'Installed programs are read from the Windows registry Uninstall keys. This system is not Windows.',
    };
  }
  return listProgramsCached();
}

// The installed-programs list is a full recursive dump of the Uninstall
// keys — slow, and it changes only when software is installed or
// removed. Cache it 5 minutes (fan vendor checks and the program
// lists both read it); a failed read is never cached.
let _programsCache = null; // { at, value }
async function listProgramsCached() {
  const now = Date.now();
  if (_programsCache && now - _programsCache.at < 5 * 60 * 1000) return _programsCache.value;
  let all = [];
  let anyOk = false;
  for (const key of KEYS) {
    const { err, stdout } = await execFileP('reg', ['query', key, '/s']);
    if (!err) anyOk = true;
    all = all.concat(parseUninstallDump(stdout));
  }
  const seen = new Set();
  const deduped = all.filter((p) => {
    const k = p.DisplayName.toLowerCase();
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  // Only cache a read that actually worked. If every reg query failed,
  // caching {programs: [], available: true} would report "no programs
  // installed" as a successful answer for 5 minutes — a single missing
  // key is fine (other keys can still succeed), but zero successes is
  // a failed read, not an empty machine.
  if (!anyOk) return { programs: [], available: false, reason: 'Could not read the installed-programs list from the registry.' };
  const value = { programs: deduped, available: true, reason: null };
  _programsCache = { at: now, value };
  return value;
}

// `list` is the alias the callers use (fan.js, main.js telemetry-notes).
// parseUninstallDump is exported for testing (a real `reg query` dump can
// be fed to it without Windows).
module.exports = { listPrograms, list: listPrograms, parseUninstallDump };
