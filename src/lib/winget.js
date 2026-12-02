'use strict';
/**
 * winget.js — installed-app updates via winget.
 *
 * `winget upgrade` lists real available updates for apps installed via
 * winget (and apps winget can track). Output is parsed honestly: if
 * winget is missing, slow, or returns something unexpected, BamBoost
 * says so instead of inventing a list.
 *
 * Upgrading runs `winget upgrade --id <id> --accept-source-agreements
 * --accept-package-agreements` ONLY after the user confirms that exact
 * app. Nothing is ever installed without an explicit per-item confirm.
 */

const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 120000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

/**
 * winget package ids look like `Microsoft.VisualStudioCode` or
 * `7zip.7zip` — letters, digits, dots, dashes and underscores, no
 * spaces. Anything else is not an id (it is a mis-parsed row), and
 * upgrade() refuses it before running anything.
 */
const WINGET_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

/** Find where each column starts in the `winget upgrade` header line. */
function columnOffsets(header) {
  const starts = {};
  for (const name of ['Id', 'Version', 'Available', 'Source']) {
    const m = new RegExp('\\s{2,}' + name + '\\b').exec(header);
    if (!m) return null;
    starts[name] = m.index + m[0].length - name.length;
  }
  return starts;
}

/**
 * Parse `winget upgrade` table output. M52: the old code split every
 * row on 2+ spaces, so an app name containing double spaces shifted
 * the columns and the wrong id could be upgraded. Columns are now
 * sliced by the header's own column positions, so a name with any
 * spacing stays in its own column. A header that cannot be found
 * (e.g. non-English winget output) returns an honest "could not
 * read" result instead of an empty list with no warning. Exported
 * for tests.
 */
function parseUpgradeTable(stdout) {
  const lines = (stdout || '').split('\n');
  let headerIdx = -1, cols = null;
  for (let i = 0; i < lines.length; i++) {
    if (/^Name\s+Id\s+Version/i.test(lines[i])) {
      headerIdx = i;
      cols = columnOffsets(lines[i]);
      break;
    }
  }
  if (headerIdx < 0) {
    return { ok: false, reason: 'winget listed updates in a format BamBoost could not read (the Name/Id/Version table header was not found — non-English winget output is not parsed).' };
  }
  if (!cols) {
    // Header found, but one of the Id/Version/Available/Source columns
    // could not be located — say that, not that the header was missing.
    return { ok: false, reason: 'winget listed updates in a format BamBoost could not read (the Name/Id/Version table header was found, but one of the Id/Version/Available/Source columns was missing).' };
  }
  const items = [];
  let skipped = 0;
  for (let i = headerIdx + 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim()) continue;
    if (/^-+\s/.test(line)) continue; // separator row
    const name = line.slice(0, cols.Id).trim();
    const id = line.slice(cols.Id, cols.Version).trim();
    const version = line.slice(cols.Version, cols.Available).trim();
    const available = line.slice(cols.Available, cols.Source).trim();
    const source = line.slice(cols.Source).trim();
    if (!name || !WINGET_ID_RE.test(id)) { skipped += 1; continue; }
    items.push({ name, id, version, available, source });
  }
  // Rows existed but none parsed cleanly — say so, don't show an
  // empty list as if nothing had updates.
  if (!items.length && skipped > 0) {
    return { ok: false, reason: `winget listed updates, but none of the ${skipped} row(s) could be read — the table layout is not what BamBoost expects.` };
  }
  return { ok: true, items, skipped };
}

async function upgradeList() {
  if (process.platform !== 'win32') return { available: false, reason: 'winget is a Windows package manager.' };
  const { err, stdout, stderr } = await execFileP('winget', ['upgrade'], 120000);
  if (err) {
    const msg = (stderr || '').trim() || (stdout || '').trim();
    if (/not recognized|not found/i.test(msg)) return { available: false, reason: 'winget is not installed. It ships with the Microsoft Store version of App Installer.' };
    return { available: false, reason: 'winget upgrade did not complete: ' + msg.slice(0, 200) };
  }
  const parsed = parseUpgradeTable(stdout);
  if (!parsed.ok) return { available: false, reason: parsed.reason };
  return { available: true, items: parsed.items, note: parsed.skipped ? `${parsed.skipped} row(s) could not be read and were skipped.` : undefined };
}

async function upgrade(id, name) {
  if (process.platform !== 'win32') return { ok: false, error: 'winget is a Windows package manager.' };
  // M52: upgrade(id) used to pass the id straight through unchecked.
  if (typeof id !== 'string' || !WINGET_ID_RE.test(id) || id.length > 128) {
    return { ok: false, error: `"${String(id).slice(0, 80)}" does not look like a winget package id (letters, digits, dots, dashes, underscores only) — refusing to upgrade it.` };
  }
  const { err, stdout, stderr } = await execFileP('winget', [
    'upgrade', '--id', id, '--accept-source-agreements', '--accept-package-agreements', '--silent',
  ], 300000);
  const out = (stdout + '\n' + stderr).trim();
  if (err) return { ok: false, error: `Upgrade of ${name} failed: ${out.slice(-300)}` };
  if (/No applicable update|No installed package found/i.test(out)) {
    return { ok: false, error: `No update was available for ${name} after all.` };
  }
  return { ok: true, output: out.slice(-500) };
}

module.exports = { upgradeList, upgrade, parseUpgradeTable, WINGET_ID_RE };
