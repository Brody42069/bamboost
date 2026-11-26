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

async function upgradeList() {
  if (process.platform !== 'win32') return { available: false, reason: 'winget is a Windows package manager.' };
  const { err, stdout, stderr } = await execFileP('winget', ['upgrade'], 120000);
  if (err) {
    const msg = (stderr || '').trim() || (stdout || '').trim();
    if (/not recognized|not found/i.test(msg)) return { available: false, reason: 'winget is not installed. It ships with the Microsoft Store version of App Installer.' };
    return { available: false, reason: 'winget upgrade did not complete: ' + msg.slice(0, 200) };
  }
  const lines = stdout.split('\n');
  const items = [];
  let inTable = false;
  for (const line of lines) {
    if (/^Name\s+Id\s+Version/i.test(line)) { inTable = true; continue; }
    if (inTable && /^-+\s/.test(line)) continue;
    if (!inTable) continue;
    if (!line.trim()) continue;
    // Columns: Name | Id | Version | Available | Source — split on 2+ spaces.
    const cols = line.trim().split(/\s{2,}/);
    if (cols.length >= 4) {
      items.push({ name: cols[0], id: cols[1], version: cols[2], available: cols[3], source: cols[4] || '' });
    }
  }
  return { available: true, items };
}

async function upgrade(id, name) {
  if (process.platform !== 'win32') return { ok: false, error: 'winget is a Windows package manager.' };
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

module.exports = { upgradeList, upgrade };
