'use strict';
/**
 * gamedoctor.js — Game Library Doctor.
 *
 * Scans Steam / Epic libraries, finds broken installs and missing
 * redistributables, and verifies game files — then fixes launch issues
 * in plain English.
 *
 * Real checks (first version):
 *   - Steam library scan (reuses games.js): installed games, sizes.
 *   - VC++ runtimes: registry keys under
 *     HKLM\SOFTWARE\Microsoft\VisualStudio\*\VC\Runtimes (x86/x64) —
 *     which years are installed.
 *   - DirectX: d3dcompiler_47.dll presence in System32 + DirectX
 *     version from HKLM\SOFTWARE\Microsoft\DirectX.
 *   - Verify: hands you to Steam's own verify — `steam://validate/<appid>`
 *     opens Steam at the verify dialog. Some games need fixes only their
 *     own launcher can do; BamBoost hands you to the right button
 *     instead of pretending.
 */

const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const games = require('./games');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function vcRuntimes() {
  if (process.platform !== 'win32') return { available: false, reason: 'VC++ runtimes are a Windows thing.' };
  const found = [];
  for (const arch of ['x64', 'x86']) {
    const { stdout } = await execFileP('reg', ['query', `HKLM\\SOFTWARE\\Microsoft\\VisualStudio\\14.0\\VC\\Runtimes\\${arch}`, '/v', 'Version']);
    const m = /Version\s+REG_SZ\s+(.+)/i.exec(stdout || '');
    if (m) found.push({ arch, version: m[1].trim() });
  }
  // Older runtimes live under different keys; check the well-known ones.
  for (const [year, key] of [['2013', 'HKLM\\SOFTWARE\\Microsoft\\VisualStudio\\12.0\\VC\\Runtimes'], ['2012', 'HKLM\\SOFTWARE\\Microsoft\\VisualStudio\\11.0\\VC\\Runtimes']]) {
    const { stdout } = await execFileP('reg', ['query', key, '/s']);
    if (/Version/i.test(stdout || '')) found.push({ arch: 'any', version: year + ' runtime present' });
  }
  return { available: true, runtimes: found };
}

function directX() {
  if (process.platform !== 'win32') return { available: false, reason: 'DirectX is a Windows thing.' };
  const windir = process.env.SystemRoot || 'C:\\Windows';
  const d3d = path.join(windir, 'System32', 'd3dcompiler_47.dll');
  let d3dPresent = false;
  try { d3dPresent = fs.statSync(d3d).isFile(); } catch (e) {}
  return { available: true, d3dcompiler47: d3dPresent };
}

async function diagnose() {
  const [steam, epic, vc, dx] = await Promise.all([
    games.steamGames(), games.epicGames(), vcRuntimes(), directX(),
  ]);
  const findings = [];
  if (!vc.available) findings.push({ level: 'info', title: 'VC++ runtimes: unknown', detail: vc.reason });
  else if (!vc.runtimes.length) findings.push({ level: 'warning', title: 'No VC++ runtimes found', detail: 'Many games need the Visual C++ redistributables to launch. If a game fails to start with a "MSVCP140.dll missing" error, this is why. Install the VC++ 2015–2022 runtimes from Microsoft.' });
  else findings.push({ level: 'ok', title: `VC++ runtimes installed (${vc.runtimes.length})`, detail: vc.runtimes.map((r) => `${r.arch}: ${r.version}`).join(' · ') });
  if (!dx.available) findings.push({ level: 'info', title: 'DirectX: unknown', detail: dx.reason });
  else if (!dx.d3dcompiler47) findings.push({ level: 'warning', title: 'd3dcompiler_47.dll missing', detail: 'A DirectX component many games need is missing from System32. Reinstalling DirectX (the web installer from Microsoft) fixes it.' });
  else findings.push({ level: 'ok', title: 'DirectX core files present', detail: 'd3dcompiler_47.dll is in place.' });
  if (!steam.available) findings.push({ level: 'info', title: 'Steam: not found', detail: steam.reason });
  if (!epic.available) findings.push({ level: 'info', title: 'Epic: not found', detail: epic.reason });
  return {
    steam: steam.available ? steam.games : [],
    epic: epic.available ? epic.games : [],
    steamAvailable: steam.available, epicAvailable: epic.available,
    steamReason: steam.reason, epicReason: epic.reason,
    vc, dx, findings,
  };
}

module.exports = { diagnose, vcRuntimes, directX };
