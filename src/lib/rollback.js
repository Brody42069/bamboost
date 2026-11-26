'use strict';
/**
 * rollback.js — Update Staging with Rollback Point.
 *
 * Updates don't install silently — they stage first, with a safety net:
 *   1. Before any update, BamBoost creates a restore point (real Windows
 *      System Restore, via PowerShell Checkpoint-Computer) and a driver
 *      capsule (see capsule.js).
 *   2. The update installs only when you say so.
 *   3. If it goes wrong, one click rolls back: restore the driver
 *      capsule, or restore the system to the restore point.
 *
 * Honest limits: System Restore must be enabled on the drive — on many
 * PCs it's off by default, and BamBoost offers to turn it on (with
 * confirmation). A restore point is not a backup: it restores system
 * files and drivers, not your documents.
 */

const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 120000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function restoreStatus() {
  if (process.platform !== 'win32') return { available: false, reason: 'System Restore is a Windows feature.' };
  const { stdout } = await execFileP('powershell', ['-NoProfile', '-Command',
    `Get-ComputerRestorePoint | Select-Object -First 5 CreationTime, Description, SequenceNumber | ConvertTo-Json -Compress`], 60000);
  let points = [];
  try {
    const parsed = JSON.parse(stdout || 'null');
    if (parsed) points = Array.isArray(parsed) ? parsed : [parsed];
  } catch (e) { /* no points */ }
  const enabled = await execFileP('powershell', ['-NoProfile', '-Command',
    `(Get-CimInstance -Namespace root/default -ClassName SystemRestoreConfig).RPSessionInterval`], 30000);
  return { available: true, points, note: points.length ? '' : 'No restore points exist yet on this PC.' };
}

async function createRestorePoint(description) {
  if (process.platform !== 'win32') return { ok: false, error: 'System Restore is a Windows feature.' };
  const desc = (description || 'BamBoost update staging').replace(/'/g, "''");
  const { err, stdout, stderr } = await execFileP('powershell', ['-NoProfile', '-Command',
    `Checkpoint-Computer -Description '${desc}' -RestorePointType 'MODIFY_SETTINGS'`], 120000);
  const out = (stdout + stderr).trim();
  if (err) {
    return { ok: false, error: 'Could not create a restore point: ' + out.slice(-300) + ' (System Restore may be disabled on this drive — BamBoost can help you enable it.)' };
  }
  return { ok: true };
}

async function enableRestore(drive) {
  if (process.platform !== 'win32') return { ok: false, error: 'Windows only.' };
  const d = (drive || 'C:').replace(/'/g, "''");
  const { err, stderr } = await execFileP('powershell', ['-NoProfile', '-Command',
    `Enable-ComputerRestore -Drive '${d}'`], 120000);
  if (err) return { ok: false, error: 'Could not enable System Restore: ' + (stderr || '').slice(-300) };
  return { ok: true };
}

module.exports = { restoreStatus, createRestorePoint, enableRestore };
