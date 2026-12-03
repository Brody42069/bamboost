'use strict';
/**
 * backup.js — Backup guardian.
 *
 * Checks whether Documents / Pictures / Desktop are actually backed up,
 * using evidence BamBoost can really read:
 *   - Is the folder inside the OneDrive folder (Known Folder Move)?
 *     Compares the folder's real path with the OneDrive root from the
 *     registry (HKCU\Software\Microsoft\OneDrive\UserFolder).
 *   - Is OneDrive.exe running right now?
 *   - Is File History turned on? (registry: HKLM\...\Windows FileHistory,
 *     "Enabled" value)
 *
 * If there is no evidence a folder is backed up, BamBoost says so plainly:
 * "No evidence this folder is backed up." It never claims a backup exists
 * without evidence. Sync-error detail (per-file sync state) lives inside
 * OneDrive and is not exposed to other apps — BamBoost says that too.
 */

const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 15000 }, (err, stdout) => {
      resolve({ err, stdout: stdout || '' });
    });
  });
}

async function oneDriveRoot() {
  if (process.platform !== 'win32') return null;
  const { err, stdout } = await execFileP('reg', ['query', 'HKCU\\Software\\Microsoft\\OneDrive', '/v', 'UserFolder']);
  if (err) return null;
  const m = /UserFolder\s+REG_SZ\s+(.+)/i.exec(stdout);
  return m ? m[1].trim() : null;
}

async function oneDriveRunning() {
  const { stdout } = await execFileP('tasklist', ['/FI', 'IMAGENAME eq OneDrive.exe', '/NH']);
  return /onedrive\.exe/i.test(stdout);
}

async function fileHistoryEnabled() {
  if (process.platform !== 'win32') return { available: false, reason: 'File History is a Windows feature.' };
  const { err, stdout } = await execFileP('reg', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\FileHistory', '/v', 'Enabled']);
  if (err) return { available: false, reason: 'File History status could not be read.' };
  const m = /Enabled\s+REG_DWORD\s+0x(\d+)/i.exec(stdout);
  return { available: true, enabled: m ? parseInt(m[1], 16) === 1 : false };
}

function knownFolderPath(kind) {
  // Reads the real shell folder path (not a guess) via PowerShell.
  const names = { Documents: 'My Documents', Pictures: 'My Pictures', Desktop: 'Desktop' };
  return execFileP('powershell', ['-NoProfile', '-Command', `[Environment]::GetFolderPath('${names[kind]}')`])
    .then(({ stdout }) => (stdout || '').trim() || path.join(os.homedir(), kind));
}

async function status() {
  const home = os.homedir();
  const odRoot = await oneDriveRoot();
  const odRunning = process.platform === 'win32' ? await oneDriveRunning() : false;
  const fh = await fileHistoryEnabled();
  const folders = [];
  for (const kind of ['Documents', 'Pictures', 'Desktop']) {
    const realPath = await knownFolderPath(kind);
    const inOneDrive = odRoot ? realPath.toLowerCase().startsWith(odRoot.toLowerCase()) : false;
    let backedUp = false;
    let evidence = '';
    if (inOneDrive) {
      backedUp = odRunning;
      evidence = odRunning
        ? 'Folder lives inside OneDrive and OneDrive is running — files should sync, but BamBoost cannot see whether they have actually synced. Pending files and sync errors live inside OneDrive and are not visible to other apps — if OneDrive shows a warning icon, open OneDrive to see it.'
        : 'Folder lives inside OneDrive, but OneDrive is not running right now — nothing is syncing until it starts.';
    } else if (fh.available && fh.enabled) {
      backedUp = true;
      evidence = 'File History is on — Windows keeps backup copies of this folder.';
    } else {
      evidence = 'No evidence this folder is backed up: it is not inside OneDrive, and File History is not on.';
    }
    folders.push({ kind, path: realPath, inOneDrive, backedUp, evidence });
  }
  return {
    available: true,
    oneDriveRoot: odRoot,
    oneDriveRunning: odRunning,
    fileHistory: fh,
    folders,
    note: 'BamBoost can see where folders live and whether OneDrive is running. Per-file sync errors live inside OneDrive and are not exposed to other apps — if OneDrive shows a warning icon, open OneDrive to see it.',
  };
}

module.exports = { status };
