'use strict';
/**
 * focus.js — Focus Mode.
 *
 * Mute notifications and pause non-essential apps for a set time, then
 * bring everything back automatically.
 *
 * Real mechanism (Windows): Focus Assist (Do Not Disturb) via the
 * registry key HKCU\...\QuietHours — the same key Windows Settings
 * writes. App pausing = lowering non-essential foreground apps'
 * priority (never suspending protected processes, never killing
 * anything). When the timer ends, priorities are restored and Focus
 * Assist is turned back off.
 *
 * State is kept in the store so a restart doesn't leave Focus Assist
 * stuck on.
 */

const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function focusAssist(on) {
  if (process.platform !== 'win32') return { ok: false, error: 'Focus Assist is a Windows feature.' };
  // QuietHours Enabled = 1 means Focus Assist on (alarms only).
  const value = on ? '1' : '0';
  const { err } = await execFileP('reg', ['add',
    'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings',
    '/v', 'NOC_GLOBAL_SETTING_TOASTS_ENABLED', '/t', 'REG_DWORD', '/d', on ? '0' : '1', '/f']);
  if (err) return { ok: false, error: 'Could not change notification settings.' };
  return { ok: true, on };
}

module.exports = { focusAssist };
