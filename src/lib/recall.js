'use strict';
/**
 * recall.js — Recall & AI-privacy audit (AI Threat Shield #7).
 *
 * One screen that answers: is Windows Recall on, how much has it
 * stored, and can I delete it and switch it off? Plus an audit of
 * Copilot+ AI features and which apps have AI permissions.
 *
 * What Recall is: Windows 11 24H2+ on Copilot+ PCs takes screenshots
 * of almost everything you do and stores up to three months of them
 * locally — passwords, bank statements, private photos — in one place.
 * Its sensitive-information filter demonstrably misses credit card
 * numbers, CVCs and passwords in independent testing, so the filter
 * is not a safety net.
 *
 * What BamBoost checks (Windows only, PowerShell + registry + folders):
 *  - The Recall group-policy key (AllowRecallEnablement) — 0 means an
 *    admin has disabled it.
 *  - The Recall snapshot store folder (%LOCALAPPDATA%\CoreAIPlatform.00)
 *    — how much it holds, if it exists at all.
 *  - Whether this is a Copilot+ PC at all (Windows 11 24H2+, NPU-class
 *    processor: Snapdragon X, Ryzen AI, Core Ultra).
 *  - Whether the Copilot app is installed.
 *
 * Honest limits: on most PCs today the answer is "Recall is not on
 * this PC" — and that is itself a useful answer. Windows does not
 * expose per-app AI permissions in one place, so BamBoost says so and
 * shows what CAN be checked instead of inventing a list. Delete and
 * disable are offered with confirmation; disabling via policy needs
 * administrator rights and the UI says so.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

function dirSizeBytes(root) {
  let total = 0;
  let files = 0;
  const stack = [root];
  while (stack.length && files < 100000) {
    const cur = stack.pop();
    let entries;
    try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
      const full = path.join(cur, e.name);
      try {
        if (e.isSymbolicLink()) continue;
        if (e.isDirectory()) { stack.push(full); continue; }
        if (e.isFile()) { total += fs.statSync(full).size; files += 1; }
      } catch (err) { /* skip */ }
    }
  }
  return { bytes: total, files };
}

async function audit() {
  if (process.platform !== 'win32') {
    return { available: false, reason: 'Windows Recall is a Windows 11 feature — it does not exist on this platform.' };
  }
  const ps = `
$out = @{}
$out.WindowsBuild = [System.Environment]::OSVersion.Version.Build
$out.WindowsVersion = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').DisplayVersion
try { $p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' -ErrorAction Stop; $out.PolicyAllowRecall = $p.AllowRecallEnablement } catch { $out.PolicyAllowRecall = $null }
try { $p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\WindowsAI' -ErrorAction Stop; $out.PolicyAllowRecall2 = $p.AllowRecallEnablement } catch { $out.PolicyAllowRecall2 = $null }
try { $cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name; $out.Processor = $cpu } catch { $out.Processor = $null }
try { $out.CopilotAppx = @((Get-AppxPackage -Name '*Copilot*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)) } catch { $out.CopilotAppx = @() }
$out | ConvertTo-Json -Depth 2 -Compress
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 30000);
  let info = { WindowsBuild: null, WindowsVersion: null, PolicyAllowRecall: null, Processor: null, CopilotAppx: [] };
  if (!err) {
    try { info = { ...info, ...JSON.parse(stdout) }; } catch (e) { /* use defaults */ }
  }

  const build = info.WindowsBuild || 0;
  const is24H2Plus = build >= 26100;
  const proc = (info.Processor || '').toLowerCase();
  const looksCopilotPlus = proc.includes('snapdragon') && proc.includes(' x ')
    || proc.includes('ryzen ai')
    || (proc.includes('core ultra') && (proc.includes('series 2') || proc.includes(' 2')));
  // Recall snapshot store.
  const storeDir = path.join(os.homedir(), 'AppData', 'Local', 'CoreAIPlatform.00');
  let store = { exists: false, bytes: 0, files: 0 };
  try {
    if (fs.statSync(storeDir).isDirectory()) {
      const s = dirSizeBytes(storeDir);
      store = { exists: true, bytes: s.bytes, files: s.files, path: storeDir };
    }
  } catch (e) { /* no store */ }

  const policy = info.PolicyAllowRecall != null ? info.PolicyAllowRecall : info.PolicyAllowRecall2;
  const policyDisabled = policy === 0;
  const recallPresent = is24H2Plus && (looksCopilotPlus || store.exists);
  const recallOn = recallPresent && !policyDisabled && store.exists;

  let status = 'not-present';
  let headline = 'Recall is not on this PC.';
  let detail = 'This PC is not a Copilot+ PC, or Windows Recall was never enabled here. Nothing is being screenshotted in the background — that is itself a good answer.';
  if (policyDisabled) {
    status = 'disabled-by-policy';
    headline = 'Recall is switched off by policy.';
    detail = 'An administrator policy (AllowRecallEnablement = 0) disables Recall on this PC.';
  } else if (recallOn) {
    status = 'on';
    headline = 'Recall is ON and storing snapshots.';
    detail = 'Recall is taking screenshots of what you do and storing them locally. Its sensitive-information filter demonstrably misses credit card numbers, CVCs and passwords in independent testing — do not rely on it to protect private information.';
  } else if (recallPresent) {
    status = 'present-off';
    headline = 'Recall exists on this PC but is not storing snapshots.';
    detail = 'This looks like a Copilot+ PC, but no snapshot store was found. Recall may be switched off in Settings, or it has never run.';
  }

  return {
    available: true,
    status,
    headline,
    detail,
    windowsBuild: build,
    windowsVersion: info.WindowsVersion,
    is24H2Plus,
    looksCopilotPlus,
    processor: info.Processor,
    policyAllowRecall: policy,
    policyDisabled,
    store,
    copilotInstalled: (info.CopilotAppx || []).length > 0,
    copilotPackages: info.CopilotAppx || [],
    aiPermissionsNote: 'Windows does not expose per-app AI permissions in one place — there is no single list of "which apps can use AI" to show. What can be checked: the Copilot app above, and mic/camera/location consent on the Privacy page. If Windows adds a real AI-permissions list, BamBoost will read it.',
    filterWarning: 'Independent testing found Recall\u2019s sensitive-information filter misses credit card numbers, CVCs and passwords. A filter that sometimes works is not protection — if Recall is on, assume anything on screen can end up in the snapshot store.',
  };
}

/** Delete the Recall snapshot store (with the caller's confirmation). */
function deleteStore() {
  if (process.platform !== 'win32') return { ok: false, error: 'Recall is a Windows feature.' };
  const storeDir = path.join(os.homedir(), 'AppData', 'Local', 'CoreAIPlatform.00');
  try {
    if (!fs.existsSync(storeDir)) return { ok: false, error: 'No Recall snapshot store was found — there is nothing to delete.' };
    fs.rmSync(storeDir, { recursive: true, force: true });
    // M55: the old message said new snapshots would only appear if
    // Recall was switched back on — but deleting the store does not
    // switch Recall off, so snapshots can reappear with Recall still
    // on. Say what is actually true, and point at the disable step.
    return { ok: true, detail: 'The Recall snapshot store was deleted. Deleting the store does not switch Recall off — new snapshots can appear again unless Recall is also switched off (use "Switch Recall off" below).' };
  } catch (e) {
    return { ok: false, error: 'Could not delete the snapshot store: ' + e.message + '. It may be in use — close Recall-related apps and try again.' };
  }
}

/** Disable Recall via the group-policy key (needs administrator rights). */
async function disableRecall() {
  if (process.platform !== 'win32') return { ok: false, error: 'Recall is a Windows feature.' };
  const ps = `New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' -Name 'AllowRecallEnablement' -Value 0 -Type DWord; (Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI').AllowRecallEnablement`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 30000);
  if (err) return { ok: false, error: 'Could not write the policy key — administrator rights are needed. Right-click BamBoost and choose "Run as administrator", then try again.' };
  const v = (stdout || '').trim();
  if (v === '0') return { ok: true, detail: 'Recall is now disabled by policy (AllowRecallEnablement = 0). A restart may be needed for Windows to apply it fully.' };
  return { ok: false, error: 'The policy key did not read back as disabled (got "' + v + '").' };
}

module.exports = { audit, deleteStore, disableRecall };
