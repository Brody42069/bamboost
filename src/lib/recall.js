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
 *    admin has disabled it — in HKLM (device) and HKCU (this user),
 *    plus the PolicyManager copy Windows keeps for MDM-managed PCs.
 *  - DisableAIDataAnalysis (HKLM and HKCU) — 1 means snapshots are
 *    not saved and ones already saved are deleted when the policy
 *    takes effect. This is the "Turn off saving snapshots" policy.
 *  - The Recall snapshot store folder (%LOCALAPPDATA%\CoreAIPlatform.00)
 *    — how much it holds, if it exists at all. The user's opt-in to
 *    save snapshots has NO documented registry value, so the store
 *    itself is the evidence of use: no store, no snapshots saved.
 *  - Whether this is a Copilot+ PC at all (Windows 11 24H2+, NPU-class
 *    processor: Snapdragon X, Ryzen AI, Core Ultra).
 *  - Whether the Copilot app is installed.
 *  - Generative-AI permissions — the REAL per-app list, from the
 *    ConsentStore (HKCU\...\CapabilityAccessManager\ConsentStore\
 *    generativeAI): the master Value (Allow/Deny) plus one subkey per
 *    app that has asked for AI access, each with its own Allow/Deny.
 *    Only apps that have asked appear; an empty list means no app has
 *    asked (or this build has no Generative AI page yet — 23H2+).
 *
 * PowerShell runs through the shared persistent shell (lib/powershell.js)
 * — one shell for the session, not a cold powershell.exe per call.
 *
 * Honest limits: on most PCs today the answer is "Recall is not on
 * this PC" — and that is itself a useful answer. Delete and disable
 * are offered with confirmation; disabling via policy needs
 * administrator rights and the UI says so.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { runPs } = require('./powershell');

/** Run a script through the shared shell; null when it did not answer. */
async function runScript(script) {
  return runPs(script, { timeoutMs: 30000 });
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
try { $p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' -ErrorAction Stop; $out.PolicyAllowRecall = $p.AllowRecallEnablement; $out.DisableAiDataAnalysis = $p.DisableAIDataAnalysis } catch { $out.PolicyAllowRecall = $null; $out.DisableAiDataAnalysis = $null }
try { $p = Get-ItemProperty 'HKCU:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' -ErrorAction Stop; $out.PolicyAllowRecallUser = $p.AllowRecallEnablement; $out.DisableAiDataAnalysisUser = $p.DisableAIDataAnalysis } catch { $out.PolicyAllowRecallUser = $null; $out.DisableAiDataAnalysisUser = $null }
try { $p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\WindowsAI' -ErrorAction Stop; $out.PolicyAllowRecall2 = $p.AllowRecallEnablement } catch { $out.PolicyAllowRecall2 = $null }
try { $cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name; $out.Processor = $cpu } catch { $out.Processor = $null }
try { $out.CopilotAppx = @((Get-AppxPackage -Name '*Copilot*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)) } catch { $out.CopilotAppx = @() }
try { $p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppPrivacy' -ErrorAction Stop; $out.GenAiPolicy = $p.LetAppsAccessGenerativeAI } catch { $out.GenAiPolicy = $null }
$out.GenAiValue = $null; $out.GenAiApps = @(); $out.GenAiStoreExists = $false
try {
  $k = Get-Item 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\generativeAI' -ErrorAction Stop
  $out.GenAiStoreExists = $true
  $out.GenAiValue = $k.GetValue('Value')
  foreach ($sub in (Get-ChildItem $k.PSPath -ErrorAction SilentlyContinue)) {
    $v = $sub.GetValue('Value')
    if ($v) { $out.GenAiApps += @{ app = $sub.PSChildName; value = [string]$v } }
  }
} catch { }
$out | ConvertTo-Json -Depth 3 -Compress
`;
  const stdout = await runScript(ps);
  let info = { WindowsBuild: null, WindowsVersion: null, PolicyAllowRecall: null, Processor: null, CopilotAppx: [], GenAiApps: [] };
  if (stdout != null) {
    try { info = { ...info, ...JSON.parse(stdout) }; } catch (e) { /* use defaults */ }
  } else {
    return { available: false, reason: 'Could not read Recall state — PowerShell did not answer. Try again; if it keeps failing, restart BamBoost.' };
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
  // DisableAIDataAnalysis = 1 (device or user policy) means snapshots
  // are not saved, and ones already saved are deleted when the policy
  // takes effect — the "Turn off saving snapshots" policy.
  const disableAi = info.DisableAiDataAnalysis === 1 || info.DisableAiDataAnalysisUser === 1;
  const recallPresent = is24H2Plus && (looksCopilotPlus || store.exists);
  const recallOn = recallPresent && !policyDisabled && !disableAi && store.exists;

  let status = 'not-present';
  let headline = 'Recall is not on this PC.';
  let detail = 'This PC is not a Copilot+ PC, or Windows Recall was never enabled here. Nothing is being screenshotted in the background — that is itself a good answer.';
  if (policyDisabled) {
    status = 'disabled-by-policy';
    headline = 'Recall is switched off by policy.';
    detail = 'An administrator policy (AllowRecallEnablement = 0) disables Recall on this PC.';
  } else if (disableAi) {
    status = 'saving-disabled';
    headline = 'Recall is not saving snapshots — a policy stops it.';
    detail = 'A policy (DisableAIDataAnalysis = 1) stops Recall saving snapshots, and deletes ones already saved when it takes effect. The user still cannot be opted in by an admin — saving snapshots always needs the user\u2019s own opt-in.' + (store.exists ? ' A snapshot store is still present (' + store.files + ' file(s)) — delete it below to clear what was saved before the policy applied.' : '');
  } else if (recallOn) {
    status = 'on';
    headline = 'Recall is ON and storing snapshots.';
    detail = 'Recall is taking screenshots of what you do and storing them locally. Its sensitive-information filter demonstrably misses credit card numbers, CVCs and passwords in independent testing — do not rely on it to protect private information.';
  } else if (recallPresent) {
    status = 'present-off';
    headline = 'Recall exists on this PC but is not storing snapshots.';
    detail = 'This looks like a Copilot+ PC, but no snapshot store was found. Recall may be switched off in Settings, or it has never run.';
  }

  // Generative-AI permissions, read for real from the ConsentStore.
  // Only apps that have asked for AI access appear here. An empty list
  // with the store present means no app has asked yet — not a failure.
  const genAiApps = Array.isArray(info.GenAiApps) ? info.GenAiApps : [];
  const genAi = {
    storeExists: !!info.GenAiStoreExists,
    masterValue: info.GenAiValue != null ? String(info.GenAiValue) : null,
    policy: info.GenAiPolicy != null ? info.GenAiPolicy : null,
    apps: genAiApps.map((a) => ({ app: String(a.app || ''), value: String(a.value || '') })).filter((a) => a.app),
  };
  const aiPermissionsNote = !genAi.storeExists
    ? 'No generative-AI permission store was found on this PC (Settings > Privacy & security > Generative AI arrived in Windows 11 23H2) — so there is no per-app AI-permissions list to show.'
    : genAi.apps.length
      ? genAi.apps.length + ' app(s) have asked for generative-AI access — see the list. Only apps that have asked appear here.'
      : 'The generative-AI permission store exists, but no app has asked for AI access yet — so the per-app list is empty. That is a clean answer, not a missing one.';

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
    policyAllowRecallUser: info.PolicyAllowRecallUser != null ? info.PolicyAllowRecallUser : null,
    policyDisabled,
    disableAiDataAnalysis: disableAi,
    store,
    copilotInstalled: (info.CopilotAppx || []).length > 0,
    copilotPackages: info.CopilotAppx || [],
    genAi,
    aiPermissionsNote,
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
  const stdout = await runScript(ps);
  if (stdout == null) return { ok: false, error: 'Could not write the policy key — administrator rights are needed. Right-click BamBoost and choose "Run as administrator", then try again.' };
  const v = (stdout || '').trim();
  if (v === '0') return { ok: true, detail: 'Recall is now disabled by policy (AllowRecallEnablement = 0). A restart may be needed for Windows to apply it fully.' };
  return { ok: false, error: 'The policy key did not read back as disabled (got "' + v + '").' };
}

module.exports = { audit, deleteStore, disableRecall };
