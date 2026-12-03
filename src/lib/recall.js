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
 *  - The Recall optional-feature state — `Get-WindowsOptionalFeature
 *    -Online -FeatureName Recall` (Enabled = installed, Disabled =
 *    removed). DISM is slow, so this runs as ONE deliberate one-shot
 *    powershell.exe, never in the shared shell and never on a loop.
 *    A feature name Windows does not recognise means Recall is not
 *    installed as a removable component on this PC — that is itself
 *    the answer, not an error.
 *  - Click to Do, the other Copilot+ surface: the DisableClickToDo
 *    flag in the WindowsAI policy keys (device + user) and the
 *    HKCU Shell\ClickToDo key. A set flag means it is switched off;
 *    no flag anywhere means Windows exposes no on/off value BamBoost
 *    can read, and the audit says "unknown" instead of guessing —
 *    the Settings toggle (Privacy & security > Click to Do) is the
 *    place to check it by hand. Click to Do also refuses to run
 *    unless Secure Boot is on.
 *
 * PowerShell runs through the shared persistent shell (lib/powershell.js)
 * — one shell for the session, not a cold powershell.exe per call —
 * except the Recall optional-feature read, which is a deliberate
 * one-shot by design (see above).
 *
 * Honest limits: on most PCs today the answer is "Recall is not on
 * this PC" — and that is itself a useful answer. Delete and disable
 * are offered with confirmation; disabling via policy needs
 * administrator rights and the UI says so.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const { runPs } = require('./powershell');

/** Run a script through the shared shell; null when it did not answer. */
async function runScript(script) {
  return runPs(script, { timeoutMs: 30000 });
}

/**
 * One deliberate one-shot powershell.exe — used ONLY for the Recall
 * optional-feature read. Get-WindowsOptionalFeature is slow (DISM) and
 * must never run inside the shared shell, where it would block every
 * other read behind it, and never on a loop. Returns stdout, or null
 * when PowerShell did not answer within the timeout. Never throws.
 */
function runOneShotPs(script, timeoutMs) {
  return new Promise((resolve) => {
    if (process.platform !== 'win32') return resolve(null);
    execFile('powershell', ['-NoProfile', '-Command', script],
      { windowsHide: true, timeout: timeoutMs || 60000 }, (err, stdout) => {
        resolve(err ? null : (stdout || ''));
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

/**
 * Recall as a Windows optional feature: `Get-WindowsOptionalFeature
 * -Online -FeatureName Recall`. State Enabled means the component is
 * installed; Disabled (or Disabled with Payload Removed) means it has
 * been removed; a "feature name not found" error means this Windows
 * install has no Recall component at all. Slow DISM call — one-shot
 * only (see runOneShotPs), never in the shared shell, never on a loop.
 * Unreadable = unknown, never guessed.
 */
async function optionalFeatureState() {
  if (process.platform !== 'win32') {
    return { available: false, reason: 'Windows Recall is a Windows 11 feature — it does not exist on this platform.' };
  }
  const ps = `try { $f = Get-WindowsOptionalFeature -Online -FeatureName Recall -ErrorAction Stop; @{ feature = [string]$f.FeatureName; state = [string]$f.State } | ConvertTo-Json -Compress } catch { @{ error = $_.Exception.Message } | ConvertTo-Json -Compress }`;
  const stdout = await runOneShotPs(ps, 60000);
  if (stdout == null) {
    return { available: false, reason: 'The optional-feature check did not answer within 60 seconds — DISM can be slow on a busy PC. Try again; nothing was changed.' };
  }
  let parsed = {};
  try { parsed = JSON.parse(stdout); } catch (e) {
    return { available: false, reason: 'The optional-feature check came back unreadable.' };
  }
  if (parsed.error) {
    return {
      available: true, present: false, installed: false, state: 'not-found',
      detail: 'Windows did not recognise a "Recall" optional feature — Recall is not installed as a removable component on this PC. That is expected on PCs that are not Copilot+.',
    };
  }
  const state = String(parsed.state || '');
  const enabled = state === 'Enabled';
  const removed = state === 'Disabled' || state === 'Disabled with Payload Removed';
  return {
    available: true,
    present: enabled,
    installed: enabled,
    state,
    detail: enabled
      ? 'Recall is installed as a Windows optional feature (State: Enabled). Installed is not the same as on — whether it saves snapshots is what the audit above answers.'
      : removed
        ? 'Recall has been removed as a Windows optional feature (State: ' + state + ').'
        : 'Recall optional-feature state is "' + (state || 'unknown') + '" — a pending state (Enable/Disable Pending), so BamBoost will not call it installed or removed until it settles after a restart.',
  };
}

/**
 * Pure builder: Click to Do state from the values audit() read.
 * `info` carries DisableClickToDo (device policy), DisableClickToDoUser
 * (user policy), DisableClickToDoShell (HKCU Shell\ClickToDo), plus
 * is24H2Plus and looksCopilotPlus. Any flag set to 1 means Click to Do
 * is switched off; no flag anywhere means Windows exposes no on/off
 * value BamBoost can read — "unknown", never a guess. Pre-24H2 the
 * feature does not exist at all.
 */
function buildClickToDo(info) {
  const i = info || {};
  const device = i.DisableClickToDo === 1;
  const user = i.DisableClickToDoUser === 1;
  const shell = i.DisableClickToDoShell === 1;
  const isCopilotPlus = !!i.looksCopilotPlus;
  if (device || user || shell) {
    const source = device ? 'a device policy' : user ? 'a user policy' : 'the Click to Do setting';
    return {
      available: true, status: 'disabled-by-policy', isCopilotPlus,
      policyDisableClickToDo: true, source: device ? 'device-policy' : user ? 'user-policy' : 'user-setting',
      headline: 'Click to Do is switched off.',
      detail: 'Click to Do is switched off by ' + source + ' (DisableClickToDo = 1). It will not analyse on-screen text or images until that flag is cleared.',
    };
  }
  if (!i.is24H2Plus) {
    return {
      available: true, status: 'not-present', isCopilotPlus,
      policyDisableClickToDo: false,
      headline: 'Click to Do is not on this PC.',
      detail: 'Click to Do arrived with Windows 11 24H2 on Copilot+ PCs, and this PC is running an older Windows build.',
    };
  }
  return {
    available: true, status: 'unknown', isCopilotPlus,
    policyDisableClickToDo: false,
    headline: 'Click to Do state could not be read as on or off.',
    detail: 'No DisableClickToDo flag is set anywhere BamBoost can read, and Windows exposes no other on/off value for Click to Do — so BamBoost will not guess. Check it by hand in Settings > Privacy & security > Click to Do (preview). Note: Click to Do also refuses to run unless Secure Boot is on.',
  };
}

/**
 * Standalone Click to Do audit (same Copilot+ surface as Recall):
 * one small shared-shell read of the policy flags + build/processor,
 * then the pure builder. On-demand only — no schedule calls it.
 */
async function clickToDoAudit() {
  if (process.platform !== 'win32') {
    return { available: false, reason: 'Click to Do is a Windows 11 feature — it does not exist on this platform.' };
  }
  const ps = `
$out = @{}
$out.WindowsBuild = [System.Environment]::OSVersion.Version.Build
try { $p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' -ErrorAction Stop; $out.DisableClickToDo = $p.DisableClickToDo } catch { $out.DisableClickToDo = $null }
try { $p = Get-ItemProperty 'HKCU:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' -ErrorAction Stop; $out.DisableClickToDoUser = $p.DisableClickToDo } catch { $out.DisableClickToDoUser = $null }
try { $p = Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\Shell\\ClickToDo' -ErrorAction Stop; $out.DisableClickToDoShell = $p.DisableClickToDo } catch { $out.DisableClickToDoShell = $null }
try { $cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name; $out.Processor = $cpu } catch { $out.Processor = $null }
$out | ConvertTo-Json -Depth 2 -Compress
`;
  const stdout = await runScript(ps);
  if (stdout == null) return { available: false, reason: 'Could not read Click to Do state — PowerShell did not answer. Try again; if it keeps failing, restart BamBoost.' };
  let info = {};
  try { info = JSON.parse(stdout); } catch (e) {
    return { available: false, reason: 'Click to Do data came back unreadable.' };
  }
  const build = info.WindowsBuild || 0;
  const proc = (info.Processor || '').toLowerCase();
  const looksCopilotPlus = proc.includes('snapdragon') && proc.includes(' x ')
    || proc.includes('ryzen ai')
    || (proc.includes('core ultra') && (proc.includes('series 2') || proc.includes(' 2')));
  return buildClickToDo({ ...info, is24H2Plus: build >= 26100, looksCopilotPlus });
}

/**
 * Honest one-line summary strings for the Monday Threat Intel Digest.
 * Pure: takes the stored audit result (store.data.lastRecallAudit, or
 * null when no audit has run yet) and returns lines of text. The
 * coordinator wires these into the digest — threatdigest.js itself is
 * not touched. Never invents a finding: no audit means it says so.
 */
function auditDigestLines(last) {
  if (!last || typeof last !== 'object') {
    return ['Recall audit: no audit has run yet — open the Security page to run it.'];
  }
  if (last.available === false) {
    return ['Recall audit: could not be read — ' + (last.reason || 'unknown error') + '.'];
  }
  const lines = [];
  if (last.status === 'on') lines.push('Recall audit: Recall is ON and storing snapshots — review it on the Security page.');
  else if (last.status === 'disabled-by-policy') lines.push('Recall audit: Recall is switched off by policy.');
  else if (last.status === 'saving-disabled') lines.push('Recall audit: Recall is not saving snapshots — a policy stops it.');
  else if (last.status === 'present-off') lines.push('Recall audit: Recall exists on this PC but is not storing snapshots.');
  else lines.push('Recall audit: Recall is not on this PC.');
  const genAi = last.genAi;
  if (genAi && Array.isArray(genAi.apps) && genAi.apps.length > 0) {
    lines.push('Generative-AI permissions: ' + genAi.apps.length + ' app(s) have asked for AI access.');
  }
  const ctd = last.clickToDo;
  if (ctd && ctd.status === 'disabled-by-policy') {
    lines.push('Click to Do: switched off by policy.');
  } else if (ctd && ctd.status === 'unknown' && ctd.isCopilotPlus) {
    lines.push('Click to Do: state could not be read — Windows exposes no on/off value; check Settings > Privacy & security > Click to Do.');
  }
  return lines;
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
try { $p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' -ErrorAction Stop; $out.DisableClickToDo = $p.DisableClickToDo } catch { $out.DisableClickToDo = $null }
try { $p = Get-ItemProperty 'HKCU:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' -ErrorAction Stop; $out.DisableClickToDoUser = $p.DisableClickToDo } catch { $out.DisableClickToDoUser = $null }
try { $p = Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\Shell\\ClickToDo' -ErrorAction Stop; $out.DisableClickToDoShell = $p.DisableClickToDo } catch { $out.DisableClickToDoShell = $null }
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

  // Recall as an optional feature (slow DISM one-shot — not in the
  // shared shell) and the Click to Do audit (same Copilot+ surface).
  // Either may honestly report "unknown" / "not installed"; a failed
  // read here never changes the Recall on/off verdict above.
  const optionalFeature = await optionalFeatureState();
  const clickToDo = buildClickToDo({
    DisableClickToDo: info.DisableClickToDo,
    DisableClickToDoUser: info.DisableClickToDoUser,
    DisableClickToDoShell: info.DisableClickToDoShell,
    is24H2Plus,
    looksCopilotPlus,
  });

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
    optionalFeature,
    clickToDo,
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

module.exports = { audit, deleteStore, disableRecall, optionalFeatureState, clickToDoAudit, buildClickToDo, auditDigestLines };
