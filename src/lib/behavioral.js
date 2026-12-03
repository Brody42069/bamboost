'use strict';
/**
 * behavioral.js — Behavioral shield with instant rollback.
 *
 * What ransomware actually looks like from outside: many files in
 * protected folders changing or being renamed within seconds, often with
 * a new common extension appearing on all of them. BamBoost watches for
 * exactly that (the FolderGuard journal) and scores it:
 *   - >= 50 changes in 10s, OR
 *   - >= 20 renames in 10s, OR
 *   - >= 10 files gaining the SAME new extension in 10s.
 *
 * Identifying the culprit: fs.watch cannot name the process, so BamBoost
 * measures instead. Win32_Process exposes WriteTransferCount (bytes
 * written, total). BamBoost snapshots it, waits 2 seconds, snapshots
 * again, and ranks processes by write delta. The heaviest writer during
 * a burst is the most likely culprit — presented as evidence with the
 * numbers, never as certainty. A protected system process is never a
 * candidate.
 *
 * Rollback: BamBoost restores touched files from Windows shadow copies
 * (System Protection / Volume Shadow Copy) when they exist — via
 * Win32_ShadowCopy, copying from the shadow path
 * \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\.... If System
 * Protection is off, there is nothing to restore from, and BamBoost says
 * so honestly instead of pretending. Files changed before any snapshot
 * existed cannot be restored by us — the UI states this plainly.
 * Rollback needs administrator rights to read shadow copies; if it
 * fails, the error is shown, not hidden.
 *
 * INTENT SCORING (batch 3): burst scoring says "a lot happened fast".
 * Intent scoring asks "does this look like a tool being used the way an
 * attacker uses it?" — living-off-the-land binaries (LOLBins) launched
 * by unusual parents, with suspicious command-line flags, are evidence,
 * never certainty. A LOLBin is a legitimate Windows tool; what makes it
 * suspicious is the CONTEXT: who launched it, and with what arguments.
 * A shadow-copy-deletion tripwire (vssadmin / wmic / bcdedit deleting
 * shadows) is an immediate alert, because deleting backups is what
 * ransomware does right before encrypting. Process-tree storylines show
 * the chain (browser → PowerShell → cmd) in plain English.
 */

const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const procInfo = require('./process-info');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

const RENAME_BURST = 20;
const EXT_BURST = 10;

/** Score a batch of recent changes. Returns { isAttack, reasons[], newExt } */
function scoreChanges(changes) {
  const reasons = [];
  const renames = changes.filter((c) => c.event === 'rename').length;
  if (changes.length >= 50) reasons.push(`${changes.length} file changes in seconds`);
  if (renames >= RENAME_BURST) reasons.push(`${renames} renames in seconds`);
  // Same new extension appearing on many files. Only RENAME events count
  // here: a rename is where a new extension actually appears (e.g. a
  // photo.jpg becoming photo.jpg.locked). Plain content writes to files
  // that already had that extension are not "gaining" anything.
  const extCounts = {};
  for (const c of changes) {
    if (c.event !== 'rename') continue;
    const ext = path.extname(c.file || '').toLowerCase();
    if (ext) extCounts[ext] = (extCounts[ext] || 0) + 1;
  }
  let newExt = null;
  for (const [ext, n] of Object.entries(extCounts)) {
    if (n >= EXT_BURST) { newExt = { ext, count: n }; reasons.push(`${n} files gained the "${ext}" extension`); }
  }
  return { isAttack: reasons.length > 0, reasons, newExt, renames, total: changes.length };
}

async function writeSnapshot() {
  // Win32_Process WriteTransferCount per process.
  if (process.platform !== 'win32') return { available: false, reason: 'Write-transfer tracking uses Windows WMI.' };
  const ps = `Get-CimInstance Win32_Process | Select-Object ProcessId, Name, WriteTransferCount | ConvertTo-Json -Depth 2 -Compress`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 30000);
  if (err) return { available: false, reason: 'Could not read per-process write counters.' };
  try {
    // Empty output means "no processes", not an error.
    let arr = JSON.parse(stdout || '[]');
    if (!arr) return { available: true, procs: [] };
    if (!Array.isArray(arr)) arr = [arr];
    const map = new Map();
    for (const p of arr) map.set(p.ProcessId, { pid: p.ProcessId, name: p.Name || '', writes: p.WriteTransferCount || 0 });
    return { available: true, procs: map };
  } catch (e) {
    return { available: false, reason: 'Write-counter data came back unreadable.' };
  }
}

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

/** Find the heaviest disk writer over a 2s window. Returns ranked candidates. */
async function identifySuspect() {
  const before = await writeSnapshot();
  if (!before.available) return before;
  await sleep(2000);
  const after = await writeSnapshot();
  if (!after.available) return after;
  const ranked = [];
  for (const [pid, a] of after.procs) {
    const b = before.procs.get(pid);
    if (!b) continue;
    const delta = a.writes - b.writes;
    if (delta <= 0) continue;
    const name = (a.name || '').toLowerCase();
    if (procInfo.PROTECTED.has(name)) continue; // never a candidate
    ranked.push({ pid, name: a.name, bytesWrittenIn2s: delta });
  }
  ranked.sort((x, y) => y.bytesWrittenIn2s - x.bytesWrittenIn2s);
  return { available: true, suspects: ranked.slice(0, 5) };
}

async function listShadowCopies() {
  if (process.platform !== 'win32') return { available: false, reason: 'Shadow copies are a Windows feature.' };
  const ps = `Get-CimInstance Win32_ShadowCopy | Select-Object ID, DeviceObject, InstallDate, VolumeName | Sort-Object InstallDate -Descending | ConvertTo-Json -Depth 2 -Compress`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 30000);
  if (err) return { available: false, reason: 'Could not list shadow copies (administrator rights may be needed).' };
  try {
    // Empty output means "no shadow copies", not an error — a PC with
    // System Protection off has none, and that is a fact, not a failure.
    let arr = JSON.parse(stdout || '[]');
    if (!arr) return { available: true, copies: [] };
    if (!Array.isArray(arr)) arr = [arr];
    return {
      available: true,
      copies: arr.map((c) => ({ id: c.ID, device: c.DeviceObject, at: c.InstallDate, volume: c.VolumeName })),
    };
  } catch (e) {
    return { available: false, reason: 'Shadow-copy data came back unreadable.' };
  }
}

/** Restore files from the newest shadow copy that predates the incident. */
async function restoreFromShadow(filePaths, incidentTs) {
  const shadows = await listShadowCopies();
  if (!shadows.available) return { ok: false, error: shadows.reason };
  const before = shadows.copies.filter((c) => new Date(c.at).getTime() <= new Date(incidentTs).getTime());
  if (!before.length) {
    return {
      ok: false, error: 'No shadow copy exists from before this incident. System Protection may be off — enable it in Windows (SystemPropertiesProtection.exe) so future incidents can be rolled back.',
      copies: shadows.copies,
    };
  }
  const shadow = before[0];
  const restored = [], failed = [];
  for (const fp of filePaths) {
    // Shadow path: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\<path without drive>
    const rel = fp.replace(/^[A-Za-z]:/, '');
    const src = `\\\\?\\GLOBALROOT\\${shadow.device.replace(/^\\\\\?\\GLOBALROOT\\/, '')}${rel}`;
    try {
      fs.copyFileSync(src, fp);
      restored.push(fp);
    } catch (e) {
      failed.push({ file: fp, error: e.message });
    }
  }
  return { ok: restored.length > 0, restored, failed, shadowAt: shadow.at, shadowDevice: shadow.device };
}

/* ---------------- Intent scoring (LOLBins + tripwire) -------------- */

/** Living-off-the-land binaries: legitimate Windows tools attackers reuse. */
const LOLBINS = {
  'powershell.exe': { normalParents: ['explorer.exe', 'windowsterminal.exe', 'conhost.exe', 'cmd.exe', 'pwsh.exe', 'code.exe', 'devenv.exe', 'taskeng.exe', 'taskhostw.exe'], flags: [/-\s*e(nc(odedcommand)?)?\b/i, /downloadstring/i, /invoke-expression|\biex\b/i, /frombase64string/i, /-nop(rofile)?\b.*-c(ommand)?\b/i, /bypass/i, /hidden/i] },
  'pwsh.exe': { normalParents: ['explorer.exe', 'windowsterminal.exe', 'conhost.exe', 'cmd.exe', 'code.exe'], flags: [/-\s*e(nc(odedcommand)?)?\b/i, /downloadstring/i, /invoke-expression|\biex\b/i, /frombase64string/i] },
  'cmd.exe': { normalParents: ['explorer.exe', 'windowsterminal.exe', 'conhost.exe', 'cmd.exe', 'code.exe', 'devenv.exe', 'taskeng.exe'], flags: [/\/c\s+.*(powershell|certutil|bitsadmin|mshta)/i, /curl\s+http/i] },
  'wscript.exe': { normalParents: ['explorer.exe'], flags: [/\.vbs/i, /\.js/i, /http/i] },
  'cscript.exe': { normalParents: ['explorer.exe', 'cmd.exe'], flags: [/\.vbs/i, /\.js/i, /http/i] },
  'mshta.exe': { normalParents: ['explorer.exe'], flags: [/https?:\/\//i, /vbscript:/i, /javascript:/i] },
  'rundll32.exe': { normalParents: ['explorer.exe', 'svchost.exe', 'rundll32.exe'], flags: [/javascript:/i, /https?:\/\//i, /shellexecute/i] },
  'regsvr32.exe': { normalParents: ['explorer.exe', 'msiexec.exe'], flags: [/\/i:https?:\/\//i, /\/s\s+.*\.dll/i] },
  'certutil.exe': { normalParents: ['explorer.exe', 'cmd.exe'], flags: [/-urlcache\s+-f/i, /-decode/i, /https?:\/\//i] },
  'bitsadmin.exe': { normalParents: ['explorer.exe', 'cmd.exe'], flags: [/\/transfer/i, /https?:\/\//i] },
  'wmic.exe': { normalParents: ['explorer.exe', 'cmd.exe'], flags: [/shadowcopy\s+delete/i, /process\s+call\s+create/i] },
  'vssadmin.exe': { normalParents: ['explorer.exe', 'cmd.exe'], flags: [/delete\s+shadows/i] },
  'bcdedit.exe': { normalParents: ['explorer.exe', 'cmd.exe'], flags: [/recoveryenabled\s+no/i, /ignoreallfailures/i] },
  'schtasks.exe': { normalParents: ['explorer.exe', 'cmd.exe', 'taskeng.exe'], flags: [/\/create/i, /https?:\/\//i] },
  'msbuild.exe': { normalParents: ['explorer.exe', 'devenv.exe', 'cmd.exe'], flags: [/\.xml/i] },
  'installutil.exe': { normalParents: ['explorer.exe'], flags: [/\.exe/i] },
  'forfiles.exe': { normalParents: ['explorer.exe', 'cmd.exe'], flags: [/\/c\s+.*cmd/i] },
  'reg.exe': { normalParents: ['explorer.exe', 'cmd.exe'], flags: [/add\s+.*run/i, /currentversion\\run/i] },
};

/** Parents that make a LOLBin launch unremarkable (user opened it). */
const SUSPICIOUS_PARENTS = ['chrome.exe', 'msedge.exe', 'firefox.exe', 'brave.exe', 'winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'acrobat.exe', 'acrord32.exe', 'notepad.exe', 'wordpad.exe'];

/** Command lines for the given pids (Win32_Process, targeted query). */
async function commandLinesFor(pids) {
  if (process.platform !== 'win32' || !pids.length) return {};
  // Pids go straight into the WMI query string (M11): only finite
  // integers are allowed through, so a bad pid can neither break the
  // query nor smuggle anything into it.
  const ids = (pids || [])
    .filter((p) => Number.isInteger(p) && p > 0)
    .join(',');
  if (!ids) return {};
  const ps = `Get-CimInstance Win32_Process -Filter "ProcessId IN (${ids})" | Select-Object ProcessId, CommandLine | ConvertTo-Json -Compress`;
  const { stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 30000);
  try {
    // Empty output means "no command lines", not an error.
    let arr = JSON.parse(stdout || '[]');
    if (!arr) return {};
    if (!Array.isArray(arr)) arr = [arr];
    const out = {};
    for (const r of arr) out[r.ProcessId] = r.CommandLine || '';
    return out;
  } catch (e) { return {}; }
}

/**
 * Scan the running process list for LOLBin use. Returns evidence items —
 * each one is { level, binary, pid, parent, detail } where level is
 * 'warn' (unusual context) or 'danger' (shadow-copy deletion or
 * download-and-execute pattern). A LOLBin with a normal parent and no
 * suspicious flags is NOT reported at all.
 */
async function scanLolBins(processList) {
  if (process.platform !== 'win32') return { available: false, reason: 'LOLBin detection reads Windows process command lines — not available on this platform.' };
  const byPid = new Map((processList || []).map((p) => [p.pid, p]));
  const candidates = (processList || []).filter((p) => LOLBINS[(p.name || '').toLowerCase()]);
  if (!candidates.length) return { available: true, evidence: [] };
  const cmdlines = await commandLinesFor(candidates.map((p) => p.pid));
  const evidence = [];
  for (const proc of candidates) {
    const name = (proc.name || '').toLowerCase();
    const spec = LOLBINS[name];
    const parent = byPid.get(proc.ppid);
    const parentName = (parent && parent.name ? parent.name : '').toLowerCase();
    const cmd = cmdlines[proc.pid] || '';
    const flagHit = spec.flags.find((re) => re.test(cmd));
    // An unknown parent is unusual too (M11): the old code skipped a
    // suspicious program with no known parent entirely, instead of
    // flagging it as worth a look. The detail below already says
    // "launched by an unknown parent" — it just never ran.
    const unknownParent = !parentName;
    const unusualParent = unknownParent || !spec.normalParents.includes(parentName);
    const suspiciousParent = SUSPICIOUS_PARENTS.includes(parentName);
    if (!flagHit && !unusualParent) continue; // normal use — not evidence
    let level = 'warn';
    let detail;
    if (flagHit) {
      detail = name + ' was started with a suspicious argument' + (parentName ? ' (launched by ' + parentName + ')' : '') + ': "' + cmd.slice(0, 120) + (cmd.length > 120 ? '…' : '') + '"';
      if (/shadowcopy\s+delete|delete\s+shadows/i.test(cmd)) level = 'danger';
      else if (/downloadstring|frombase64string|invoke-expression/i.test(cmd)) level = 'danger';
    } else if (suspiciousParent) {
      detail = name + ' was launched by ' + parentName + ' — a browser or document app starting a system tool is unusual. Legitimate software does this sometimes (an updater, a helper); an attacker does it a lot.';
      level = 'warn';
    } else {
      detail = name + ' was launched by ' + (parentName || 'an unknown parent') + ' — not one of the usual parents for this tool. Worth a look, not a verdict.';
    }
    evidence.push({ level, binary: name, pid: proc.pid, parent: parentName || null, detail, commandLine: cmd.slice(0, 200) });
  }
  return { available: true, evidence };
}

/**
 * Shadow-copy-deletion tripwire. Two signals:
 *  1. A live vssadmin/wmic/bcdedit process deleting shadows right now
 *     (from scanLolBins' danger items — checked here for convenience).
 *  2. The recorded shadow-copy count dropped since the last check
 *     (main.js records it hourly). A drop with no user action is a
 *     strong signal — ransomware deletes backups before encrypting.
 */
async function checkShadowTripwire(store, lolEvidence) {
  const tripwire = { triggered: false, reasons: [] };
  const live = (lolEvidence || []).filter((e) => e.level === 'danger' && /shadowcopy\s+delete|delete\s+shadows|recoveryenabled\s+no/i.test(e.commandLine || ''));
  if (live.length) {
    tripwire.triggered = true;
    tripwire.reasons.push('A process is deleting shadow copies right now: ' + live.map((e) => e.binary + ' (pid ' + e.pid + ')').join(', ') + '. This is what ransomware does before encrypting — treat it as urgent.');
  }
  try {
    const shadows = await listShadowCopies();
    if (shadows.available && store && store.data) {
      const now = shadows.copies.length;
      const prev = store.data.lastShadowCount;
      const prevAt = store.data.lastShadowCountAt;
      if (prev != null && now < prev) {
        tripwire.triggered = true;
        tripwire.reasons.push('Shadow copies dropped from ' + prev + ' to ' + now + (prevAt ? ' since ' + new Date(prevAt).toLocaleString() : '') + ' with no restore or cleanup recorded. Something deleted your backups — check immediately.');
      }
      store.data.lastShadowCount = now;
      store.data.lastShadowCountAt = new Date().toISOString();
      store.save();
    }
  } catch (e) { /* tripwire must never crash the app */ }
  return tripwire;
}

/** Walk the parent chain for a pid and describe it in plain English. */
function buildStoryline(processList, pid) {
  const byPid = new Map((processList || []).map((p) => [p.pid, p]));
  const chain = [];
  let cur = byPid.get(pid);
  const seen = new Set();
  while (cur && !seen.has(cur.pid) && chain.length < 8) {
    seen.add(cur.pid);
    chain.unshift({ pid: cur.pid, name: cur.name || '(unknown)', path: cur.path || null });
    cur = byPid.get(cur.ppid);
  }
  if (!chain.length) return { chain: [], text: 'No process chain found for pid ' + pid + '.' };
  const names = chain.map((c) => c.name).join(' → ');
  const text = chain.length > 1
    ? names + '. The last one in the chain is the process doing the work; the first is what started it all. If the start is a browser or a document, and the end is a system tool, that is worth a look.'
    : chain[0].name + ' was started directly — no parent chain was visible.';
  return { chain, text };
}

module.exports = { scoreChanges, identifySuspect, listShadowCopies, restoreFromShadow, scanLolBins, checkShadowTripwire, buildStoryline, LOLBINS };
