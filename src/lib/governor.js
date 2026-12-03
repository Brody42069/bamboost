'use strict';
/**
 * governor.js — Browser memory governor.
 *
 * Presets that sleep browser tabs by the bucket, on top of Tab
 * Intelligence:
 *   - "AI session": sleep every tab EXCEPT the AI web UI (Fooocus on
 *     localhost:7865, SD WebUI 7860, ComfyUI 8188).
 *   - "Focus": sleep every tab except the busiest renderer in each
 *     browser (best-effort heuristic for "the tab you're using" —
 *     labelled as such, not a guarantee).
 *   - "Maximum free": sleep every renderer at ~0% CPU right now.
 *
 * Sleeping = suspending the renderer process (tabs stay open, wake
 * from the Performance page). A suspended process STILL HOLDS its
 * memory, so its RSS is reported as "suspended (still held)", never
 * as freed. The only "freed" number claimed is the measured change
 * in available memory before vs after the preset ran — usually 0,
 * because suspending frees nothing.
 *
 * How the AI UI is found (the honest bit): CDP's /json/list does NOT
 * expose which process belongs to which tab, so BamBoost does not
 * guess. Instead it reads the live TCP table (netstat on Windows,
 * ss on Linux): the renderer process holding a connection to
 * 127.0.0.1:7865 IS the process showing the Fooocus UI. Deterministic,
 * no guessing. If no such connection exists (AI UI not open, or the
 * table can't be read), the preset says so and sleeps all renderers —
 * the Fooocus backend (Python) is never touched, so a generation in
 * progress keeps running server-side.
 */

const { execFile } = require('child_process');
const si = require('systeminformation');
const { timedSi } = require('./telemetry');
const tabs = require('./tabs');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

const AI_PORTS = [7865, 7860, 8188]; // Fooocus, SD WebUI, ComfyUI

/** PIDs holding a connection to a local AI UI port. */
async function aiUiPids() {
  const cmd = process.platform === 'win32' ? 'netstat' : 'ss';
  const args = process.platform === 'win32' ? ['-ano'] : ['-tnp'];
  const { err, stdout } = await execFileP(cmd, args);
  if (err) return { available: false, pids: new Set(), reason: 'Could not read the TCP table.' };
  const pids = new Set();
  for (const line of (stdout || '').split('\n')) {
    for (const port of AI_PORTS) {
      // The browser is the CLIENT: the AI port is the FOREIGN (peer)
      // address, and the line's PID is the browser renderer. The old
      // regex matched the port as the LOCAL address — that is the
      // Fooocus server's own line, whose PID is Python (never a
      // renderer), so the AI tab was slept while the note still
      // claimed a renderer was kept awake.
      if (process.platform === 'win32') {
        // netstat -ano: TCP  <local>  <foreign>  <state>  <pid>
        // e.g. TCP  127.0.0.1:52344  127.0.0.1:7865  ESTABLISHED  18244
        const m = new RegExp(`^\\s*TCP\\s+\\S+\\s+(?:127\\.0\\.0\\.1|\\[::1\\]):${port}\\s+\\S+\\s+(\\d+)\\s*$`).exec(line);
        if (m) pids.add(parseInt(m[1], 10));
      } else {
        // ss -tnp: <state> <recv-q> <send-q> <local> <peer> users:(("proc",pid=N,...))
        // The AI port must be the PEER (5th column), not the local one.
        const m = new RegExp(`^\\S+\\s+\\d+\\s+\\d+\\s+\\S+\\s+(?:127\\.0\\.0\\.1|\\[::1\\]):${port}\\s+.*pid=(\\d+)`).exec(line);
        if (m) pids.add(parseInt(m[1], 10));
      }
    }
  }
  return { available: true, pids, reason: pids.size ? null : 'No browser is connected to a local AI UI right now.' };
}

/** Sleep renderers per a preset. Returns { slept, suspendedMB, freedMB, kept, note }. */
async function applyPreset(preset) {
  // I20: groupBrowsers divides memRss by 1024^2 assuming BYTES, but
  // raw si.processes() reports memRss in KiB — so a 500 MB renderer
  // read as ~0.5 MB. Normalise to bytes HERE (memRss * 1024) before
  // grouping. telemetry.getProcesses() would also give bytes, but it
  // strips the `params` field that groupBrowsers needs to recognise
  // renderers (--type=renderer), so switching to it would silently
  // stop the governor sleeping anything at all.
  // M40: a failed process-list read is NOT an empty list. The old
  // `.catch(() => ({ list: [] }))` made a read failure look exactly
  // like "no processes", so applyPreset returned ok:true with 0 slept
  // and nothing said anything had gone wrong. Now a failure is a
  // failure: ok:false with a plain error.
  let procs;
  try {
    procs = await timedSi(si.processes());
  } catch (e) {
    return { ok: false, error: 'Could not read the process list, so nothing was changed: ' + e.message };
  }
  const normalised = (procs.list || []).map((p) => ({ ...p, memRss: (p.memRss || 0) * 1024 }));
  const groups = tabs.groupBrowsers(normalised);
  const ai = preset === 'ai' ? await aiUiPids() : { available: true, pids: new Set() };
  // I19: the only honest "freed" number is a measured before/after
  // difference in available memory. Suspending a process frees
  // nothing — its RSS is reported separately as suspendedMB.
  const memBefore = await timedSi(si.mem()).catch(() => null);
  let slept = 0, suspendedMB = 0;
  const sleptPids = [];
  const kept = [];
  const notes = [];
  for (const g of groups) {
    // Focus preset: keep the busiest renderer in this browser awake.
    let busiest = null;
    if (preset === 'focus') {
      for (const p of g.processes) {
        if (!p.renderer) continue;
        if (!busiest || (p.cpu || 0) > (busiest.cpu || 0)) busiest = p;
      }
    }
    for (const p of g.processes) {
      if (!p.renderer) continue;
      if (preset === 'ai' && ai.pids.has(p.pid)) {
        kept.push({ name: p.name, pid: p.pid, why: 'Connected to the local AI UI — kept awake.' });
        continue;
      }
      if (preset === 'focus' && busiest && p.pid === busiest.pid) {
        kept.push({ name: p.name, pid: p.pid, why: 'Busiest renderer in this browser — most likely the tab you are using (best-effort, not a guarantee).' });
        continue;
      }
      if (preset === 'max' && (p.cpu || 0) >= 1) continue; // only sleep ~0% CPU renderers
      const res = await tabs.sleepRenderer(p.pid);
      if (res.ok) { slept += 1; suspendedMB += p.memMB || 0; sleptPids.push({ pid: p.pid, name: p.name, browser: g.browser }); }
    }
  }
  const memAfter = await timedSi(si.mem()).catch(() => null);
  const beforeAvailMB = memBefore ? Math.round(memBefore.available / 1024 / 1024) : null;
  const afterAvailMB = memAfter ? Math.round(memAfter.available / 1024 / 1024) : null;
  const freedMB = beforeAvailMB != null && afterAvailMB != null ? Math.max(0, afterAvailMB - beforeAvailMB) : null;
  if (preset === 'ai') {
    if (!ai.available) notes.push(ai.reason + ' All renderers were slept; the AI UI tab will wake from the Performance page.');
    else if (!ai.pids.size) notes.push('No browser is connected to a local AI UI right now — all renderers were slept. The Fooocus backend (Python) was not touched, so any generation in progress keeps running server-side.');
    else notes.push(`${ai.pids.size} renderer(s) kept awake — connected to the local AI UI.`);
  }
  if (preset === 'focus') notes.push('Focus keeps the busiest renderer in each browser awake — that is usually the tab you are using, but it is a heuristic, not a guarantee. Wake any slept tab from the Performance page.');
  if (preset === 'max') notes.push('Maximum free slept every renderer at ~0% CPU right now. Tabs stay open and wake from the Performance page.');
  if (slept) notes.push(`${Math.round(suspendedMB)} MB is now paused (still held in memory — suspending does not free it). Measured change in available memory: ${freedMB != null ? freedMB + ' MB' : 'could not be measured'}.`);
  return {
    ok: true, preset, slept,
    suspendedMB: Math.round(suspendedMB),
    // freedMB is ONLY the measured available-memory delta (usually 0).
    // Callers must NOT add suspendedMB to any "freed" total.
    freedMB,
    beforeAvailMB, afterAvailMB,
    kept, sleptPids,
    note: notes.join(' '),
  };
}

module.exports = { applyPreset, aiUiPids, AI_PORTS };
