'use strict';
/**
 * vram.js — VRAM monitor (NVIDIA via nvidia-smi).
 *
 * Real GPU memory from the driver itself: total/used/free VRAM,
 * per-process VRAM usage, temperature and utilisation. A 4 GB card
 * OOMs fast on big models, so the warning threshold is 90% used.
 *
 * nvidia-smi is NVIDIA's own command-line tool — if the GPU isn't
 * NVIDIA, or the driver/tool isn't installed, the feature says
 * "Not available" with the reason instead of guessing from the
 * generic systeminformation graphics data (which doesn't report
 * per-process VRAM).
 */

const { execFile } = require('child_process');
const si = require('systeminformation');
const { timedSi } = require('./telemetry');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

// M24: nvidia-smi CSV quotes any field containing a comma (a GPU
// called "GeForce RTX 4060, Laptop GPU" is one field, not two), so a
// naive split(',') broke the columns. Parse CSV properly: commas inside
// double quotes are data, "" is an escaped quote. Module-level (and
// exported) so it can be unit-tested directly.
function parseCsvLine(line) {
  const out = [];
  let cur = '', inQuotes = false;
  for (let k = 0; k < line.length; k++) {
    const ch = line[k];
    if (inQuotes) {
      if (ch === '"') {
        if (line[k + 1] === '"') { cur += '"'; k++; } else inQuotes = false;
      } else cur += ch;
    } else if (ch === '"') inQuotes = true;
    else if (ch === ',') { out.push(cur.trim()); cur = ''; }
    else cur += ch;
  }
  out.push(cur.trim());
  return out;
}

async function status() {
  const { err, stdout } = await execFileP('nvidia-smi', [
    '--query-gpu=name,memory.total,memory.used,memory.free,temperature.gpu,utilization.gpu',
    '--format=csv,noheader',
  ]);
  if (err) {
    return {
      available: false,
      reason: 'nvidia-smi is not available — this PC has no NVIDIA GPU, or the NVIDIA driver is not installed. (AMD/Intel GPUs do not expose per-process VRAM this way.)',
    };
  }
  // M24: nvidia-smi CSV quotes any field containing a comma (a GPU
  // called "GeForce RTX 4060, Laptop GPU" is one field, not two), so a
  // naive split(',') broke the columns. Parse CSV properly: commas
  // inside double quotes are data, "" is an escaped quote.
  const lines = (stdout || '').split('\n').map((l) => l.trim()).filter(Boolean);
  if (!lines.length) return { available: false, reason: 'nvidia-smi returned no GPU data.' };
  const gpus = [];
  for (const line of lines) {
    const parts = parseCsvLine(line);
    // name, memory.total, memory.used, memory.free, temperature.gpu, utilization.gpu
    const num = (s) => { const m = /([\d.]+)/.exec(s || ''); return m ? parseFloat(m[1]) : null; };
    gpus.push({
      name: parts[0],
      totalMB: num(parts[1]),
      usedMB: num(parts[2]),
      freeMB: num(parts[3]),
      tempC: num(parts[4]),
      utilPct: num(parts[5]),
    });
  }
  // Per-process VRAM.
  const apps = await execFileP('nvidia-smi', [
    '--query-compute-apps=pid,used_memory',
    '--format=csv,noheader',
  ]);
  const procs = [];
  if (!apps.err) {
    for (const line of (apps.stdout || '').split('\n').map((l) => l.trim()).filter(Boolean)) {
      const parts = parseCsvLine(line);
      const pid = parseInt(parts[0], 10);
      const mb = /([\d.]+)/.exec(parts[1] || '');
      if (!isNaN(pid)) procs.push({ pid, usedMB: mb ? parseFloat(mb[1]) : null });
    }
    // Join with process names.
    try {
      const list = await timedSi(si.processes());
      const byPid = new Map((list.list || []).map((p) => [p.pid, p.name]));
      for (const p of procs) p.name = byPid.get(p.pid) || 'unknown';
    } catch (e) { /* names stay unknown */ }
  }
  procs.sort((a, b) => (b.usedMB || 0) - (a.usedMB || 0));
  // M24: usage % is summed across ALL cards, not just the first one —
  // on a multi-GPU machine the first card alone understated the load.
  const totalMB = gpus.reduce((a, g) => a + (g.totalMB || 0), 0);
  const usedMB = gpus.reduce((a, g) => a + (g.usedMB || 0), 0);
  const usedPct = totalMB > 0 ? Math.round((usedMB / totalMB) * 100) : null;
  return {
    available: true,
    gpus, processes: procs,
    usedPct,
    warning: usedPct != null && usedPct >= 90
      ? `VRAM is ${usedPct}% full — a 4 GB card is close to running out. Close a heavy app, or use a smaller model / lower resolution before starting a new generation.`
      : null,
  };
}

module.exports = { status, parseCsvLine };
