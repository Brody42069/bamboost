'use strict';
/**
 * measure-perf.mjs — headless performance baseline for BamBoost (2026-12-02).
 *
 * Node only, no Electron: this runs on the Linux build VM, so it CANNOT
 * measure real Windows behaviour (no powershell.exe, no WMI, no real
 * 8 GB / 90%-used target PC). What it CAN measure, honestly:
 *
 *   (1) time to require each src/lib module (own parse+init, shared
 *       deps warm — the app loads them once at startup, deps shared);
 *   (2) timer inventory — every setInterval/setTimeout site in
 *       src/main.js + src/renderer/app.js + src/lib/*.js, with its
 *       delay and what it calls (static scan, counts SITES not live
 *       instances; a setTimeout chain re-arms from inside the callback);
 *   (3) spawn audit — the 2 s hot path run twice with child_process
 *       patched, counting systeminformation calls and Windows-relevant
 *       child spawns (lean port of scripts/verify-perf-spawns.mjs
 *       Part 1; on Linux si reads /proc, so the only real spawn
 *       expected is ping for inetLatency — the Windows numbers come
 *       from the fake-child protocol test in verify-perf-spawns.mjs,
 *       not from here);
 *   (4) cache audit — every cached() key + TTL in telemetry.js with
 *       its audited failure behaviour, plus a LIVE probe: with si
 *       mocked to never settle, a failed read must return null (or
 *       the documented fallback shape) AND must not be cached — the
 *       second round must re-run the si calls (timeout counter rises
 *       again) instead of serving a pinned failure.
 *
 * Run:  node scripts/measure-perf.mjs
 * Writes: ~/workspace/goals/bamboost-pc-command-center/hidden_files/perf-baseline-2026-12-02.json
 * Exit 0 = harness ran (a red finding is reported, not a crash).
 */

import fs from 'node:fs';
import path from 'node:path';
import cp from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT_JSON = path.join(
  process.env.HOME || '~',
  'workspace/goals/bamboost-pc-command-center/hidden_files/perf-baseline-2026-12-02.json',
);

const mode = process.argv[2] || 'all';
const results = { generatedAt: new Date().toISOString(), platform: process.platform, node: process.version };

// ------------------------------------------------------------------
// Part A — module load times (own require, shared deps warm).
// Runs in a child process (self --part-a) so any require-time side
// effect in a lib module cannot wedge the rest of the harness.
// ------------------------------------------------------------------
function partA() {
  const libDir = path.join(ROOT, 'src/lib');
  const files = fs.readdirSync(libDir).filter((f) => f.endsWith('.js')).sort();
  const rows = [];
  for (const f of files) {
    const full = path.join(libDir, f);
    delete require.cache[require.resolve(full)];
    const t0 = performance.now();
    try {
      require(full);
      rows.push({ module: 'src/lib/' + f, loadMs: +(performance.now() - t0).toFixed(2), ok: true });
    } catch (e) {
      rows.push({ module: 'src/lib/' + f, loadMs: +(performance.now() - t0).toFixed(2), ok: false, error: String(e && e.message ? e.message : e).slice(0, 200) });
    }
  }
  const total = rows.reduce((a, r) => a + r.loadMs, 0);
  console.log(JSON.stringify({ rows, totalMs: +total.toFixed(2), count: rows.length }));
  process.exit(0);
}

// ------------------------------------------------------------------
// Part B — timer inventory (static scan).
//
// The scan runs on text masked by maskNonCode(): comments and regex
// literals are blanked to spaces (length-preserving) so an apostrophe
// in a comment ("Brody's") can never open a phantom string and a
// paren inside a regex can never move the depth. Strings and template
// literals are left intact — the scans handle them — with ${}
// interpolation tracked as real code via a frame stack. This is a
// heuristic lexer, not a parser: a site it cannot close is reported
// with delayMs null and parseOk false rather than a guessed delay.
// ------------------------------------------------------------------
function maskNonCode(src) {
  const chars = src.split('');
  const blank = (a, b) => { for (let k = a; k < b; k++) if (chars[k] !== '\n') chars[k] = ' '; };
  const REGEX_KEYWORDS = new Set(['return', 'typeof', 'case', 'in', 'of', 'new', 'delete', 'void', 'instanceof', 'else', 'do', 'yield', 'await']);
  // Frame stack: { kind: 'code' } | { kind: 'template' } | { kind: 'interp', depth: number }
  const stack = [{ kind: 'code' }];
  let str = null; // "'" | '"' while inside a string literal
  let prevSig = ''; // last non-space char seen in code
  let prevWord = ''; // last identifier seen in code
  let i = 0;
  const top = () => stack[stack.length - 1];
  while (i < src.length) {
    const c = src[i];
    const frame = top();
    if (str) {
      if (c === '\\') { i += 2; continue; }
      if (c === str) str = null;
      i++;
      continue;
    }
    if (frame.kind === 'template') {
      // Template TEXT is blanked too: a paren in plain template text
      // (e.g. `Wallet address (${kind})`) is not code and must not
      // move the depth. ${...} code is left intact (handled below).
      if (c === '\\') { blank(i, i + 2); i += 2; continue; }
      if (c === '`') { stack.pop(); prevSig = '`'; prevWord = ''; i++; continue; }
      if (c === '$' && src[i + 1] === '{') { stack.push({ kind: 'interp', depth: 0 }); prevSig = '{'; prevWord = ''; i += 2; continue; }
      blank(i, i + 1);
      i++;
      continue;
    }
    // code or interp frame
    if (c === '/' && src[i + 1] === '/') {
      const nl = src.indexOf('\n', i);
      blank(i, nl === -1 ? src.length : nl);
      i = nl === -1 ? src.length : nl;
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      blank(i, end === -1 ? src.length : end + 2);
      i = end === -1 ? src.length : end + 2;
      continue;
    }
    if (c === '/' && (prevSig === '' || /[(,=:[!&|?{};+\-*%<>^~]/.test(prevSig) || REGEX_KEYWORDS.has(prevWord))) {
      // regex literal: blank to the closing slash (outside a char class) + flags
      let j = i + 1, inClass = false;
      for (; j < src.length; j++) {
        const d = src[j];
        if (d === '\\') { j++; continue; }
        if (d === '[') inClass = true;
        else if (d === ']') inClass = false;
        else if (d === '/' && !inClass) break;
        else if (d === '\n') break;
      }
      while (j + 1 < src.length && /[a-z]/i.test(src[j + 1])) j++;
      blank(i, Math.min(j + 1, src.length));
      prevSig = '/'; prevWord = '';
      i = j + 1;
      continue;
    }
    if (c === "'" || c === '"') { str = c; prevSig = c; prevWord = ''; i++; continue; }
    if (c === '`') { stack.push({ kind: 'template' }); prevSig = '`'; prevWord = ''; i++; continue; }
    if (frame.kind === 'interp') {
      if (c === '{') frame.depth++;
      else if (c === '}') {
        if (frame.depth === 0) { stack.pop(); prevSig = '}'; prevWord = ''; i++; continue; }
        frame.depth--;
      }
    }
    if (/[A-Za-z0-9_$]/.test(c)) prevWord += c;
    else {
      if (/\S/.test(c)) prevSig = c;
      prevWord = '';
    }
    i++;
  }
  return chars.join('');
}

function splitTopLevel(s) {
  const parts = [];
  let depth = 0, cur = '', str = null, esc = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (str) {
      cur += c;
      if (esc) esc = false;
      else if (c === '\\') esc = true;
      else if (c === str) str = null;
      continue;
    }
    if (c === "'" || c === '"' || c === '`') { str = c; cur += c; continue; }
    if (c === '(' || c === '[' || c === '{') depth++;
    if (c === ')' || c === ']' || c === '}') depth--;
    if (c === ',' && depth === 0) { parts.push(cur); cur = ''; continue; }
    cur += c;
  }
  parts.push(cur);
  return parts;
}

function evalNumeric(expr) {
  const e = expr.trim();
  if (!/^[0-9\s*+().]+$/.test(e) || !/\d/.test(e)) return null;
  try {
    const v = Function('"use strict"; return (' + e + ');')();
    return typeof v === 'number' && Number.isFinite(v) ? v : null;
  } catch {
    return null;
  }
}

function inventoryTimers(src, file) {
  const masked = maskNonCode(src);
  const out = [];
  const re = /\b(setInterval|setTimeout)\s*\(/g;
  let m;
  // Matching close paren on the MASKED text (comments/regex blanked),
  // strings/templates still honoured. Indices match the original src
  // because masking preserves length.
  function matchingClose(from) {
    let depth = 0, str = null, esc = false;
    for (let i = from; i < masked.length; i++) {
      const c = masked[i];
      if (str) {
        if (esc) esc = false;
        else if (c === '\\') esc = true;
        else if (c === str) str = null;
        continue;
      }
      if (c === "'" || c === '"' || c === '`') { str = c; continue; }
      if (c === '(') depth++;
      else if (c === ')') { depth--; if (depth === 0) return i; }
    }
    return -1;
  }
  while ((m = re.exec(masked))) {
    // A method call (socket.setTimeout / foo.setInterval) is not a
    // timer — only the bare global counts.
    if (m.index > 0 && masked[m.index - 1] === '.') continue;
    const kind = m[1];
    const openIdx = masked.indexOf('(', m.index);
    const end = matchingClose(openIdx);
    const line = src.slice(0, m.index).split('\n').length;
    if (end === -1) {
      out.push({
        file, line, kind,
        delayMs: null, delayRaw: 'PARSE-FAILED', guard: 'unknown',
        calls: src.slice(m.index, m.index + 110).replace(/\s+/g, ' '),
        parseOk: false,
      });
      continue;
    }
    const args = splitTopLevel(masked.slice(openIdx + 1, end));
    const delayRaw = (args[args.length - 1] || '').trim().replace(/\s+/g, ' ');
    const firstArg = (args[0] || '').replace(/\s+/g, ' ').trim();
    const callText = src.slice(m.index, end + 1);
    const guard = /guarded\s*\(/.test(firstArg)
      ? 'guarded()'
      : /Busy|in-flight|inFlight/.test(callText)
        ? 'in-flight flag'
        : 'none detected';
    const parseOk = args.length >= 2 && !/=>|^\s*\{/.test(delayRaw);
    out.push({
      file, line, kind,
      delayMs: parseOk ? evalNumeric(delayRaw) : null,
      delayRaw: parseOk ? delayRaw.slice(0, 60) : 'PARSE-FAILED',
      guard,
      calls: firstArg.slice(0, 110),
      parseOk,
    });
  }
  return out;
}

function partB() {
  const files = ['src/main.js', 'src/renderer/app.js',
    ...fs.readdirSync(path.join(ROOT, 'src/lib')).filter((f) => f.endsWith('.js')).sort().map((f) => 'src/lib/' + f)];
  let timers = [];
  for (const f of files) {
    timers = timers.concat(inventoryTimers(fs.readFileSync(path.join(ROOT, f), 'utf8'), f));
  }
  return timers;
}

// ------------------------------------------------------------------
// Part C — spawn audit: hot path twice, child_process + si patched.
// (Lean port of scripts/verify-perf-spawns.mjs Part 1.)
// ------------------------------------------------------------------
const spawnCounts = {};
const execCounts = {};
const realSpawn = cp.spawn;
const realExecFile = cp.execFile;
const realExec = cp.exec;
cp.spawn = function (...a) { spawnCounts[a[0]] = (spawnCounts[a[0]] || 0) + 1; return realSpawn.apply(this, a); };
cp.execFile = function (...a) { execCounts[a[0]] = (execCounts[a[0]] || 0) + 1; return realExecFile.apply(this, a); };
cp.exec = function (...a) {
  execCounts['exec:' + String(a[0] || '').split(' ')[0]] = (execCounts['exec:' + String(a[0] || '').split(' ')[0]] || 0) + 1;
  return realExec.apply(this, a);
};

const si = require('systeminformation');
const siCalls = {};
for (const fn of ['cpu', 'cpuTemperature', 'currentLoad', 'mem', 'memLayout',
  'fsSize', 'diskLayout', 'battery', 'graphics', 'processes',
  'networkStats', 'networkInterfaces', 'inetLatency', 'osInfo', 'system']) {
  if (typeof si[fn] === 'function') {
    const orig = si[fn];
    siCalls[fn] = 0;
    si[fn] = (...args) => { siCalls[fn] += 1; return orig(...args); };
  }
}
const snap = () => ({ si: { ...siCalls }, spawn: { ...spawnCounts }, exec: { ...execCounts } });
function diff(b, a) {
  const out = {};
  for (const k of new Set([...Object.keys(b.si), ...Object.keys(a.si)])) {
    const d = (a.si[k] || 0) - (b.si[k] || 0);
    if (d) out['si.' + k] = d;
  }
  for (const k of new Set([...Object.keys(b.spawn), ...Object.keys(a.spawn)])) {
    const d = (a.spawn[k] || 0) - (b.spawn[k] || 0);
    if (d) out['spawn:' + k] = d;
  }
  for (const k of new Set([...Object.keys(b.exec), ...Object.keys(a.exec)])) {
    const d = (a.exec[k] || 0) - (b.exec[k] || 0);
    if (d) out['exec:' + k] = d;
  }
  return out;
}

async function partC() {
  const telemetry = require('../src/lib/telemetry');
  const security = require('../src/lib/security');
  const startup = require('../src/lib/startup');
  const programs = require('../src/lib/programs');
  const battery = require('../src/lib/battery');
  const mempressure = require('../src/lib/mempressure');
  const fan = require('../src/lib/fan');
  const ram = require('../src/lib/ram');

  async function hotPath() {
    return Promise.all([
      telemetry.getOverview(), telemetry.getCpuDetail(), telemetry.getDisks(),
      telemetry.getNetwork(), security.defenderStatus(), startup.list(),
      telemetry.getProcesses(), telemetry.getBattery(), telemetry.getSystem(),
      telemetry.getGraphics(), mempressure.snapshot(), fan.probe(),
      battery.batteryInfo(), programs.listPrograms(), ram.sample(),
    ]);
  }
  const b1 = snap();
  const r1 = await hotPath();
  const run1 = diff(b1, snap());
  const b2 = snap();
  const r2 = await hotPath();
  const run2 = diff(b2, snap());
  return {
    run1: { diff: run1, overviewCpuLoad: r1[0] && r1[0].cpuLoad, processes: r1[6] && r1[6].list.length },
    run2: { diff: run2, overviewSameObject: r1[0] === r2[0] },
  };
}

// ------------------------------------------------------------------
// Part D — cache audit: static table + live never-settle probe.
// ------------------------------------------------------------------
// Audited failure behaviour per cached() key (grounded in the fresh
// functions in src/lib/telemetry.js — static analysis cannot infer
// "is this empty result a failure", so the behaviour is recorded
// from reading the code, with the line each claim rests on).
const CACHE_TABLE = [
  { key: 'overview', ttlMs: 1500, onFailure: 'always returns an object; dead legs are null fields (unknown, not 0)', cachesFailure: false },
  { key: 'osinfo', ttlMs: 600000, onFailure: 'null — never cached (cached() drops null)', cachesFailure: false },
  { key: 'cpu-static', ttlMs: 600000, onFailure: 'null — never cached', cachesFailure: false },
  { key: 'mem-layout', ttlMs: 600000, onFailure: 'null on empty/failed read — never cached (fixed 2026-12-02; was [] cached 10 min)', cachesFailure: false },
  { key: 'disks', ttlMs: 60000, onFailure: 'null from fresh fn — never cached; getDisks() maps null to the empty shape for callers', cachesFailure: false },
  { key: 'battery', ttlMs: 30000, onFailure: 'null — never cached (N36 fix 2026-12-02); {hasBattery:false} is only returned on a SUCCEEDED read (genuine desktop)', cachesFailure: false },
  { key: 'graphics', ttlMs: 600000, onFailure: 'null — never cached (N35 fix 2026-12-02); on win32 an empty controllers+displays resolve is also treated as a failed read', cachesFailure: false },
  { key: 'processes', ttlMs: 3000, onFailure: 'null from fresh fn — never cached (fixed 2026-12-02; was {list:[],all:0} cached 3 s); getProcesses() maps null to the empty shape', cachesFailure: false },
  { key: 'network', ttlMs: 5000, onFailure: 'null when ALL three legs fail — never cached (fixed 2026-12-02); getNetwork() maps null to the unknown shape; partial failures return a useful object', cachesFailure: false },
  { key: 'system', ttlMs: 600000, onFailure: 'null when all three reads fail — never cached (hotfix 1.2.5)', cachesFailure: false },
];

function partDStatic() {
  const src = fs.readFileSync(path.join(ROOT, 'src/lib/telemetry.js'), 'utf8');
  const found = [];
  const re = /cached\(\s*'([^']+)'\s*,\s*([^,]+),/g;
  let m;
  while ((m = re.exec(src))) {
    found.push({ key: m[1], ttlRaw: m[2].trim(), ttlMs: evalNumeric(m[2].trim()) });
  }
  return { found, table: CACHE_TABLE };
}

async function partDProbe() {
  // si mocked to NEVER settle (the wedged-shell condition, same as
  // scripts/verify-124-hotfix.mjs Part 2). Timeout env keeps it fast.
  process.env.BAM_SI_TIMEOUT_MS = process.env.BAM_SI_TIMEOUT_MS || '100';
  const siMod = require('systeminformation');
  for (const fn of ['cpu', 'cpuTemperature', 'currentLoad', 'mem', 'memLayout',
    'fsSize', 'diskLayout', 'battery', 'graphics', 'processes',
    'networkStats', 'networkInterfaces', 'inetLatency', 'osInfo', 'system']) {
    if (typeof siMod[fn] === 'function') siMod[fn] = () => new Promise(() => {});
  }
  const telemetry = require('../src/lib/telemetry');
  const t0 = telemetry._debug.siTimeouts;
  async function round() {
    const [sys, gfx, bat, procs, net, cpu, mem] = await Promise.all([
      telemetry.getSystem(), telemetry.getGraphics(), telemetry.getBattery(),
      telemetry.getProcesses(), telemetry.getNetwork(), telemetry.getCpuDetail(),
      telemetry.getMemDetail(),
    ]);
    return { system: sys, graphics: gfx, battery: bat, processes: procs, network: net, cpuDetail: cpu, memDetail: mem };
  }
  const r1 = await round();
  const mid = telemetry._debug.siTimeouts;
  const r2 = await round();
  const t1 = telemetry._debug.siTimeouts;
  // A failure that was cached would show as: round 2 adds ~0 timeouts
  // (served from cache) and/or returns the same object. A failure
  // that was NOT cached re-runs every si call: timeouts rise again.
  return {
    timeouts: { before: t0, afterRound1: mid, afterRound2: t1 },
    round1Timeouts: mid - t0,
    round2Timeouts: t1 - mid,
    failuresNotCached: (t1 - mid) > 0 && (t1 - mid) === (mid - t0),
    round1: {
      systemIsNull: r1.system === null,
      graphicsIsNull: r1.graphics === null,
      batteryIsNull: r1.battery === null,
      processesFallbackShape: Array.isArray(r1.processes && r1.processes.list) && r1.processes.all === 0,
      networkFallbackShape: r1.network && r1.network.upBps === null && Array.isArray(r1.network.interfaces),
      cpuModelNull: r1.cpuDetail && r1.cpuDetail.model === null,
      memModulesEmpty: r1.memDetail && Array.isArray(r1.memDetail.modules) && r1.memDetail.modules.length === 0,
    },
  };
}

// ------------------------------------------------------------------
// Driver
// ------------------------------------------------------------------
// Driver — exactly one mode runs (the --part-a / --probe branches used
// to fall through into the main IIFE as well, so a probe child also ran
// the whole harness; fixed 2026-12-02).
// ------------------------------------------------------------------
function runChild(args, timeoutMs) {
  return new Promise((resolve) => {
    cp.execFile(process.execPath, [path.resolve(import.meta.url.replace('file://', '')), ...args],
      { timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) => {
        resolve({ err: err ? String(err.message).slice(0, 200) : null, stdout: stdout || '', stderr: (stderr || '').slice(0, 500) });
      });
  });
}

if (mode === '--part-a') { partA(); /* partA exits */ }
else if (mode === '--probe-cache-failure') {
  partDProbe().then((r) => { console.log(JSON.stringify(r)); process.exit(0); })
    .catch((e) => { console.error('probe crashed:', e); process.exit(1); });
} else {
(async () => {
  console.log('BamBoost perf baseline — ' + results.generatedAt + ' — ' + results.platform + ' / ' + results.node);
  console.log('NOTE: Linux VM — no real Windows PowerShell/WMI. Windows spawn numbers come from scripts/verify-perf-spawns.mjs (fake-child protocol), not from here.\n');

  // Part B (static, safe, in-process).
  const timers = partB();
  const intervals = timers.filter((t) => t.kind === 'setInterval');
  const timeouts = timers.filter((t) => t.kind === 'setTimeout');
  const guarded = intervals.filter((t) => t.guard !== 'none detected').length;
  results.timers = {
    totalSites: timers.length,
    setInterval: intervals.length,
    setTimeout: timeouts.length,
    guardedIntervals: guarded,
    unguardedIntervals: intervals.length - guarded,
    byFile: {},
    sites: timers,
  };
  for (const t of timers) {
    results.timers.byFile[t.file] = results.timers.byFile[t.file] || { setInterval: 0, setTimeout: 0 };
    results.timers.byFile[t.file][t.kind] += 1;
  }
  console.log(`[timers] ${timers.length} timer sites: ${intervals.length} setInterval (${guarded} guarded, ${intervals.length - guarded} unguarded) + ${timeouts.length} setTimeout`);
  const parseFailed = timers.filter((t) => t.parseOk === false);
  if (parseFailed.length) {
    console.log(`          WARNING: ${parseFailed.length} site(s) the static scanner could not close (delay unknown, not a finding): ${parseFailed.map((t) => t.file + ':' + t.line).join(', ')}`);
  }
  for (const [f, c] of Object.entries(results.timers.byFile)) {
    console.log(`          ${f}: ${c.setInterval} interval, ${c.setTimeout} timeout`);
  }

  // Part A (child process).
  const a = await runChild(['--part-a'], 60000);
  if (a.err) {
    console.log('[modules] Part A FAILED to run: ' + a.err);
    results.modules = { error: a.err, stderr: a.stderr };
  } else {
    try {
      const parsed = JSON.parse(a.stdout.trim().split('\n').pop());
      results.modules = parsed;
      const failed = parsed.rows.filter((r) => !r.ok);
      const slowest = [...parsed.rows].sort((x, y) => y.loadMs - x.loadMs).slice(0, 5);
      console.log(`[modules] ${parsed.count} src/lib modules, total own-load ${parsed.totalMs} ms, ${failed.length} failed to require`);
      for (const s of slowest) console.log(`          slowest: ${s.module} ${s.loadMs} ms`);
      for (const f of failed) console.log(`          FAILED: ${f.module} — ${f.error}`);
    } catch (e) {
      console.log('[modules] could not parse Part A output: ' + e.message);
      results.modules = { error: 'parse failed', raw: a.stdout.slice(0, 500) };
    }
  }

  // Part C (live hot path, in-process).
  const c = await partC();
  results.spawns = c;
  const winBin = ['powershell', 'powershell.exe', 'reg', 'reg.exe', 'ping', 'ping.exe', 'ipconfig', 'ipconfig.exe', 'netsh', 'wmic', 'taskkill', 'powercfg', 'winget'];
  const countWin = (d) => Object.entries(d).reduce((n, [k, v]) => {
    const name = k.replace(/^(spawn:|exec:)+/, '').split(/\s+/)[0].toLowerCase();
    return winBin.includes(name) ? n + v : n;
  }, 0);
  console.log(`[spawns] run 1 (cold): ${JSON.stringify(c.run1.diff)}`);
  console.log(`          run 1 Windows-relevant spawns: ${countWin(c.run1.diff)} (overview cpuLoad=${c.run1.overviewCpuLoad}, processes=${c.run1.processes})`);
  console.log(`[spawns] run 2 (hot, back-to-back): ${JSON.stringify(c.run2.diff)}`);
  console.log(`          run 2 Windows-relevant spawns: ${countWin(c.run2.diff)}; overview same object: ${c.run2.overviewSameObject}`);

  // Part D (static table + live probe in a child process).
  const dStatic = partDStatic();
  results.cache = dStatic;
  console.log('[cache] cached() keys in telemetry.js:');
  for (const f of dStatic.found) {
    const row = dStatic.table.find((t) => t.key === f.key);
    console.log(`          ${f.key}: TTL ${f.ttlMs != null ? f.ttlMs + ' ms' : f.ttlRaw} — ${row ? row.onFailure : 'NO AUDIT ROW'}`);
  }
  const missing = dStatic.table.filter((t) => !dStatic.found.some((f) => f.key === t.key));
  if (missing.length) console.log(`          WARNING: audit rows with no cached() call found: ${missing.map((m) => m.key).join(', ')}`);
  const p = await runChild(['--probe-cache-failure'], 60000);
  if (p.err) {
    console.log('[cache probe] FAILED to run: ' + p.err);
    results.cacheProbe = { error: p.err };
  } else {
    try {
      const probe = JSON.parse(p.stdout.trim().split('\n').pop());
      results.cacheProbe = probe;
      console.log(`[cache probe] si never settles: timeouts round1=${probe.round1Timeouts} round2=${probe.round2Timeouts} — failures NOT cached: ${probe.failuresNotCached}`);
      console.log(`          round 1 shapes: system null=${probe.round1.systemIsNull}, graphics null=${probe.round1.graphicsIsNull}, battery null=${probe.round1.batteryIsNull}, processes fallback=${probe.round1.processesFallbackShape}, network fallback=${probe.round1.networkFallbackShape}, cpu model null=${probe.round1.cpuModelNull}, mem modules empty=${probe.round1.memModulesEmpty}`);
    } catch (e) {
      console.log('[cache probe] could not parse output: ' + e.message);
      results.cacheProbe = { error: 'parse failed', raw: p.stdout.slice(0, 500) };
    }
  }

  fs.mkdirSync(path.dirname(OUT_JSON), { recursive: true });
  fs.writeFileSync(OUT_JSON, JSON.stringify(results, null, 2));
  console.log('\nWrote ' + OUT_JSON);
})().catch((e) => { console.error('measure-perf crashed:', e); process.exit(1); });
} // end else (default mode: full baseline run)
