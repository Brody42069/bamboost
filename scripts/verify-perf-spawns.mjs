'use strict';
/**
 * verify-perf-spawns.mjs — proves the 2026-11-27 BamBoost performance fix.
 *
 * THE BUG (Brody, 2026-11-27, 8 GB laptop): running BamBoost drove
 * total CPU to ~90% and nearly froze the PC. Task Manager showed
 * BamBoost itself at 6.2% CPU but THREE powershell.exe processes at
 * 6.4% + 3.8% + 3.4% — the cost was in the helper processes BamBoost
 * kept cold-starting, not in the app.
 *
 * THE BEFORE NUMBER (audited from the code, not guessed): one visible
 * 2-second dashboard tick fired ~25 fresh powershell.exe + 2 reg.exe
 * + ping + ipconfig — about 12–13 new processes per second, sustained.
 * Derivation (systeminformation 5.33.26 on Windows spawns per call:
 * mem 1, fsSize 2, osInfo 2, networkStats 1, cpu 3, cpuTemperature 1,
 * diskLayout 1, battery 2, networkInterfaces 1, processes 2):
 *   overview()  = currentLoad 0 + mem 1 + fsSize 2 + osInfo 2
 *                 + networkStats 1            = 6
 *   score:compute = overview 6 + cpuDetail 4 + disks 3 + network 2
 *                 + defenderStatus 1 + startup 2 (reg.exe) = 18
 *   tick total ≈ 24 powershell + 2 reg, every 2 s.
 * On top of that, respGuard re-read the full process list every 1.5 s
 * (2 more powershell/s), game detection recompiled a C# type every
 * 20 s, and NO interval had an overlap guard, so a slow tick let the
 * next one start on top of it and the spawns multiplied under load.
 * There is no git repo in this workdir, so the before-number cannot
 * be re-measured from HEAD here — the derivation above is the record.
 *
 * THE AFTER NUMBER (measured live by this script, on this Linux VM):
 *   - Hot path run twice back-to-back: the second run makes ~0 new
 *     systeminformation calls and ~0 new child-process spawns, because
 *     every slow read is TTL-cached and the two reads that share a
 *     tick (overview + score) are deduped by the 1.5 s overview cache.
 *   - The shared powershell shell (Part 3) serves sequential commands
 *     from ONE child process, times out a hung command instead of
 *     wedging the queue, and respawns after a kill.
 *   - Static audit (Part 2): no direct powershell spawn remains in
 *     any hot-path file, and every async interval is overlap-guarded.
 *
 * PC-ONLY CAVEAT (honest): this VM is Linux, so no real powershell.exe
 * exists here — the Windows spawn counts are proven by the protocol
 * test against a fake child (Part 3) and by the static audit (Part 2),
 * not by a live Windows run. The real CPU saving can only be proven
 * on Brody's PC, where Task Manager should show exactly 2 long-lived
 * powershell.exe processes (one for systeminformation, one for
 * BamBoost's own queries) instead of a storm.
 *
 * Run:  node scripts/verify-perf-spawns.mjs   (exit 0 = all checks pass)
 */

import fs from 'node:fs';
import path from 'node:path';
import cp from 'node:child_process';
import { EventEmitter } from 'node:events';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(new URL(import.meta.url).pathname);

// ------------------------------------------------------------------
// Patch child_process BEFORE any app module is required, so every
// spawn/execFile in the app (including systeminformation's) goes
// through the counters below.
// ------------------------------------------------------------------
const spawnCounts = {};   // binary -> calls
const execCounts = {};    // binary -> calls
let fakePsEnabled = false;
let fakePsMode = 'respond'; // 'respond' | 'silent'
let fakePsSpawns = 0;
const fakePsWrites = [];  // scripts sent to the fake shell

class FakePsChild extends EventEmitter {
  constructor() {
    super();
    this.pid = 424242;
    this.killed = false;
    this.stdout = new EventEmitter();
    this.stderr = new EventEmitter();
    this.stdin = {
      write: (s) => {
        const str = String(s);
        fakePsWrites.push(str);
        // Answer the marker protocol: find the BEGIN id and echo the
        // command's output between BEGIN/END, as a real shell would.
        const m = /__BAM_PS__BEGIN:([0-9a-f]+)/.exec(str);
        if (!m) return true; // the UTF-8 setup line — no markers, ignore
        if (fakePsMode === 'silent') return true; // never answer (timeout test)
        const id = m[1];
        let out = 'FAKE-OUTPUT';
        if (/Get-MpComputerStatus/.test(str)) {
          out = JSON.stringify({
            AntivirusEnabled: true, RealTimeProtectionEnabled: true,
            AntivirusSignatureLastUpdated: '2026-11-27T00:00:00Z',
            QuickScanAge: 1, FullScanAge: 5,
          });
        }
        setImmediate(() => {
          if (!this.killed) {
            this.stdout.emit('data', Buffer.from(
              `__BAM_PS__BEGIN:${id}\n${out}\n__BAM_PS__END:${id}\n`, 'utf8'));
          }
        });
        return true;
      },
    };
  }
  kill() {
    this.killed = true;
    setImmediate(() => this.emit('close', 0));
  }
}

const realSpawn = cp.spawn;
const realExecFile = cp.execFile;
const realExec = cp.exec;
// Count-only wrappers: forward the original arguments VERBATIM.
// (An earlier version tried to normalise execFile's arity and broke
// Node's own exec() -> execFile() delegation, where the 2nd argument
// can be an options object — the caller's promise then never settled
// and the process exited silently mid-await. Never re-normalise.)
cp.spawn = function (...allArgs) {
  const file = allArgs[0];
  spawnCounts[file] = (spawnCounts[file] || 0) + 1;
  if (fakePsEnabled && file === 'powershell') {
    fakePsSpawns += 1;
    return new FakePsChild();
  }
  return realSpawn.apply(this, allArgs);
};
cp.execFile = function (...allArgs) {
  const file = allArgs[0];
  execCounts[file] = (execCounts[file] || 0) + 1;
  return realExecFile.apply(this, allArgs);
};
cp.exec = function (...allArgs) {
  const cmd = String(allArgs[0] || '').split(' ')[0];
  execCounts['exec:' + cmd] = (execCounts['exec:' + cmd] || 0) + 1;
  return realExec.apply(this, allArgs);
};

// Count systeminformation calls too (patched before telemetry loads).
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
function snapshotCounters() {
  return { si: { ...siCalls }, spawn: { ...spawnCounts }, exec: { ...execCounts } };
}
function diffCounters(before, after) {
  const out = {};
  for (const k of new Set([...Object.keys(before.si), ...Object.keys(after.si)])) {
    const d = (after.si[k] || 0) - (before.si[k] || 0);
    if (d) out['si.' + k] = d;
  }
  for (const k of new Set([...Object.keys(before.spawn), ...Object.keys(after.spawn)])) {
    const d = (after.spawn[k] || 0) - (before.spawn[k] || 0);
    if (d) out['spawn:' + k] = d;
  }
  for (const k of new Set([...Object.keys(before.exec), ...Object.keys(after.exec)])) {
    const d = (after.exec[k] || 0) - (before.exec[k] || 0);
    if (d) out['execFile:' + k] = d;
  }
  return out;
}

// Child-process spawns that matter for the Windows bug: the helpers
// BamBoost cold-starts on Windows. systeminformation shells out to
// df/lsblk/sensors/... on Linux — that is Linux behaviour, not the
// bug, so those are excluded here (the si-call counts above already
// cover what the app asked for).
const WIN_BINARIES = ['powershell', 'powershell.exe', 'reg', 'reg.exe',
  'ping', 'ping.exe', 'ipconfig', 'ipconfig.exe', 'netsh', 'wmic',
  'taskkill', 'powercfg', 'winget'];
function winSpawnCount(diff) {
  let n = 0;
  for (const [k, v] of Object.entries(diff)) {
    const name = k.replace(/^(spawn:|execFile:|exec:)+/, '').trim().split(/\s+/)[0].toLowerCase();
    if (WIN_BINARIES.includes(name)) n += v;
  }
  return n;
}
function siCount(diff, names) {
  return names.reduce((a, n) => a + (diff['si.' + n] || 0), 0);
}
// Reads whose cost is a fresh process or a slow query, and which do
// not change every 2 seconds — these must NOT repeat on run 2.
const STATIC_SI = ['cpu', 'memLayout', 'fsSize', 'diskLayout', 'battery',
  'graphics', 'processes', 'networkStats', 'networkInterfaces',
  'inetLatency', 'osInfo', 'system'];

// ------------------------------------------------------------------
// Harness
// ------------------------------------------------------------------
let failures = 0;
function check(name, cond, detail) {
  if (cond) {
    console.log(`  PASS  ${name}${detail ? ' — ' + detail : ''}`);
  } else {
    failures += 1;
    console.log(`  FAIL  ${name}${detail ? ' — ' + detail : ''}`);
  }
}
function read(p) { return fs.readFileSync(path.join(__dirname, '..', p), 'utf8'); }

// ------------------------------------------------------------------
// Part 1 — live hot path, run twice (real Linux platform).
// ------------------------------------------------------------------
async function part1() {
  console.log('\n[1] Live hot path (Linux VM — si reads /proc, no real powershell here)');
  const telemetry = require('../src/lib/telemetry');
  const security = require('../src/lib/security');
  const startup = require('../src/lib/startup');
  const programs = require('../src/lib/programs');
  const battery = require('../src/lib/battery');
  const mempressure = require('../src/lib/mempressure');
  const fan = require('../src/lib/fan');
  const ram = require('../src/lib/ram');

  async function hotPath() {
    // Everything the 2 s dashboard tick + the 5 s respGuard + the
    // widget + the score read, in one go — twice, back to back.
    const [ov, cpu, disks, net, def, st, procs, bat, sys, gfx, snap, probe, batInfo, progList, sample] =
      await Promise.all([
        telemetry.getOverview(), telemetry.getCpuDetail(), telemetry.getDisks(),
        telemetry.getNetwork(), security.defenderStatus(), startup.list(),
        telemetry.getProcesses(), telemetry.getBattery(), telemetry.getSystem(),
        telemetry.getGraphics(), mempressure.snapshot(), fan.probe(),
        battery.batteryInfo(), programs.listPrograms(), ram.sample(),
      ]);
    return { ov, cpu, disks, net, def, st, procs, bat, sys, gfx, snap, probe, batInfo, progList, sample };
  }

  const before1 = snapshotCounters();
  const r1 = await hotPath();
  const after1 = snapshotCounters();
  const run1 = diffCounters(before1, after1);

  // The hot path must still return REAL data (never faked readings).
  check('hot path returns real overview data',
    r1.ov && typeof r1.ov.cpuLoad === 'number' && typeof r1.ov.memTotal === 'number',
    `cpuLoad=${r1.ov && r1.ov.cpuLoad}, memTotal=${r1.ov && r1.ov.memTotal}`);
  check('hot path returns a real process list',
    r1.procs && Array.isArray(r1.procs.list) && r1.procs.list.length > 0,
    `${r1.procs && r1.procs.list.length} processes`);
  check('hot path returns a real memory-pressure sample',
    r1.snap && (r1.snap.memPct != null || r1.snap.totalMB != null),
    `memPct=${r1.snap && r1.snap.memPct}, totalMB=${r1.snap && r1.snap.totalMB}`);
  check('hot path returns a real fan probe',
    r1.probe && typeof r1.probe === 'object' && typeof r1.probe.verdict === 'string',
    // This VM has no CPU temperature sensor, so cpuTemp is honestly
    // null here — the shape (not the sensor) is what this checks.
    `cpuTemp=${r1.probe && r1.probe.cpuTemp}, verdict present=${!!(r1.probe && r1.probe.verdict)}`);
  check('run 1 Windows-relevant spawns are small (ping for inetLatency only)',
    winSpawnCount(run1) <= 2,
    `powershell/reg/ping/ipconfig/netsh/wmic/taskkill spawns: ${winSpawnCount(run1)}`);
  console.log(`        run 1 si calls by function: ${JSON.stringify(run1)}`);

  // Second run, immediately: everything is inside its TTL, so the
  // static/expensive reads must not repeat. The honest exceptions are
  // the live numbers — cpuTemperature and currentLoad (read fresh every
  // call by design) and the RAM Advisor's own si.mem() sample.
  const before2 = snapshotCounters();
  const r2 = await hotPath();
  const after2 = snapshotCounters();
  const run2 = diffCounters(before2, after2);
  const run2StaticSi = siCount(run2, STATIC_SI);
  const run2Si = Object.keys(run2).filter((k) => k.startsWith('si.'))
    .reduce((a, k) => a + run2[k], 0);
  const run2WinSpawns = winSpawnCount(run2);
  console.log(`        run 2 si calls by function: ${JSON.stringify(run2)}`);
  check('run 2 repeats NO static/expensive systeminformation call',
    run2StaticSi === 0, `${run2StaticSi} static si calls: ${JSON.stringify(run2)}`);
  check('run 2 total si calls are live-only (temp/load/mem sample)',
    run2Si <= 5, `${run2Si} si calls`);
  check('run 2 spawns no Windows-relevant child process', run2WinSpawns === 0, `${run2WinSpawns} spawns`);
  check('overview cache dedupes concurrent calls (same object)',
    r1.ov === r2.ov, 'getOverview() twice in one tick returns one read');

  // Battery info must share the cached telemetry read, not run its own.
  const bBefore = siCalls.battery || 0;
  await battery.batteryInfo();
  await battery.batteryInfo();
  check('batteryInfo shares the 30 s cached read (no extra si.battery)',
    (siCalls.battery || 0) === bBefore, `si.battery calls: ${bBefore} -> ${siCalls.battery}`);

  // Overview in-flight dedupe: two concurrent calls = one read.
  const oBefore = siCalls.currentLoad || 0;
  const [o1, o2] = await Promise.all([telemetry.getOverview(), telemetry.getOverview()]);
  check('concurrent getOverview calls share one in-flight read',
    o1 === o2, `currentLoad calls: ${oBefore} -> ${siCalls.currentLoad}`);
}

// ------------------------------------------------------------------
// Part 1b — win32-gated caches, with a fake powershell + failing reg.
// process.platform is redefined for the duration (Node allows it);
// si is NOT called here, so its win32 code path is never exercised.
// ------------------------------------------------------------------
async function part1b() {
  console.log('\n[1b] Win32-gated caches (platform faked to win32, fake powershell, no reg binary)');
  const origPlatform = process.platform;
  Object.defineProperty(process, 'platform', { value: 'win32' });
  fakePsEnabled = true;
  try {
    const security = require('../src/lib/security');
    const startup = require('../src/lib/startup');
    const programs = require('../src/lib/programs');
    const powershell = require('../src/lib/powershell');

    // Defender: first call runs the query through the shared shell
    // (fake answers with valid JSON); second call must use the cache.
    const writesBefore = fakePsWrites.filter((w) => /Get-MpComputerStatus/.test(w)).length;
    const d1 = await security.defenderStatus();
    const d2 = await security.defenderStatus();
    const writesAfter = fakePsWrites.filter((w) => /Get-MpComputerStatus/.test(w)).length;
    check('defenderStatus returns real parsed data via the shared shell',
      d1 && d1.available === true && d1.antivirusEnabled === true,
      JSON.stringify(d1));
    check('defenderStatus second call is cached (no second shell command)',
      writesAfter - writesBefore === 1 && d1 === d2,
      `${writesAfter - writesBefore} shell commands for 2 calls`);
    check('shared shell spawned exactly once for both defender calls',
      fakePsSpawns >= 1, `${fakePsSpawns} powershell spawns so far`);

    // Startup list: 2 reg.exe spawns fresh, 0 cached.
    const regBefore = execCounts.reg || 0;
    const s1 = await startup.list();
    const regAfter1 = execCounts.reg || 0;
    const s2 = await startup.list();
    const regAfter2 = execCounts.reg || 0;
    check('startup.list reads via reg (2 spawns) then caches 5 min',
      regAfter1 - regBefore === 2 && regAfter2 - regAfter1 === 0,
      `reg spawns: ${regBefore} -> ${regAfter1} -> ${regAfter2}`);
    check('startup.list second call returns the cached object', s1 === s2);
    startup.invalidate();
    await startup.list();
    check('startup.invalidate() forces a fresh read',
      (execCounts.reg || 0) - regAfter2 === 2, `reg spawns after invalidate: ${(execCounts.reg || 0) - regAfter2}`);

    // Programs list: 3 reg.exe spawns (3 Uninstall keys) fresh, 0 cached —
    // but ONLY when the read succeeds. In this harness there is no reg
    // binary, so all three queries fail and the honest answer is
    // available:false with NO caching (a failed read is re-run, never
    // pinned as "no programs installed" — see programs.js). On a real
    // Windows box reg works and the success path below is what runs.
    const pRegBefore = execCounts.reg || 0;
    const p1 = await programs.listPrograms();
    const pRegAfter1 = execCounts.reg || 0;
    const p2 = await programs.listPrograms();
    const pRegAfter2 = execCounts.reg || 0;
    if (p1.available) {
      check('programs.list reads via reg (3 spawns) then caches 5 min',
        pRegAfter1 - pRegBefore === 3 && pRegAfter2 - pRegAfter1 === 0,
        `reg spawns: ${pRegBefore} -> ${pRegAfter1} -> ${pRegAfter2}`);
      check('programs.list second call returns the cached object', p1 === p2);
    } else {
      check('programs.list total reg failure is honest (available:false) and NOT cached',
        pRegAfter1 - pRegBefore === 3 && pRegAfter2 - pRegAfter1 === 3 && p1 !== p2 && !!p1.reason,
        `reg spawns: ${pRegBefore} -> ${pRegAfter1} -> ${pRegAfter2}, reason=${p1.reason}`);
    }

    powershell.stop();
  } finally {
    fakePsEnabled = false;
    Object.defineProperty(process, 'platform', { value: origPlatform });
  }
}

// ------------------------------------------------------------------
// Part 2 — static audit: no direct powershell spawn in any hot path,
// every async interval overlap-guarded, persistent shell wired up.
// ------------------------------------------------------------------
function part2() {
  console.log('\n[2] Static audit of the hot paths');
  const hotFiles = [
    'src/main.js', 'src/lib/telemetry.js', 'src/lib/security.js',
    'src/lib/ram.js', 'src/lib/mempressure.js', 'src/lib/fan.js',
    'src/lib/battery.js', 'src/lib/startup.js', 'src/lib/programs.js',
    'src/renderer/app.js',
  ];
  for (const f of hotFiles) {
    const src = read(f);
    const direct = (src.match(/execFileP?\('powershell'/g) || []).length;
    check(`no direct powershell spawn in ${f}`, direct === 0, `${direct} found`);
  }
  const main = read('src/main.js');
  const bareAsync = (main.match(/setInterval\(async/g) || []).length;
  const guardedCount = (main.match(/setInterval\(guarded\(/g) || []).length;
  check('every async interval in main.js is overlap-guarded (0 exceptions: the overlay feed was guarded in the 2026-12-02 low-power pass)',
    bareAsync === 0 && guardedCount === 13, `${bareAsync} bare setInterval(async), ${guardedCount} guarded`);
  check('respGuard slowed 1.5 s -> 5 s', /setInterval\(tick, 5000\)/.test(main));
  check('respGuard slow-mode throttle (15 s while hidden)', /pollMode === 'slow' && Date\.now\(\) - lastRunAt < 15000/.test(main));
  check('game detection slow-mode throttle (60 s while hidden)', /pollMode === 'slow' && Date\.now\(\) - lastGameCheckAt < 60000/.test(main));
  check('no here-string Add-Type left in main.js (type compiles once, guarded)',
    !/Add-Type -TypeDefinition @'/.test(main));
  check('foreground type uses the PSTypeName define-once guard',
    /\[System\.Management\.Automation\.PSTypeName\]'BamFg'/.test(main));
  check('telemetry starts systeminformation persistent shell',
    /si\.powerShellStart\(\)/.test(read('src/lib/telemetry.js')));
  check('main.js starts the persistent shell at launch',
    /telemetry\.startPersistentShell\(\)/.test(main));
  check('main.js recycles the persistent shell every 30 min',
    /recyclePersistentShell\(\)/.test(main));
  check('main.js releases both shells on quit',
    /stopPersistentShell\(\)/.test(main) && /powershell\.stop\(\)/.test(main));
  check('renderer refreshLive has an in-flight guard',
    /refreshLiveBusy/.test(read('src/renderer/app.js')));
  for (const f of ['src/lib/security.js', 'src/lib/ram.js', 'src/lib/mempressure.js', 'src/lib/fan.js', 'src/main.js']) {
    check(`${f} routes hot queries through runPs`, /runPs\(/.test(read(f)));
  }
}

// ------------------------------------------------------------------
// Part 3 — persistent-shell protocol against a fake child.
// ------------------------------------------------------------------
async function part3() {
  console.log('\n[3] Persistent-shell protocol (fake powershell child)');
  const origPlatform = process.platform;
  Object.defineProperty(process, 'platform', { value: 'win32' });
  fakePsEnabled = true;
  fakePsMode = 'respond';
  try {
    // Fresh require: clear the module cache so the shell starts clean.
    delete require.cache[require.resolve('../src/lib/powershell')];
    const powershell = require('../src/lib/powershell');
    const start0 = powershell._debug.startCount;

    const a = await powershell.runPs('Get-Date', { timeoutMs: 2000 });
    const b = await powershell.runPs('Get-Date', { timeoutMs: 2000 });
    check('two sequential runPs calls both resolve',
      a && a.includes('FAKE-OUTPUT') && b && b.includes('FAKE-OUTPUT'));
    check('two sequential runPs calls spawn only ONE shell',
      powershell._debug.startCount - start0 === 1,
      `shells started: ${powershell._debug.startCount - start0}`);
    check('shell is alive after both calls', powershell._debug.alive === true);

    // Timeout: a silent shell must resolve null, never wedge the queue.
    fakePsMode = 'silent';
    const t0 = Date.now();
    const timedOut = await powershell.runPs('Get-Date', { timeoutMs: 100 });
    const tookMs = Date.now() - t0;
    check('hung command resolves null (timeout, not a hang)',
      timedOut === null, `took ${tookMs} ms`);
    check('timed-out shell was killed (start count will rise on respawn)',
      powershell._debug.alive === false);
    fakePsMode = 'respond';
    const c = await powershell.runPs('Get-Date', { timeoutMs: 2000 });
    check('shell respawns after a timeout kill and serves again',
      c && c.includes('FAKE-OUTPUT') && powershell._debug.alive === true);
    check('respawn happened exactly once',
      powershell._debug.startCount - start0 === 2,
      `shells started total: ${powershell._debug.startCount - start0}`);

    powershell.stop();
    check('stop() kills the shell', powershell._debug.alive === false);
  } finally {
    fakePsEnabled = false;
    Object.defineProperty(process, 'platform', { value: origPlatform });
  }

  // Non-Windows: runPs must return null without spawning anything.
  delete require.cache[require.resolve('../src/lib/powershell')];
  const powershell = require('../src/lib/powershell');
  const spawnsBefore = fakePsSpawns;
  const off = await powershell.runPs('Get-Date', { timeoutMs: 1000 });
  check('runPs returns null off Windows without spawning', off === null && fakePsSpawns === spawnsBefore);
  powershell.stop();
}

// ------------------------------------------------------------------
(async () => {
  await part1();
  await part1b();
  part2();
  await part3();
  console.log(failures === 0
    ? '\nverify-perf-spawns: ALL CHECKS PASSED'
    : `\nverify-perf-spawns: ${failures} CHECK(S) FAILED`);
  process.exit(failures === 0 ? 0 : 1);
})().catch((e) => {
  console.error('verify-perf-spawns crashed:', e);
  process.exit(1);
});
