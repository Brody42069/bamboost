#!/usr/bin/env node
'use strict';
/**
 * verify-minor-16-40.mjs — targeted re-verification for Minor-tier items M16–M40.
 *
 * Fresh checks against real-shaped input (temp dirs, fake HOME, stubbed
 * systeminformation calls, faked clock). Windows-only live paths (M30 reg
 * write, M34 reg reads, M33 foreground CommandLine fetch, M39 powercfg)
 * are verified structurally + on their honest non-Windows branch — the
 * live Windows proof still needs Brody's PC.
 *
 * Exit 0 = all checks pass. Any FAIL exits 1.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const LIB = path.join(ROOT, 'src', 'lib');

let pass = 0, fail = 0;
const failures = [];
function check(name, ok, detail) {
  if (ok) { pass += 1; console.log(`  PASS ${name}${detail ? ' — ' + detail : ''}`); }
  else { fail += 1; failures.push(name); console.log(`  FAIL ${name}${detail ? ' — ' + detail : ''}`); }
}
function srcOf(rel) { return fs.readFileSync(path.join(ROOT, rel), 'utf8'); }
function tmpdir(tag) { return fs.mkdtempSync(path.join(os.tmpdir(), `bam-minor-${tag}-`)); }

// Fake HOME for anything that reads os.homedir() (realbackup folderPaths,
// models defaultRoots, gameopt expand).
const FAKE_HOME = tmpdir('home');
for (const d of ['Documents', 'Pictures', 'Desktop']) fs.mkdirSync(path.join(FAKE_HOME, d), { recursive: true });
process.env.HOME = FAKE_HOME;

// systeminformation is a shared module object — patching its methods here
// changes what the lib modules see at call time.
const si = require('systeminformation');

// --- M16: game protection lists the real shipping-exe names -----------
console.log('M16 gaming/sleepmode/respguard');
{
  for (const [file, re] of [['src/lib/gaming.js', 'NEVER_TOUCH'], ['src/lib/sleepmode.js', 'NEVER_SLEEP'], ['src/lib/respguard.js', 'NEVER_GUARD']]) {
    const src = srcOf(file);
    check(`M16 ${file} ${re} lists FortniteClient-Win64-Shipping`, src.includes('fortniteclient-win64-shipping'));
    check(`M16 ${file} ${re} lists VALORANT-Win64-Shipping`, src.includes('valorant-win64-shipping'));
  }
  const games = require(path.join(LIB, 'games.js'));
  check('M16 KNOWN_GAMES has the real Fortnite shipping exe', !!games.KNOWN_GAMES['fortniteclient-win64-shipping.exe']);
  check('M16 KNOWN_GAMES has the real Valorant shipping exe', !!games.KNOWN_GAMES['valorant-win64-shipping.exe']);
}

// --- M17: backup destination validation --------------------------------
console.log('M17 realbackup');
{
  const rb = require(path.join(LIB, 'realbackup.js'));
  const fakeStore = () => ({ data: {}, save() {}, addEvent() {} });
  const docs = path.join(FAKE_HOME, 'Documents');
  check('M17 destination inside Documents is refused', (rb.validateDest(path.join(docs, 'Backup')) || '').includes('inside your Documents'));
  check('M17 destination equal to Documents is refused', (rb.validateDest(docs) || '').includes('inside your Documents'));
  check('M17 destination that CONTAINS Documents (home folder) is refused', (rb.validateDest(FAKE_HOME) || '').includes('contains your Documents'));
  const good = tmpdir('backup-dest');
  check('M17 a folder outside the sources is accepted', rb.validateDest(good) === null);
  check('M17 empty destination is refused', (rb.validateDest('') || '').includes('Pick a folder'));
  const st1 = fakeStore();
  const badSet = rb.setDest(st1, path.join(docs, 'Backup'));
  check('M17 setDest with a bad destination returns ok:false and stores nothing', badSet.ok === false && !st1.data.realBackup);
  const st2 = fakeStore();
  const goodSet = rb.setDest(st2, good);
  check('M17 setDest with a good destination stores it and clears lastError', goodSet.ok === true && st2.data.realBackup.dest === path.resolve(good) && st2.data.realBackup.lastError === null);
  const st3 = fakeStore();
  st3.data.realBackup = { dest: path.join(docs, 'Backup') };
  const badRun = await rb.runBackup(st3);
  check('M17 runBackup refuses a bad destination set before the fix', badRun.ok === false && /inside your Documents/.test(badRun.error || ''));
  check('M17 setDest handler contract still spreads a status object', goodSet.dest === path.resolve(good));
}

// --- M18: svchost.exe.exe lookalike ------------------------------------
console.log('M18 watcher');
{
  const watcher = require(path.join(LIB, 'watcher.js'));
  check('M18 svchost.exe.exe is caught as a system-name mimic', watcher.mimicCheck('svchost.exe.exe').mimic === true);
  check('M18 svchost.exe is still caught', watcher.mimicCheck('svchost.exe').mimic === true);
  check('M18 explorer.exe.exe is caught', watcher.mimicCheck('explorer.exe.exe').mimic === true);
  check('M18 an ordinary name is not flagged', watcher.mimicCheck('myapp.exe').mimic === false);
  check('M18 SVCHOST.EXE.EXE (caps) is caught', watcher.mimicCheck('SVCHOST.EXE.EXE').mimic === true);
}

// --- M19: bad cloud-lookup address reports, never rejects --------------
console.log('M19 cloudrep');
{
  const cloudrep = require(path.join(LIB, 'cloudrep.js'));
  let res;
  try {
    res = await cloudrep.checkHash('aabbcc', { provider: 'generic', feedUrl: 'not a url' });
  } catch (e) {
    res = { threw: true, error: e.message };
  }
  check('M19 invalid feed URL resolves instead of rejecting', !res.threw);
  check('M19 invalid feed URL gives a plain error mentioning the URL', res.ok === false && /Invalid feed URL|Feed returned 0/.test(res.error || ''),
    `error=${res.error}`);
  const src = srcOf('src/lib/cloudrep.js');
  check('M19 postJson/getJson catch URL-construction throws', src.includes("Invalid feed URL"));
}

// --- M20: PC Score mood is honest when nothing was measured ------------
console.log('M20 score');
{
  const score = require(path.join(LIB, 'score.js'));
  const unknown = score.computeMood({ overview: {} }, null);
  check('M20 null score gives Unknown, never Protected', unknown.label === 'Unknown' && unknown.emoji === '❓');
  const flying = score.computeMood({ overview: { cpuLoad: 2, uptimeSec: 7200 } }, 95);
  check('M20 a real high score still reads Flying', flying.label === 'Flying');
  const pressure = score.computeMood({ overview: { cpuLoad: 90 } }, null);
  check('M20 a real high-load reading still beats the Unknown branch', pressure.label === 'Under Pressure');
  const mainSrc = srcOf('src/main.js');
  check('M20 main.js no longer coerces a null score to 0 (score == null ? 0)', !mainSrc.includes('sc.score == null? 0') && !mainSrc.includes('scoreRes.score || 0'));
  check('M20 score.js labels the ladder ROUGH', srcOf('src/lib/score.js').includes('ROUGH ladder'));
  check('M20 renderer labels sub-scores as rough bands', srcOf('src/renderer/index.html').includes('rough bands'));
}

// --- M21: score survives missing startup data ---------------------------
console.log('M21 score startup');
{
  const score = require(path.join(LIB, 'score.js'));
  let r1, threw1 = null;
  try { r1 = score.computeScore({ startup: { available: true } }); } catch (e) { threw1 = e; }
  check('M21 computeScore with available startup but NO entries list does not throw', !threw1 && r1 && r1.score === null,
    `score=${r1 && r1.score} (null = nothing measurable, which is honest)`);
  const r2 = score.computeScore({ overview: { cpuLoad: 10, memTotal: 100, memUsed: 10 }, startup: { available: true, entries: [{ enabled: true }, { enabled: false }, { enabled: true }] } });
  check('M21 two enabled startup apps still cost 2 points (100-2 cpu-2 mem-2 startup = 94)', r2.score === 94, `score=${r2.score}`);
}

// --- M22: a failed network read is unknown, not 0 -----------------------
console.log('M22 telemetry');
{
  const telemetry = require(path.join(LIB, 'telemetry.js'));
  const realNetStats = si.networkStats;
  si.networkStats = async () => { throw new Error('no network counters'); };
  let net, ov;
  try {
    net = await telemetry.getNetwork();
    ov = await telemetry.getOverview();
  } finally { si.networkStats = realNetStats; }
  check('M22 failed networkStats gives getNetwork upBps/downBps null, not 0', net.upBps === null && net.downBps === null,
    `up=${net.upBps} down=${net.downBps}`);
  check('M22 failed networkStats gives getOverview netUpBps/netDownBps null, not 0', ov.netUpBps === null && ov.netDownBps === null,
    `up=${ov.netUpBps} down=${ov.netDownBps}`);
  check('M22 fmtBps(null) renders as an em dash', srcOf('src/renderer/app.js').includes("if (b == null) return '—'"));
  const live = await telemetry.getNetwork();
  check('M22 with a working read the values are numbers (or still null, never a fake 0 from failure)',
    (live.upBps === null && live.downBps === null) || (typeof live.upBps === 'number' && typeof live.downBps === 'number'),
    `up=${live.upBps} down=${live.downBps}`);
}

// --- M23: AI Mode no longer lists a service name ------------------------
console.log('M23 aimode');
{
  const aimode = require(path.join(LIB, 'aimode.js'));
  check('M23 BACKGROUND_NAMES no longer contains wuauserv', !aimode.BACKGROUND_NAMES.has('wuauserv'));
  check('M23 BACKGROUND_NAMES still holds real process names', aimode.BACKGROUND_NAMES.has('searchindexer.exe') || aimode.BACKGROUND_NAMES.size > 0,
    `size=${aimode.BACKGROUND_NAMES.size}`);
  check('M23 the set is matched against process names only', srcOf('src/lib/aimode.js').includes('p.name'));
}

// --- M24: CSV parsing with commas in GPU names --------------------------
console.log('M24 vram');
{
  const vram = require(path.join(LIB, 'vram.js'));
  const parts = vram.parseCsvLine('"GeForce RTX 4060, Laptop GPU", 4096 MiB, 1024 MiB, 3072 MiB, 55, 12 %');
  check('M24 a GPU name with a comma stays one field', parts.length === 6 && parts[0] === 'GeForce RTX 4060, Laptop GPU',
    `parts=${JSON.stringify(parts)}`);
  const quoted = vram.parseCsvLine('"a ""quoted"" name", 1');
  check('M24 doubled quotes unescape to one quote', quoted[0] === 'a "quoted" name' && quoted[1] === '1',
    `parts=${JSON.stringify(quoted)}`);
  const plain = vram.parseCsvLine('GeForce GTX 1650, 4096 MiB, 512 MiB, 3584 MiB, 40, 5 %');
  check('M24 a plain line still splits on commas', plain.length === 6 && plain[0] === 'GeForce GTX 1650');
  const st = await vram.status();
  check('M24 status() on a machine without nvidia-smi is honestly unavailable, not a crash',
    st.available === false && /nvidia-smi is not available/.test(st.reason || ''), `reason=${st.reason}`);
  check('M24 usedPct sums ALL GPUs, not gpus[0]', srcOf('src/lib/vram.js').includes('gpus.reduce((a, g) => a + (g.usedMB'));
}

// --- M25: model scan resolves roots once; failed move leaves nothing ----
console.log('M25 models');
{
  const models = require(path.join(LIB, 'models.js'));
  const root = tmpdir('models');
  fs.writeFileSync(path.join(root, 'a.safetensors'), 'fake-model-bytes');
  fs.mkdirSync(path.join(root, 'sub'));
  fs.writeFileSync(path.join(root, 'sub', 'b.ckpt'), 'fake-model-2');
  fs.writeFileSync(path.join(root, 'notes.txt'), 'not a model');
  const found = await models.scan([root]);
  check('M25 scan finds models in the given roots', found.models.length === 2 && found.models.every((m) => /\.safetensors$|\.ckpt$/.test(m.path)),
    `found=${found.models.map((m) => path.basename(m.path)).join(',')}`);
  check('M25 scan reports the roots it actually used', JSON.stringify(found.roots) === JSON.stringify([root]));
  check('M25 scan resolves the roots once (no double defaultRoots call)', srcOf('src/lib/models.js').includes('const resolvedRoots = (roots && roots.length ? roots : defaultRoots())'));
  const destDir = tmpdir('models-dest');
  const srcFile = path.join(root, 'a.safetensors');
  const moved = await models.move(srcFile, destDir);
  check('M25 a good move copies byte-for-byte and removes the original', moved.ok === true && !fs.existsSync(srcFile) && fs.existsSync(moved.dest) && fs.readFileSync(moved.dest, 'utf8') === 'fake-model-bytes');
  // An unreadable source (here, a directory passed as the source):
  // move() must return a clean error, not throw, and leave nothing behind.
  const dirSrc = path.join(root, 'sub');
  const dest2 = tmpdir('models-dest2');
  const failed = await models.move(dirSrc, dest2);
  check('M25 an unreadable source returns ok:false instead of throwing', failed.ok === false && /Could not read the source file/.test(failed.error || ''),
    `error=${failed.error}`);
  check('M25 the failed move leaves no partial file behind', !fs.existsSync(path.join(dest2, 'sub')));
  check('M25 the copy-failure path deletes the partial destination file',
    srcOf('src/lib/models.js').includes("try { fs.unlinkSync(dest); } catch (e2) { /* already gone */ }"));
}

// --- M26: RAM Advisor uses the same memory definition as the rest -------
console.log('M26 ram');
{
  const ram = require(path.join(LIB, 'ram.js'));
  const s = await ram.sample();
  const mem = await si.mem();
  const expected = mem.total ? Math.round((mem.active / mem.total) * 100) : null;
  check('M26 sample memPct matches mem.active/total (not mem.used)', s.memPct === expected, `sample=${s.memPct} expected=${expected}`);
  check('M26 the source uses mem.active', srcOf('src/lib/ram.js').includes('mem.active / mem.total'));
}

// --- M27: cleanup sizes cover all profiles and flag truncation ----------
console.log('M27 cleanup');
{
  const cleanup = require(path.join(LIB, 'cleanup.js'));
  const userData = tmpdir('userdata');
  const sizes = { Default: 100, 'Profile 1': 200, 'Guest Profile': 50 };
  for (const [prof, n] of Object.entries(sizes)) {
    const cache = path.join(userData, prof, 'Cache');
    fs.mkdirSync(cache, { recursive: true });
    fs.writeFileSync(path.join(cache, 'f.bin'), 'x'.repeat(n));
  }
  fs.mkdirSync(path.join(userData, 'System Profile'));
  const dirs = cleanup.chromiumCacheDirs(userData);
  check('M27 chromiumCacheDirs finds every profile cache (Default + Profile 1 + Guest)', dirs.length === 3, `dirs=${dirs.length}`);
  const tot = cleanup.chromiumCacheSize(userData);
  check('M27 chromiumCacheSize sums all profiles (100+200+50 = 350 bytes)', tot.bytes === 350 && tot.files === 3, `bytes=${tot.bytes} files=${tot.files}`);
  // Truncation: 3 subdirs x 2 files, budget of 2 files — the cap is hit
  // with folders still on the stack.
  const tree = tmpdir('tree');
  for (const sub of ['a', 'b', 'c']) {
    fs.mkdirSync(path.join(tree, sub));
    fs.writeFileSync(path.join(tree, sub, '1.txt'), 'x');
    fs.writeFileSync(path.join(tree, sub, '2.txt'), 'x');
  }
  const capped = cleanup.dirSize(tree, 2);
  check('M27 dirSize flags truncated when the cap is hit with folders unwalked', capped.truncated === true && capped.files === 2,
    `files=${capped.files} truncated=${capped.truncated}`);
  const full = cleanup.dirSize(tree, 100);
  check('M27 dirSize does not flag truncated when the whole tree fits', full.truncated === false && full.files === 6,
    `files=${full.files} truncated=${full.truncated}`);
}

// --- M28: disk-health report fills in instead of going blank ------------
console.log('M28 ssd');
{
  const ssd = require(path.join(LIB, 'ssd.js'));
  const fc = await ssd.forecast();
  check('M28 forecast() runs on Linux without throwing', fc && (fc.available === true || fc.available === false));
  if (fc.available) {
    check('M28 every disk gets a verdict, never a blank one', fc.disks.every((d) => typeof d.verdict === 'string' && d.verdict.length > 0),
      `disks=${fc.disks.length}`);
    check('M28 drives without wear data say so plainly', fc.disks.every((d) => d.wearPct == null ? /not exposed/.test(d.verdict) : true));
  }
  const src = srcOf('src/lib/ssd.js');
  check('M28 SMART status is matched by model name (FriendlyName)', src.includes("(l.name || '').trim().toLowerCase() === (d.FriendlyName || '').trim().toLowerCase()"));
  check('M28 wear over 100% clamps years left to 0, never negative', src.includes('Math.max(0, Math.round((hoursLeft'));
  check('M28 small wear + few hours gets a real verdict', src.includes('too few power-on hours to project'));
  check('M28 the unused smartByDevice map is gone', !src.includes('smartByDevice'));
}

// --- M29: fan danger needs 60 s of continuous heat ----------------------
console.log('M29 fan');
{
  const fan = require(path.join(LIB, 'fan.js'));
  const realTemp = si.cpuTemperature;
  const realNow = Date.now;
  let now = 1700000000000;
  Date.now = () => now;
  try {
    si.cpuTemperature = async () => ({ main: 95, cores: [95, 94] });
    fan._resetHotSince();
    const first = await fan.probe();
    check('M29 one instant 95 C reading is hot but NOT danger', first.hotNow === true && first.danger === false && first.hotForSec === 0,
      `hotNow=${first.hotNow} danger=${first.danger} hotForSec=${first.hotForSec}`);
    now += 30 * 1000;
    const half = await fan.probe();
    check('M29 30 s of heat is still not danger', half.danger === false && half.hotForSec === 30, `hotForSec=${half.hotForSec}`);
    now += 31 * 1000;
    const sustained = await fan.probe();
    check('M29 61 s of continuous heat IS danger', sustained.danger === true && sustained.hotForSec === 61, `hotForSec=${sustained.hotForSec}`);
    si.cpuTemperature = async () => ({ main: 70, cores: [70] });
    const cooled = await fan.probe();
    check('M29 a sub-90 reading resets the window', cooled.danger === false && cooled.hotNow === false && cooled.hotForSec === 0);
    si.cpuTemperature = async () => ({ main: null, cores: [] });
    const missing = await fan.probe();
    check('M29 a missing reading also resets the window', missing.danger === false && missing.hotForSec === 0);
    check('M29 the sustained window is 60 s', fan.DANGER_SUSTAINED_MS === 60 * 1000);
  } finally {
    si.cpuTemperature = realTemp;
    Date.now = realNow;
  }
}

// --- M30: Focus Mode writes the QuietHours key with its own value -------
console.log('M30 focus');
{
  const focus = require(path.join(LIB, 'focus.js'));
  const res = await focus.focusAssist(true);
  check('M30 focusAssist on Linux honestly says it is a Windows feature', res.ok === false && /Windows/.test(res.error || ''));
  const src = srcOf('src/lib/focus.js');
  check('M30 the code writes QuietHours\\Enabled', src.includes('Notifications\\\\Settings\\\\QuietHours') && src.includes("'/v', 'Enabled'"));
  check('M30 the computed value is actually used in the reg call', src.includes("'/d', value"));
  check('M30 the old NOC_GLOBAL_SETTING_TOASTS_ENABLED write is gone (only a comment mentions it)',
    !src.includes("'/v', 'NOC_GLOBAL_SETTING_TOASTS_ENABLED'"));
}

// --- M31: a failed battery read is unknown, and scans wait --------------
console.log('M31 idle');
{
  const idle = require(path.join(LIB, 'idle.js'));
  const realBatt = si.battery;
  try {
    si.battery = async () => { throw new Error('battery read failed'); };
    const unknown = await idle.onBattery();
    check('M31 a failed battery read returns unknown (nulls), not plugged-in',
      unknown.unknown === true && unknown.onBattery === null && unknown.hasBattery === null,
      `onBattery=${unknown.onBattery} hasBattery=${unknown.hasBattery}`);
    si.battery = async () => ({ hasBattery: false });
    const none = await idle.onBattery();
    check('M31 a machine with no battery still reports hasBattery:false', none.hasBattery === false && none.onBattery === false);
    si.battery = async () => ({ hasBattery: true, isCharging: false, acConnected: false, percent: 42 });
    const batt = await idle.onBattery();
    check('M31 a real battery read still works', batt.onBattery === true && batt.percent === 42);
  } finally { si.battery = realBatt; }
  const gate = await idle.scanAllowed();
  check('M31 scanAllowed on Linux is honestly Windows-only', gate.ok === false && /Windows/.test(gate.reasons.join(' ')));
  check('M31 an unknown battery blocks the scan (fail closed)', srcOf('src/lib/idle.js').includes('if (batt.unknown) reasons.push'));
}

// --- M32: usual bedtime wraps around midnight ----------------------------
console.log('M32 hibernate');
{
  const hib = require(path.join(LIB, 'hibernate.js'));
  const mk = (hours) => hours.map((h, i) => ({ date: `2026-11-${10 + i}`, idleStartHour: h }));
  check('M32 hours 23, 0, 1 average to 0 (midnight), not 1', hib.learnNightHour(mk([23, 0, 1])) === 0,
    `got=${hib.learnNightHour(mk([23, 0, 1]))}`);
  check('M32 hours 22, 23, 0 average to 23', hib.learnNightHour(mk([22, 23, 0])) === 23,
    `got=${hib.learnNightHour(mk([22, 23, 0]))}`);
  check('M32 hours spread all round the clock give no usual hour', hib.learnNightHour(mk([0, 6, 12, 18])) === null);
  check('M32 invalid hours are filtered out', hib.learnNightHour(mk([23, 0, 1, 99, -1])) === 0);
  check('M32 fewer than 3 nights gives nothing', hib.learnNightHour(mk([23, 0])) === null);
}

// --- M33: javaw is Minecraft only when the command line says so ---------
console.log('M33 games');
{
  const games = require(path.join(LIB, 'games.js'));
  check('M33 javaw with a Minecraft command line is Minecraft (Java)',
    games.identifyGame('javaw.exe', 'C:\\Program Files\\Java\\bin\\javaw.exe -Dnet.minecraft.launcher=1 -jar minecraft.jar') === 'Minecraft (Java)');
  check('M33 javaw with a Mojang path is Minecraft (Java)',
    games.identifyGame('javaw.exe', 'java -cp C:\\Users\\x\\AppData\\Roaming\\.minecraft\\libraries\\x.jar Main') === 'Minecraft (Java)');
  check('M33 javaw running something else is NOT Minecraft', games.identifyGame('javaw.exe', 'java -jar payroll-app.jar') === null);
  check('M33 javaw with no readable command line is NOT Minecraft', games.identifyGame('javaw.exe', null) === null);
  check('M33 javaw.exe is gone from KNOWN_GAMES', !('javaw.exe' in games.KNOWN_GAMES));
  check('M33 a real game still identifies', games.identifyGame('FortniteClient-Win64-Shipping.exe') === 'Fortnite');
  check('M33 main.js fetches the foreground CommandLine, not just the name',
    srcOf('src/main.js').includes('Win32_Process') && srcOf('src/main.js').includes('CommandLine'));
}

// --- M34: game doctor reads the real DirectX version --------------------
console.log('M34 gamedoctor');
{
  const gd = require(path.join(LIB, 'gamedoctor.js'));
  const dx = await gd.directX();
  check('M34 directX() on Linux honestly says DirectX is a Windows thing', dx.available === false && /Windows/.test(dx.reason || ''));
  const vc = await gd.vcRuntimes();
  check('M34 vcRuntimes() on Linux honestly says it is a Windows thing', vc.available === false && /Windows/.test(vc.reason || ''));
  const src = srcOf('src/lib/gamedoctor.js');
  check('M34 directX reads HKLM\\SOFTWARE\\Microsoft\\DirectX /v Version', src.includes("HKLM\\\\SOFTWARE\\\\Microsoft\\\\DirectX") && src.includes("'/v', 'Version'"));
  check('M34 directX returns the version in its result', src.includes('version }') || src.includes('version,'));
  check('M34 the x86 VC++ query uses /reg:32', src.includes("if (arch === 'x86') args.push('/reg:32')"));
  check('M34 diagnose shows the DirectX version in its finding', src.includes('dx.version'));
}

// --- M35: Epic finder never guesses an exe ------------------------------
console.log('M35 gamelauncher');
{
  const gl = require(path.join(LIB, 'gamelauncher.js'));
  const dir1 = tmpdir('epic-game');
  fs.writeFileSync(path.join(dir1, 'helper.exe'), 'x');
  fs.writeFileSync(path.join(dir1, 'updater.exe'), 'x');
  check('M35 a folder with only unrelated exes returns null, never a guess', gl.findEpicExe(dir1) === null);
  const dir2 = path.join(tmpdir('epic2'), 'Fortnite');
  fs.mkdirSync(dir2, { recursive: true });
  fs.writeFileSync(path.join(dir2, 'FortniteClient-Win64-Shipping.exe'), 'x');
  check('M35 a folder with a matching exe still finds it', gl.findEpicExe(dir2) === path.join(dir2, 'FortniteClient-Win64-Shipping.exe'));
  check('M35 a missing folder returns null', gl.findEpicExe(path.join(tmpdir('nope'), 'Nope')) === null);
  check('M35 the old exes[0] fallback is gone', !srcOf('src/lib/gamelauncher.js').includes('exes[0]'));
}

// --- M36: model-file scan catches three-part dangerous calls ------------
console.log('M36 modelintake');
{
  const mi = require(path.join(LIB, 'modelintake.js'));
  // Protocol-0 pickle: GLOBAL urllib.request / urlopen, then STOP.
  const pickle = Buffer.from('curllib.request\nurlopen\n.', 'latin1');
  const res = mi.scanPickleBytes(pickle);
  check('M36 a pickle GLOBAL-ing urllib.request.urlopen is flagged dangerous',
    res.dangerous.some((d) => d.callable === 'urllib.request.urlopen'),
    `dangerous=${JSON.stringify(res.dangerous.map((d) => d.callable))}`);
  // Raw scan: the full dotted path + name must be the needle.
  const f1 = path.join(tmpdir('mi'), 'a.pkl');
  fs.mkdirSync(path.dirname(f1), { recursive: true });
  fs.writeFileSync(f1, 'blah blah urllib.request\nurlopen\n blah');
  const raw1 = mi.rawScanFile(f1);
  check('M36 rawScanFile finds the full-path needle urllib.request + urlopen', raw1.some((r) => r.callable === 'urllib.request.urlopen'));
  const f2 = path.join(path.dirname(f1), 'b.pkl');
  fs.writeFileSync(f2, 'blah urllib\nurlopen\n blah');
  const raw2 = mi.rawScanFile(f2);
  check('M36 the old first-part-only needle does NOT match (no false hit)', !raw2.some((r) => r.callable === 'urllib.request.urlopen'));
  // Protocol-5 opcodes: BYTEARRAY8 / NEXT_BUFFER / READONLY_BUFFER.
  const withBytearray = Buffer.concat([
    Buffer.from([0x80, 0x04, 0x96, 0x05, 0, 0, 0, 0, 0, 0, 0]),
    Buffer.from('hello', 'latin1'),
    Buffer.from([0x97, 0x98, 0x2e]),
  ]);
  let baRes, baThrew = null;
  try { baRes = mi.scanPickleBytes(withBytearray); } catch (e) { baThrew = e; }
  check('M36 a pickle with BYTEARRAY8 + NEXT_BUFFER + READONLY_BUFFER parses without throwing', !baThrew && baRes && Array.isArray(baRes.dangerous));
  const truncated = Buffer.from([0x80, 0x04, 0x96, 0x05, 0]);
  let trRes, trThrew = null;
  try { trRes = mi.scanPickleBytes(truncated); } catch (e) { trThrew = e; }
  check('M36 a truncated BYTEARRAY8 falls back to a raw scan instead of throwing', !trThrew && trRes && Array.isArray(trRes.dangerous));
  check('M36 the strict parser knows BYTEARRAY8/NEXT_BUFFER/READONLY_BUFFER',
    srcOf('src/lib/modelintake.js').includes('BYTEARRAY8') && srcOf('src/lib/modelintake.js').includes('NEXT_BUFFER') && srcOf('src/lib/modelintake.js').includes('READONLY_BUFFER'));
}

// --- M37: Control Centre — real RAM deltas, derived defaults, honest battery
console.log('M37 controlcentre');
{
  const cc = require(path.join(LIB, 'controlcentre.js'));
  const { DEFAULTS } = require(path.join(LIB, 'store.js'));
  const bal = cc.balancedDefaults();
  let defaultsMatch = true, checked = 0;
  for (const row of cc.CATALOGUE) {
    if (!row.path) continue;
    let cur = DEFAULTS;
    for (const part of row.path.split('.')) { if (cur == null) break; cur = cur[part]; }
    if (cur !== undefined) { checked += 1; if (bal[row.id] !== cur) defaultsMatch = false; }
  }
  check('M37 balancedDefaults matches store DEFAULTS for every catalogue row with a default', defaultsMatch && checked > 0, `rows checked=${checked}`);
  check('M37 balancedDefaults still yields the known values (telemetryPoll 2000, standbyReclaimer ai)',
    bal.telemetryPoll === 2000 && bal.standbyReclaimer === 'ai');
  check('M37 balancedDefaults is derived from DEFAULTS, not a hand-written mirror',
    srcOf('src/lib/controlcentre.js').includes("require('./store')") && srcOf('src/lib/controlcentre.js').includes('derived from store.js DEFAULTS'));
  check('M37 store.js exports DEFAULTS', srcOf('src/lib/store.js').includes('module.exports = { Store, DEFAULTS }'));
  const fakeStore = () => ({ data: {}, save() {} });
  const st = fakeStore();
  const e1 = cc.logChange(st, 'test-toggle', true, false, 'test', 42);
  check('M37 logChange records a measured deltaMB when given one', e1.deltaMB === 42);
  const e2 = cc.logChange(st, 'test-toggle-2', true, false, 'test');
  check('M37 logChange defaults deltaMB to null (unmeasured, never invented)', e2.deltaMB === null);
  const battProf = { trigger: { type: 'battery', below: 20, unplugged: true } };
  check('M37 Battery Saver does NOT match when the battery % is unknown',
    cc.profileMatches(battProf, { battery: { hasBattery: true, percent: null, isCharging: false } }) === false);
  check('M37 Battery Saver does NOT match on a machine with no battery',
    cc.profileMatches(battProf, { battery: { hasBattery: false, percent: null, isCharging: false } }) === false);
  check('M37 Battery Saver DOES match at 10% unplugged (below 20)',
    cc.profileMatches(battProf, { battery: { hasBattery: true, percent: 10, isCharging: false } }) === true);
  check('M37 Battery Saver does NOT match at 50% (above the threshold)',
    cc.profileMatches(battProf, { battery: { hasBattery: true, percent: 50, isCharging: false } }) === false);
  const mainSrc = srcOf('src/main.js');
  check('M37 the old app-RSS measureToggleDelta is gone', !mainSrc.includes('measureToggleDelta') && !mainSrc.includes('process.memoryUsage().rss / 1024 / 1024'));
  check('M37 measurement uses system available memory (telemetry memFree)', mainSrc.includes('ov.memFree'));
  for (const [name, needle] of [
    ['cc:set-toggle', 'measureSettingsDelta(id, beforeMB, entry)'],
    ['cc:temp-toggle', 'measureSettingsDelta(id, beforeMB, tempEntry)'],
    ['cc:set-mode', 'measureSettingsDelta(null, beforeMB, modeEntry)'],
    ['applyProfile', 'measureSettingsDelta(null, beforeMB, profEntry)'],
    ['clearProfile', 'measureSettingsDelta(null, beforeMB, clearEntry)'],
    ['cc:revert-change', 'measureSettingsDelta(what, revertBeforeMB, revertEntry)'],
    ['cc:import', 'measureSettingsDelta(null, importBeforeMB, importEntry)'],
    ['cc:reset-section', 'measureSettingsDelta(null, resetBeforeMB, resetEntry)'],
  ]) {
    check(`M37 ${name} measures its RAM delta`, mainSrc.includes(needle));
  }
}

// --- M38: game-optimiser backups happen only after validation -----------
console.log('M38 gameopt');
{
  const gameopt = require(path.join(LIB, 'gameopt.js'));
  const userData = tmpdir('gameopt-ud');
  const cfgDir = path.join(FAKE_HOME, 'Saved Games', 'CD Projekt Red', 'Cyberpunk 2077');
  fs.mkdirSync(cfgDir, { recursive: true });
  const cfgPath = path.join(cfgDir, 'UserSettings.json');
  const fakeStore = () => ({ data: {}, save() {}, addEvent() {} });
  const noBackup = () => !fs.existsSync(path.join(userData, 'gameopt-backups')) || fs.readdirSync(path.join(userData, 'gameopt-backups')).length === 0;

  fs.writeFileSync(cfgPath, '{not valid json');
  const bad = gameopt.apply(fakeStore(), 'Cyberpunk 2077', 144, userData);
  check('M38 an invalid JSON config is refused', bad.ok === false && /not valid JSON/.test(bad.error || ''));
  check('M38 the refused config leaves NO orphan backup behind', noBackup());

  fs.writeFileSync(cfgPath, JSON.stringify({ graphics: { quality: { shadows: 'Low', reflections: 'Low', ambientOcclusion: 'Low', antialiasing: 'Off' } } }));
  const same = gameopt.apply(fakeStore(), 'Cyberpunk 2077', 144, userData);
  check('M38 an already-matching config reports no changes', same.ok === true && same.changes.length === 0);
  check('M38 the unchanged config leaves NO backup behind', noBackup());

  fs.writeFileSync(cfgPath, JSON.stringify({ graphics: { quality: { shadows: 'High', reflections: 'High', ambientOcclusion: 'High', antialiasing: 'High' } } }));
  const st = fakeStore();
  const changed = gameopt.apply(st, 'Cyberpunk 2077', 144, userData);
  const backups = fs.existsSync(path.join(userData, 'gameopt-backups')) ? fs.readdirSync(path.join(userData, 'gameopt-backups')) : [];
  check('M38 a config with real changes IS backed up first', changed.ok === true && backups.length === 1 && changed.backupId, `backups=${backups.length}`);
  check('M38 the backup holds the ORIGINAL (pre-change) file', JSON.parse(fs.readFileSync(path.join(userData, 'gameopt-backups', backups[0]), 'utf8')).graphics.quality.shadows === 'High');
  check('M38 the record is stored even when the save had no gameopt section', st.data.gameopt && st.data.gameopt.records.length === 1);
  check('M38 apply works on a store with no gameopt section at all', changed.ok === true);
  const stNoSection = fakeStore();
  const rev = gameopt.revert(stNoSection, 'no-such-backup');
  check('M38 revert with no gameopt section returns a clean error, never throws', rev.ok === false && /No backup found/.test(rev.error || ''));
  check('M38 main.js gameopt:records is safe on old saves', srcOf('src/main.js').includes("(store.data.gameopt || {}).records"));
}

// --- M39: power profiles validate the GUID -------------------------------
console.log('M39 powerprofiles');
{
  const pp = require(path.join(LIB, 'powerprofiles.js'));
  const bad = await pp.setActive('not-a-guid');
  check('M39 a non-GUID string is refused with a plain error naming it', bad.ok === false && /not a valid power-plan GUID/.test(bad.error || ''), `error=${bad.error}`);
  const num = await pp.setActive(123);
  check('M39 a non-string GUID is refused', num.ok === false && /not a valid power-plan GUID/.test(num.error || ''));
  const empty = await pp.setActive('');
  check('M39 an empty GUID is refused', empty.ok === false);
  const valid = await pp.setActive('8c5e7fda-e8bf-4a96-9a85-a6e23a8c6350');
  check('M39 a well-formed GUID passes validation (then hits the honest Windows-only gate here)', valid.ok === false && /Windows only/.test(valid.error || ''), `error=${valid.error}`);
}

// --- M40: a failed process-list read is a failure, not an empty list -----
console.log('M40 governor');
{
  const gov = require(path.join(LIB, 'governor.js'));
  const realProcs = si.processes;
  si.processes = async () => { throw new Error('process list unavailable'); };
  let res;
  try { res = await gov.applyPreset('max'); } finally { si.processes = realProcs; }
  check('M40 a failed process-list read returns ok:false, not ok:true with 0 slept', res.ok === false && /process list/.test(res.error || ''), `error=${res.error}`);
  check('M40 applyPreset no longer silently catches a failed process read to an empty list', !srcOf('src/lib/governor.js').includes('si.processes().catch'));
}

// --- Summary --------------------------------------------------------------
console.log(`\n${pass} passed, ${fail} failed.`);
if (fail) { console.log('Failures:', failures.join(', ')); process.exit(1); }
console.log('All checks passed.');
