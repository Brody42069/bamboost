#!/usr/bin/env node
'use strict';
/**
 * verify-minor-41-65.mjs — targeted re-verification for Minor-tier items M41–M65.
 *
 * Fresh checks against real-shaped input (temp dirs, fake HOME, stubbed
 * systeminformation calls, live UDP/TCP sockets for the ports check).
 * Windows-only live paths (M41 taskkill wait, M45 CFA parse, M52 winget
 * run, M57 reg read-back, M58 reg query, M30-style reg paths) are
 * verified structurally + on their honest non-Windows branch — the live
 * Windows proof still needs Brody's PC.
 *
 * Exit 0 = all checks pass. Any FAIL exits 1.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import dgram from 'node:dgram';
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

const FAKE_HOME = tmpdir('home');
for (const d of ['Documents', 'Pictures', 'Desktop']) fs.mkdirSync(path.join(FAKE_HOME, d), { recursive: true });
process.env.HOME = FAKE_HOME;

// --- M41: browser relaunch waits for the old process to exit ---------
console.log('M41 tabs.js relaunch');
{
  const src = srcOf('src/lib/tabs.js');
  check('M41 no fixed 1.5s wait left in relaunchWithDebugging', !/setTimeout\(\(\) => \{\s*\n?\s*execFile\(exe, \[flag/.test(src) && !src.includes('}, 1500);'));
  check('M41 relaunch polls tasklist until the image is gone', src.includes("execFile('tasklist'") && src.includes('waitForProcessGone'));
  check('M41 relaunch polls pgrep on non-Windows', src.includes("execFile('pgrep'"));
  check('M41 relaunch reports oldBrowserExited honestly', src.includes('oldBrowserExited'));
  check('M41 main.js notes it in the Time Machine event when the old browser lingered', srcOf('src/main.js').includes('oldBrowserExited === false'));
  const tabs = require(path.join(LIB, 'tabs.js'));
  const t0 = Date.now();
  const goneFast = await tabs.waitForProcessGone(async () => true, 5000);
  check('M41 waitForProcessGone returns true at once when already gone', goneFast === true && Date.now() - t0 < 1000);
  let calls = 0;
  const goneLate = await tabs.waitForProcessGone(async () => { calls += 1; return calls >= 3; }, 5000);
  check('M41 waitForProcessGone keeps polling until gone', goneLate === true && calls >= 3);
  const t1 = Date.now();
  const neverGone = await tabs.waitForProcessGone(async () => false, 600);
  check('M41 waitForProcessGone gives up after the timeout and says so', neverGone === false && Date.now() - t1 >= 500 && Date.now() - t1 < 3000);
}

// --- M42: battery report uses a unique temp filename ------------------
console.log('M42 energy.js battery report');
{
  const src = srcOf('src/lib/energy.js');
  check('M42 no fixed temp filename left', !src.includes("'bamboost-battery-report.xml'"));
  check('M42 filename carries timestamp + random suffix', src.includes('bamboost-battery-report-${Date.now()}-${crypto.randomBytes'));
  check('M42 the temp file is removed after reading', src.includes('fs.unlinkSync(out)'));
  const energy = require(path.join(LIB, 'energy.js'));
  const r = await energy.batteryReport();
  check('M42 batteryReport is honestly unavailable off Windows', r.available === false && /Windows/.test(r.reason || ''));
}

// --- M43: RAM upgrade advice only below 16 GB ------------------------
console.log('M43 ram.js verdict');
{
  const ram = require(path.join(LIB, 'ram.js'));
  const samples = (avg, totalGB, n = 60) => {
    const now = Date.now();
    return Array.from({ length: n }, (_, i) => ({
      ts: now - (n - i) * 5 * 60 * 1000,
      hardFaultsPerSec: avg, memPct: 70, swapUsedMB: 0, totalGB,
    }));
  };
  const v8 = ram.verdict(samples(10, 8));
  check('M43 8 GB machine is still told "from 8 GB to 16 GB"', v8.ready === true && v8.recommendation.includes('Going from 8 GB to 16 GB'));
  const v16 = ram.verdict(samples(10, 16));
  check('M43 16 GB machine is NOT told to go to 16 GB', v16.ready === true && !v16.recommendation.includes('Going from 16 GB to 16 GB') && !v16.recommendation.includes('Going to 16 GB'));
  check('M43 16 GB machine is told 16 GB is not an upgrade', /already have 16 GB/.test(v16.recommendation));
  const v32 = ram.verdict(samples(10, 32));
  check('M43 32 GB machine is NOT told to go to 16 GB', !v32.recommendation.includes('16 GB would smooth') && /already have 32 GB/.test(v32.recommendation));
  const vNull = ram.verdict(samples(10, null));
  check('M43 unknown RAM says "going to 16 GB" without inventing a "from"', /Going to 16 GB/.test(vNull.recommendation) && !/from \? GB/.test(vNull.recommendation));
  const vStarved16 = ram.verdict(samples(30, 16));
  check('M43 starved 16 GB machine is told 32 GB is the next step', /already have 16 GB/.test(vStarved16.recommendation) && /32 GB is the next step/.test(vStarved16.recommendation));
  const vStarved8 = ram.verdict(samples(30, 8));
  check('M43 starved 8 GB machine still gets the 16 GB advice', /Going to 16 GB/.test(vStarved8.recommendation));
  const vLow = ram.verdict(samples(2, 8));
  check('M43 low faults still say no upgrade needed', vLow.text === "You don't need more RAM.");
}

// --- M44: driver dates are real dates ---------------------------------
console.log('M44 driver dates');
{
  const updates = require(path.join(LIB, 'updates.js'));
  const repair = require(path.join(LIB, 'repair.js'));
  check('M44 CIM datetime 20240101… formats to 2024-01-01 (updates)', updates.formatDriverDate('20240101000000.000000-000') === '2024-01-01');
  check('M44 CIM datetime 20240115… formats to 2024-01-15', updates.formatDriverDate('20240115120000.000000-000') === '2024-01-15');
  check('M44 an ISO date passes through unchanged', updates.formatDriverDate('2024-03-05T00:00:00') === '2024-03-05');
  check('M44 null date is unknown (updates)', updates.formatDriverDate(null) === 'unknown');
  check('M44 garbage date is unknown (updates)', updates.formatDriverDate('garbage') === 'unknown');
  check('M44 impossible month 13 is unknown (updates)', updates.formatDriverDate('20241301000000.000000-000') === 'unknown');
  check('M44 repair.js formats the same way', repair.formatDriverDate('20240101000000.000000-000') === '2024-01-01');
  check('M44 repair.js null stays null (its callers fallback)', repair.formatDriverDate(null) === null);
  check('M44 no slice(0, 10) left on DriverDate in updates.js', !/DriverDate \? String\(.*\)\.slice\(0, 10\)/.test(srcOf('src/lib/updates.js')));
  check('M44 no slice(0, 10) left on DriverDate in repair.js', !/DriverDate \? String\(.*\)\.slice\(0, 10\)/.test(srcOf('src/lib/repair.js')));
}

// --- M45: unknown CFA is not "Disabled" --------------------------------
console.log('M45 updates.js Controlled Folder Access');
{
  const src = srcOf('src/lib/updates.js');
  check('M45 NaN parse returns available:false', src.includes('if (Number.isNaN(v)) return { available: false'));
  const updates = require(path.join(LIB, 'updates.js'));
  const r = await updates.controlledFolderAccess();
  check('M45 CFA is honestly unavailable off Windows', r.available === false && /Windows/.test(r.reason || ''));
}

// --- M46: privacy reader parses by key path ----------------------------
console.log('M46 privacy.js readConsent');
{
  const src = srcOf('src/lib/privacy.js');
  check('M46 dead keyMatch regex is gone', !src.includes('keyMatch'));
  check('M46 parse is by key path with one entry per app', src.includes('appsByName') && src.includes('parseConsentOutput'));
  const privacy = require(path.join(LIB, 'privacy.js'));
  const fake = [
    'HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone',
    '    Value    REG_SZ    Allow',
    '',
    'HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone\\Microsoft.SkypeApp_kzf8qxf38zg5c',
    '    Value    REG_SZ    Deny',
    '    LastUsedTimeStop    REG_QWORD    0x0000000000000000',
    '    Value    REG_SZ    Deny',
    '',
    'HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone\\SomeApp\\NonPackaged',
    '    Value    REG_SZ    Allow',
    '',
  ].join('\n');
  const parsed = privacy.parseConsentOutput(fake, 'microphone');
  check('M46 global Value reads Allow', parsed.global === 'Allow');
  check('M46 Skype app reads Deny', parsed.apps.some((a) => a.name === 'Microsoft.SkypeApp_kzf8qxf38zg5c' && a.value === 'Deny'));
  check('M46 a subkey with two Value lines lists the app once', parsed.apps.filter((a) => a.name === 'Microsoft.SkypeApp_kzf8qxf38zg5c').length === 1);
  check('M46 a nested subkey is filed under its first segment (SomeApp, not NonPackaged)', parsed.apps.some((a) => a.name === 'SomeApp' && a.value === 'Allow') && !parsed.apps.some((a) => a.name === 'NonPackaged'));
  const r = await privacy.readConsent('microphone');
  check('M46 readConsent is honestly unavailable off Windows', r.available === false && /Windows/.test(r.reason || ''));
}

// --- M47: dead date helper deleted -------------------------------------
console.log('M47 miccam.js filetimeToDate');
{
  const src = srcOf('src/lib/miccam.js');
  check('M47 filetimeToDate is gone from miccam.js', !src.includes('filetimeToDate'));
  check('M47 usage.js still has its (used) copy', srcOf('src/lib/usage.js').includes('function filetimeToDate'));
  check('M47 recovery.js still has its (used) copy', srcOf('src/lib/recovery.js').includes('function filetimeToDate'));
  const miccam = require(path.join(LIB, 'miccam.js'));
  check('M47 miccam.js still loads', typeof miccam.allHistory === 'function');
}

// --- M48: a real Family Shield score of 0 ------------------------------
console.log('M48 family.js plainStatus');
{
  const family = require(path.join(LIB, 'family.js'));
  const zero = family.plainStatus({ id: 'x', lastKnown: { score: 0, at: '2026-11-01T00:00:00.000Z' } });
  check('M48 score 0/100 shows as a score, not "no status"', /Score 0\/100/.test(zero) && !/no status yet/i.test(zero));
  const none = family.plainStatus({ id: 'x', lastKnown: { score: null } });
  check('M48 null score still reads as no status yet', /no status yet/i.test(none));
  const missing = family.plainStatus({ id: 'x' });
  check('M48 missing lastKnown still reads as no status yet', /no status yet/i.test(missing));
  const good = family.plainStatus({ id: 'x', lastKnown: { score: 85 } });
  check('M48 score 85 still shows normally', /Score 85\/100/.test(good));
}

// --- M49: duplicate photos group hashes first --------------------------
console.log('M49 photos.js findDuplicates');
{
  const photos = require(path.join(LIB, 'photos.js'));
  // Exact duplicates + near-duplicates + a far hash. Note 63n is NOT
  // in this set: it is distance 1 from 31n, so transitive grouping
  // would (correctly) pull it in — the distance-6 case below uses
  // 4032n (bits 6–11), which is 6+ away from every other hash here.
  const groups = photos.groupNearDuplicates([0n, 0n, 1n, 0xFFFFFFFFFFFFFFFFn, 31n, 4032n]);
  const sorted = groups.map((g) => [...g].sort((a, b) => a - b)).sort((a, b) => a[0] - b[0]);
  check('M49 identical + distance-1 + distance-5 hashes group together', JSON.stringify(sorted[0]) === JSON.stringify([0, 1, 2, 4]));
  check('M49 distance-6 hash stays out of the group', !sorted.flat().includes(5));
  check('M49 the far hash (all bits set) is grouped with nothing', !sorted.flat().includes(3));
  // Pigeonhole test: 5 differing bits spread over 5 different blocks
  // must still group (they share the untouched 6th block).
  const spread = photos.groupNearDuplicates([0n, (1n << 0n) | (1n << 11n) | (1n << 22n) | (1n << 33n) | (1n << 44n)]);
  check('M49 5 bits spread across 5 blocks still groups (shared 6th block)', spread.length === 1 && spread[0].length === 2);
  const spread6 = photos.groupNearDuplicates([0n, (1n << 0n) | (1n << 11n) | (1n << 22n) | (1n << 33n) | (1n << 44n) | (1n << 54n)]);
  check('M49 6 differing bits (one per block) do NOT group', spread6.length === 0);
  // Walk cap honesty: 30 images, cap 5.
  const root = tmpdir('photos');
  for (let d = 0; d < 3; d++) {
    fs.mkdirSync(path.join(root, 'sub' + d), { recursive: true });
    for (let f = 0; f < 10; f++) fs.writeFileSync(path.join(root, 'sub' + d, `img${f}.jpg`), 'x');
  }
  const walked = photos.walkImages(root, 5);
  check('M49 walkImages honours the cap (5 files)', walked.files.length === 5);
  check('M49 walkImages says truncated when folders were still unwalked', walked.truncated === true);
  const walkedAll = photos.walkImages(root, 1000);
  check('M49 walkImages is not truncated when the tree fits', walkedAll.files.length === 30 && walkedAll.truncated === false);
  // Flat directory: the cap hits mid-listing with an empty stack — the
  // old truncated test (stack.length > 0) lied here and said false.
  const flat = tmpdir('photos-flat');
  for (let f = 0; f < 30; f++) fs.writeFileSync(path.join(flat, `img${f}.jpg`), 'x');
  const walkedFlat = photos.walkImages(flat, 5);
  check('M49 walkImages still says truncated when the cap hits mid-directory', walkedFlat.files.length === 5 && walkedFlat.truncated === true);
  const found = photos.findDuplicates(root);
  check('M49 findDuplicates returns a capped flag', 'capped' in found && found.scanned === 30 && found.capped === false);
  check('M49 findDuplicates on a small tree is not capped', found.capped === false);
  check('M49 renderer shows the cap note', srcOf('src/renderer/app.js').includes('Stopped at the 5,000-file safety cap'));
}

// --- M50: Wi-Fi signal shows its real unit ----------------------------
console.log('M50 wifi.js signal');
{
  const wifi = require(path.join(LIB, 'wifi.js'));
  check('M50 -67 reads as -67 dBm, not -67%', wifi.formatSignalLevel(-67) === '-67 dBm');
  check('M50 82 still reads as 82%', wifi.formatSignalLevel(82) === '82%');
  check('M50 0 reads as 0%', wifi.formatSignalLevel(0) === '0%');
  check('M50 null reads as unknown', wifi.formatSignalLevel(null) === 'unknown');
  check('M50 recommendation uses formatSignalLevel', srcOf('src/lib/wifi.js').includes('formatSignalLevel(current.signalLevel)'));
  check('M50 LAN screen uses fmtSignal', srcOf('src/renderer/app.js').includes('fmtSignal(wifi.signalLevel)'));
  check('M50 no bare signalLevel + "%" left in wifi.js', !/signalLevel \+ '%'/ .test(srcOf('src/lib/wifi.js')) && !srcOf('src/lib/wifi.js').includes("signalLevel + '%'"));
  const sample = [
    'SSID 1 : HomeNet',
    '    BSSID 1 : aa:bb:cc:dd:ee:ff',
    '         Signal : 82%',
    '         Channel : 6',
  ].join('\n');
  const nets = wifi.parseNetsh(sample);
  check('M50 netsh parsing still works', nets.length === 1 && nets[0].bssids[0].signal === 82 && nets[0].bssids[0].channel === 6);
}

// --- M51: widget snapshot has timeouts + the real key -------------------
console.log('M51 widget.js snapshot');
{
  const src = srcOf('src/lib/widget.js');
  check('M51 no sequential awaits left in snapshot', !/let sys = null;\s*\n\s*try \{ sys = await/.test(src));
  check('M51 sources run together with a 5 s cap', src.includes('Promise.all') && src.includes('withTimeout(') && src.includes(', 5000)'));
  check('M51 the dead ransomwareGuard key is gone', !src.includes('ransomwareGuard'));
  check('M51 folderGuard is read from the real key', src.includes('store.data.settings.folderGuard'));
  const widget = require(path.join(LIB, 'widget.js'));
  const telemetry = require(path.join(LIB, 'telemetry.js'));
  const mempressure = require(path.join(LIB, 'mempressure.js'));
  // Perf sprint 2026-12-02: snapshot() no longer calls getSystem() or
  // mempressure.sample() — neither returned what it read (getSystem has
  // no cpuLoad/mem fields; mempressure has no sample(), so the old
  // snapshot always rejected). Live numbers now come from getOverview()
  // and mempressure.snapshot(); network is upBps/downBps; batteryPct
  // only when hasBattery is true. Stub the real sources.
  const origOv = telemetry.getOverview, origBat = telemetry.getBattery, origNet = telemetry.getNetwork, origMp = mempressure.snapshot;
  telemetry.getOverview = async () => ({ cpuLoad: 12, memUsed: 55, memTotal: 100 });
  telemetry.getBattery = async () => ({ hasBattery: true, percent: 80, isCharging: false });
  telemetry.getNetwork = async () => ({ upBps: 1000, downBps: 2000 });
  mempressure.snapshot = async () => ({ hardFaultsPerSec: 3 });
  const fakeStore = { data: { settings: { behavioralShield: true, folderGuard: true } } };
  const snap = await widget.snapshot(fakeStore);
  check('M51 snapshot returns all four sources at once', snap.cpu === 12 && snap.memUsedPct === 55 && snap.batteryPct === 80 && snap.netUp === 1000 && snap.hardFaultsPerSec === 3);
  check('M51 folderGuard true reads true from the real key', snap.shield.folderGuard === true);
  const fakeStore2 = { data: { settings: { behavioralShield: false, folderGuard: false, ransomwareGuard: true } } };
  const snap2 = await widget.snapshot(fakeStore2);
  check('M51 a stale ransomwareGuard:true no longer fakes folderGuard on', snap2.shield.folderGuard === false);
  // A hung source must not stall the snapshot: never-resolving getOverview.
  telemetry.getOverview = () => new Promise(() => {});
  const t0 = Date.now();
  const snap3 = await widget.snapshot(fakeStore);
  check('M51 a hung source times out (~5 s) instead of stalling', snap3.cpu === null && Date.now() - t0 >= 4500 && Date.now() - t0 < 8000);
  telemetry.getOverview = origOv; telemetry.getBattery = origBat; telemetry.getNetwork = origNet; mempressure.snapshot = origMp;
}

// --- M52: winget table parsed by column position -----------------------
console.log('M52 winget.js');
{
  const winget = require(path.join(LIB, 'winget.js'));
  const pad = (s, n) => String(s).padEnd(n, ' ');
  const header = pad('Name', 41) + pad('Id', 38) + pad('Version', 13) + pad('Available', 13) + 'Source';
  const sep = '-'.repeat(40) + ' ' + '-'.repeat(37) + ' ' + '-'.repeat(12) + ' ' + '-'.repeat(12) + ' ------';
  const row1 = pad('My  Cool  App', 41) + pad('My.CoolApp', 38) + pad('1.0.0', 13) + pad('2.0.0', 13) + 'winget';
  const row2 = pad('7-Zip', 41) + pad('7zip.7zip', 38) + pad('22.0', 13) + pad('23.0', 13) + 'winget';
  const out = [header, sep, row1, row2, '', '2 upgrades available.'].join('\n');
  const parsed = winget.parseUpgradeTable(out);
  check('M52 table parses', parsed.ok === true && parsed.items.length === 2);
  check('M52 a name with double spaces stays in its own column', parsed.items[0].name === 'My  Cool  App');
  check('M52 the double-spaced name does NOT shift the id', parsed.items[0].id === 'My.CoolApp');
  check('M52 versions land in the right columns', parsed.items[0].version === '1.0.0' && parsed.items[0].available === '2.0.0' && parsed.items[0].source === 'winget');
  check('M52 a plain row still parses', parsed.items[1].id === '7zip.7zip' && parsed.items[1].version === '22.0');
  const nonEnglish = winget.parseUpgradeTable(['Nom  Id  Version  Disponible  Source', '---', 'Appli  x.y  1.0  2.0  winget'].join('\n'));
  check('M52 non-English output is an honest failure, not an empty list', nonEnglish.ok === false && /non-English/i.test(nonEnglish.reason || ''));
  const allBad = winget.parseUpgradeTable([header, sep, pad('Weird App', 41) + pad('not an id!!', 38) + pad('1.0', 13) + pad('2.0', 13) + 'winget'].join('\n'));
  check('M52 rows that cannot be read are reported, not silently dropped', allBad.ok === false && /could be read/i.test(allBad.reason || ''));
  check('M52 a header with a missing column is reported honestly', (() => {
    const badHeader = pad('Name', 41) + pad('Id', 38) + pad('Version', 13) + 'Source';
    const r = winget.parseUpgradeTable([badHeader, sep].join('\n'));
    return r.ok === false && /columns? was missing/i.test(r.reason || '');
  })());
  check('M52 a valid winget id passes the shape check', winget.WINGET_ID_RE.test('Microsoft.VisualStudioCode') && winget.WINGET_ID_RE.test('7zip.7zip'));
  check('M52 an id with spaces or bangs fails the shape check', !winget.WINGET_ID_RE.test('bad id!') && !winget.WINGET_ID_RE.test(''));
  check('M52 upgrade() validates the id shape in source', srcOf('src/lib/winget.js').includes('WINGET_ID_RE.test(id)'));
  const r = await winget.upgradeList();
  check('M52 upgradeList is honestly unavailable off Windows', r.available === false && /Windows/.test(r.reason || ''));
}

// --- M53: prefetch reads 0x88 bytes, no mtime fallback -----------------
console.log('M53 usage.js prefetch');
{
  const src = srcOf('src/lib/usage.js');
  check('M53 no full-file readFileSync left in prefetch', !/const buf = fs\.readFileSync\(full\)/.test(src));
  check('M53 prefetch reads only the first 0x88 bytes', src.includes('Buffer.alloc(0x88)') && src.includes('fs.readSync(fd, buf, 0, 0x88, 0)'));
  check('M53 the modified-date fallback is gone', !src.includes('fs.statSync(full).mtime'));
  const usage = require(path.join(LIB, 'usage.js'));
  const r = usage.prefetch();
  check('M53 prefetch is honestly unavailable off Windows', r.available === false && /Windows/.test(r.reason || ''));
}

// --- M54: listening ports include UDP -----------------------------------
console.log('M54 ports.js listeningPorts');
{
  const src = srcOf('src/lib/ports.js');
  check('M54 Linux uses -tulnp (TCP + UDP)', src.includes("['-tulnp']"));
  check('M54 UDP lines are parsed (UNCONN)', src.includes("proto === 'UDP'") && src.includes('/UNCONN/i'));
  check('M54 Windows UDP lines are parsed', src.includes('/UDP\\s+'));
  check('M54 dedup key includes the protocol', src.includes("p.protocol + ':' + p.port"));
  check('M54 header no longer claims TCP-only', !src.includes('ss -tlnp'));
  check('M54 renderer shows the protocol', srcOf('src/renderer/app.js').includes('${esc(p.protocol || \'TCP\')} port ${p.port}'));
  const ports = require(path.join(LIB, 'ports.js'));
  // Live check: bind one TCP + one UDP socket, both must be listed.
  const tcp = net.createServer();
  await new Promise((res) => tcp.listen(0, '127.0.0.1', res));
  const tcpPort = tcp.address().port;
  const udp = dgram.createSocket('udp4');
  await new Promise((res) => udp.bind(0, '127.0.0.1', res));
  const udpPort = udp.address().port;
  const res = await ports.listeningPorts();
  check('M54 listeningPorts works live on this machine', res.available === true && Array.isArray(res.ports));
  const foundTcp = res.ports.find((p) => p.port === tcpPort && p.protocol === 'TCP');
  const foundUdp = res.ports.find((p) => p.port === udpPort && p.protocol === 'UDP');
  check(`M54 the live TCP socket (port ${tcpPort}) is listed as TCP`, !!foundTcp);
  check(`M54 the live UDP socket (port ${udpPort}) is listed as UDP`, !!foundUdp);
  tcp.close();
  udp.close();
}

// --- M55: Recall delete message -----------------------------------------
console.log('M55 recall.js deleteStore');
{
  const src = srcOf('src/lib/recall.js');
  check('M55 the old "only if switched back on" line is gone', !src.includes('will only appear if Recall is switched back on'));
  check('M55 the new wording says snapshots can reappear unless Recall is switched off', src.includes('does not switch Recall off') && src.includes('Switch Recall off'));
  const recall = require(path.join(LIB, 'recall.js'));
  const r = recall.deleteStore();
  check('M55 deleteStore is honestly unavailable off Windows', r.ok === false && /Windows/.test(r.error || ''));
}

// --- M56: impact-by-period is action counts, renamed --------------------
console.log('M56 store.js actionCountsByPeriod');
{
  const src = srcOf('src/lib/store.js');
  check('M56 impactByPeriod is gone', !src.includes('impactByPeriod'));
  check('M56 actionCountsByPeriod exists with an honest comment', src.includes('actionCountsByPeriod()') && src.includes('COUNTS of action events'));
  const { Store } = require(path.join(LIB, 'store.js'));
  const now = Date.now();
  const fake = { data: {
    events: [
      { kind: 'action', ts: new Date(now - 2 * 86400000).toISOString() },
      { kind: 'action', ts: new Date(now - 10 * 86400000).toISOString() },
      { kind: 'action', ts: new Date(now - 100 * 86400000).toISOString() },
      { kind: 'threat', ts: new Date(now - 2 * 86400000).toISOString() },
    ],
    impact: { actionsTaken: 9 },
  } };
  const counts = Store.prototype.actionCountsByPeriod.call(fake);
  check('M56 week counts only action events in the last 7 days', counts.week === 1);
  check('M56 month counts action events in the last 30 days', counts.month === 2);
  check('M56 year counts action events in the last 365 days', counts.year === 3);
  check('M56 lifetime is the actionsTaken counter', counts.lifetime === 9);
  check('M56 main.js returns actionsByPeriod', srcOf('src/main.js').includes('actionsByPeriod: store.actionCountsByPeriod()'));
  check('M56 renderer reads actionsByPeriod', srcOf('src/renderer/app.js').includes('res.actionsByPeriod['));
  check('M56 no byPeriod / impactByPeriod references left in src', !/byPeriod|impactByPeriod/.test(srcOf('src/main.js')) && !/byPeriod|impactByPeriod/.test(srcOf('src/renderer/app.js')));
}

// --- M57: USB blocking reads the value back -----------------------------
console.log('M57 usb.js setStorageBlocked');
{
  const src = srcOf('src/lib/usb.js');
  check('M57 setStorageBlocked reads the value back', src.includes('const back = await storageBlocked()'));
  check('M57 a read-back mismatch is reported, not claimed as success', src.includes('did not stick'));
  check('M57 an unreadable read-back is reported honestly', src.includes('could not be read back'));
  const usb = require(path.join(LIB, 'usb.js'));
  const r = await usb.setStorageBlocked(true);
  check('M57 setStorageBlocked is honestly unavailable off Windows', r.ok === false && /Windows/.test(r.error || ''));
}

// --- M58: context-menu list is one recursive query per scope -----------
console.log('M58 contextmenu.js list');
{
  const src = srcOf('src/lib/contextmenu.js');
  check('M58 list() uses one recursive query per scope', src.includes("['query', s.key, '/s']"));
  check('M58 no per-handler query left in list()', !src.includes("['query', keyPath, '/ve']"));
  check('M58 the parse is extracted and exported for tests', src.includes('parseContextMenuQuery'));
  const ctx = require(path.join(LIB, 'contextmenu.js'));
  const scope = { scope: 'All files', key: 'HKCR\\*\\shellex\\ContextMenuHandlers' };
  const fake = [
    'HKEY_CLASSES_ROOT\\*\\shellex\\ContextMenuHandlers',
    '',
    'HKEY_CLASSES_ROOT\\*\\shellex\\ContextMenuHandlers\\{596ab062-b4d2-4215-9f74-e9109b0a8153}',
    '    (Default)    REG_SZ    {596ab062-b4d2-4215-9f74-e9109b0a8153}',
    '',
    'HKEY_CLASSES_ROOT\\*\\shellex\\ContextMenuHandlers\\7-Zip',
    '    (Default)    REG_SZ    {23170F69-40C1-278A-1000-000100020000}',
    '',
    'HKEY_CLASSES_ROOT\\*\\shellex\\ContextMenuHandlers\\NoDefaultHandler',
    '',
  ].join('\n');
  const items = ctx.parseContextMenuQuery(fake, scope);
  check('M58 the recursive parse finds all three handlers', items.length === 3);
  check('M58 the scope key itself is NOT listed as a handler', !items.some((i) => i.name === 'ContextMenuHandlers'));
  check('M58 CLSIDs come from the same output (no second query)', items.find((i) => i.name === '7-Zip').clsid === '{23170F69-40C1-278A-1000-000100020000}');
  check('M58 the Windows-own handler is flagged', items.find((i) => i.name === '{596ab062-b4d2-4215-9f74-e9109b0a8153}').windowsOwn === true);
  check('M58 a handler with no default value still lists (empty CLSID)', items.find((i) => i.name === 'NoDefaultHandler').clsid === '');
  check('M58-NEW isInScope accepts the full root form reg prints', ctx.isInScope('HKEY_CLASSES_ROOT\\*\\shellex\\ContextMenuHandlers\\7-Zip') === true);
  check('M58-NEW isInScope still accepts the short HKCR form', ctx.isInScope('HKCR\\*\\shellex\\ContextMenuHandlers\\7-Zip') === true);
  check('M58-NEW isInScope still refuses a key outside the scopes', ctx.isInScope('HKEY_CLASSES_ROOT\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Evil') === false);
  const r = await ctx.list();
  check('M58 list() is honestly unavailable off Windows', r.available === false && /Windows/.test(r.reason || ''));
}

// --- M59: BamCoach buttons escape the JSON ------------------------------
console.log('M59 renderer coach buttons');
{
  const src = srcOf('src/renderer/app.js');
  check('M59 the coach action button escapes its JSON', src.includes("data-action='${esc(JSON.stringify(r.action))}'"));
  check('M59 no raw JSON-in-single-quotes button left', !src.includes("data-action='${JSON.stringify(r.action)}'"));
  // The dataset round-trips: esc() turns ' into &#39;, the parser
  // decodes it back before JSON.parse sees it.
  check('M59 esc() escapes a single quote', src.includes("\"'\": '&#39;'"));
}

// --- M60: battery capacity in real mWh ----------------------------------
console.log('M60 renderer battery capacity');
{
  const src = srcOf('src/renderer/app.js');
  check('M60 the ×1,000,000 + fmtBytes + "mWh" line is gone', !src.includes('fmtBytes(info.maxCapacity * 1000 * 1000)'));
  check('M60 capacities use fmtMwh', src.includes('fmtMwh(info.maxCapacity)') && src.includes('fmtMwh(info.designedCapacity)'));
  check('M60 fmtMwh formats raw mWh with thousand separators', src.includes("Number(v).toLocaleString('en-US') + ' mWh'"));
}

// --- M62: scan progress reaches the screen ------------------------------
console.log('M62 renderer progress subscriptions');
{
  const src = srcOf('src/renderer/app.js');
  check('M62 renderer subscribes to filescan progress', src.includes('window.bam.onFilescanProgress'));
  check('M62 filescan progress renders into #filescan-results', src.includes("$('#filescan-results')") && src.includes('Scanning… ${p.scanned || 0} files so far.'));
  check('M62 renderer subscribes to LAN progress', src.includes('window.bam.onLanProgress'));
  check('M62 LAN progress renders into #lan-results', src.includes("$('#lan-results')") && src.includes('Sweeping… ${p.done || 0} of'));
  check('M62 preload still exposes both subscriptions', srcOf('src/preload.js').includes('onFilescanProgress') && srcOf('src/preload.js').includes('onLanProgress'));
}

// --- M63: power-mode confirm + temp-restore toast -----------------------
console.log('M63 power-mode confirm / temp-restore toast');
{
  const appSrc = srcOf('src/renderer/app.js');
  check('M63 the mode confirm has an else branch that reports failure', appSrc.includes("toast('Power mode did not change'"));
  check('M63 the temp-restore toast handles a restore that did not happen', appSrc.includes('t.restored === false') && appSrc.includes('could not be restored automatically'));
  const mainSrc = srcOf('src/main.js');
  check('M63 main sends a restored flag with the temp-restored event', mainSrc.includes('restoredTo: t.previous, restored'));
  check('M63 main only claims a restore when the row exists', mainSrc.includes('const restored = !!(row && row.path)'));
}

// --- M64: narrow windows collapse ---------------------------------------
console.log('M64 styles.css narrow layout');
{
  const css = srcOf('src/renderer/styles.css');
  check('M64 a ≤850px media query collapses the two-column grids', css.includes('@media (max-width: 850px)') && css.includes('.grid.c2, .grid.c3, .grid.c4, .grid.dash-top { grid-template-columns: 1fr; }'));
  check('M64 the dashboard top grid has a class that collapses', css.includes('.grid.dash-top { grid-template-columns: 1.15fr 1fr; }'));
  check('M64 flex rows wrap instead of overflowing', css.includes('.row-flex { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }'));
  check('M64 flex children can shrink (min-width: 0)', css.includes('.row-flex .grow { flex: 1; min-width: 0; }'));
  const html = srcOf('src/renderer/index.html');
  check('M64 the dashboard uses the collapsing class, not an inline grid', html.includes('class="grid dash-top"'));
  check('M64 no inline 1.15fr grid left', !html.includes('grid-template-columns: 1.15fr 1fr'));
}

// --- M65: Restart PC is honest off Windows ------------------------------
console.log('M65 main.js restart-pc');
{
  const src = srcOf('src/main.js');
  check('M65 the restart handler refuses off Windows with a plain error', src.includes("Restarting from BamBoost is a Windows feature"));
  check('M65 the Time Machine event is only recorded on Windows', (() => {
    const i = src.indexOf("if (process.platform !== 'win32') {\n        return { ok: false, error: 'Restarting from BamBoost");
    const j = src.indexOf("store.addEvent('system', 'PC restarted from BamCoach'");
    return i >= 0 && j > i;
  })());
  check('M65 the old unconditional ok:true is gone from that branch', !/if \(choice\.response === 0\) \{\s*\n\s*store\.addEvent\('system', 'PC restarted/.test(src));
}

// --- Summary ------------------------------------------------------------
console.log(`\n${pass} passed, ${fail} failed.`);
if (fail) { console.log('Failures:', failures.join(', ')); process.exit(1); }
