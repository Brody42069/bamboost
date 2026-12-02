#!/usr/bin/env node
'use strict';
/**
 * verify-minor-1-15.mjs — targeted re-verification for Minor-tier items M1–M15.
 *
 * Fresh checks against real-shaped input (temp dirs, fake HOME, stubbed
 * https/powershell, faked clock). Windows-only live paths (M6 CIM query,
 * M13 mmc spawn) are verified structurally + on their honest non-Windows
 * branch — the live Windows proof still needs Brody's PC.
 *
 * Exit 0 = all checks pass. Any FAIL exits 1.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { EventEmitter } from 'node:events';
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

// Fake HOME for canary/recovery (os.homedir() reads $HOME on POSIX).
const FAKE_HOME = tmpdir('home');
for (const d of ['Documents', 'Pictures', 'Desktop']) fs.mkdirSync(path.join(FAKE_HOME, d), { recursive: true });
process.env.HOME = FAKE_HOME;

// --- M1: scam check flags honest links --------------------------------
console.log('M1 scamcheck');
{
  const scam = require(path.join(LIB, 'scamcheck.js'));
  const hasDisguise = (r) => (r.signs || []).some((s) => s.includes('display text is a disguise'));
  const honest = scam.checkText('[PayPal](https://paypal.com/)');
  check('M1 plain-text label "PayPal" is not flagged as a disguise', !hasDisguise(honest));
  const mismatch = scam.checkText('[paypal.com](https://evil.example.com/)');
  check('M1 real domain-label mismatch still flagged', hasDisguise(mismatch));
  const honestEvil = scam.checkText('[PayPal](https://evil.example.com/)');
  check('M1 plain-text label to a different site is not a disguise flag', !hasDisguise(honestEvil));
  const wwwMismatch = scam.checkText('[www.paypal.com](https://evil.example.com/)');
  check('M1 www-label mismatch still flagged', hasDisguise(wwwMismatch));
}

// --- M3: breach-email removal + lastCheck stamping --------------------
console.log('M3 breachmail');
{
  const bm = require(path.join(LIB, 'breachmail.js'));
  const store = { data: { breachMail: { apiKey: 'x', emails: [{ email: 'user@example.com', breaches: [] }] } }, save() {}, addEvent() {} };
  const rm = bm.removeEmail(store, '  USER@Example.COM ');
  check('M3 differently-cased removal matches and reports removed=1', rm.ok === true && rm.removed === 1 && store.data.breachMail.emails.length === 0,
    `removed=${rm.removed}`);
  const store2 = { data: { breachMail: { apiKey: 'x', emails: [{ email: 'not-an-email', breaches: [] }] } }, save() {}, addEvent() {} };
  const all = await bm.checkAll(store2);
  check('M3 all-failed check does not stamp lastCheck', store2.data.breachMail.lastCheck === undefined,
    `lastCheck=${store2.data.breachMail.lastCheck}`);
  check('M3 all-failed check still reports the error', all.newFindings.length === 1 && !!all.newFindings[0].error);
}

// --- M4 + M15: filescan progress count + delete guard -----------------
console.log('M4/M15 filescan');
{
  const filescan = require(path.join(LIB, 'filescan.js'));
  const dir = tmpdir('scan');
  for (let i = 0; i < 25; i++) fs.writeFileSync(path.join(dir, `f${i}.txt`), 'x'.repeat(i + 1));
  fs.writeFileSync(path.join(dir, 'big.bin'), '');
  fs.truncateSync(path.join(dir, 'big.bin'), 150 * 1024 * 1024); // sparse 150 MB file
  const realNow = Date.now;
  let tick = 0;
  Date.now = () => 1700000000000 + (tick += 600); // force a progress report per file
  const events = [];
  let res;
  try { res = await filescan.scan(dir, (p) => events.push(p.scanned)); }
  finally { Date.now = realNow; }
  check('M4 progress reports the walk count, not the big-file count',
    events.length === 26 && events[0] === 1 && events[25] === 26,
    `events=${events.length} first=${events[0]} last=${events[events.length - 1]}`);
  check('M4 final scanned count is the walk count', res.scanned === 26 && res.bigFiles.length === 1,
    `scanned=${res.scanned} bigFiles=${res.bigFiles.length}`);
  const victim = path.join(dir, 'victim.txt');
  fs.writeFileSync(victim, 'delete me');
  const noFlag = filescan.deleteFiles([victim]);
  check('M15 delete without { confirmed: true } is refused and file survives',
    noFlag.deleted === 0 && noFlag.errors.length === 1 && fs.existsSync(victim));
  const withFlag = filescan.deleteFiles([victim], { confirmed: true });
  check('M15 delete with { confirmed: true } deletes', withFlag.deleted === 1 && !fs.existsSync(victim));
  check('M15 main.js passes { confirmed: true } after its dialog',
    srcOf('src/main.js').includes("filescan.deleteFiles(paths, { confirmed: true })"));
}

// --- M5: Threat Digest under-count ------------------------------------
console.log('M5 threatdigest');
{
  const td = require(path.join(LIB, 'threatdigest.js'));
  const incidents = Array.from({ length: 200 }, (_, i) => ({ ts: `2026-11-2${i % 9}T00:00:0${i % 10}.000Z` }));
  const d = td.digest({ data: { shieldIncidents: incidents, canaryTrips: [] } });
  check('M5 200 incidents count as 200, not 20', d.myActivity.incidents === 200,
    `incidents=${d.myActivity.incidents}`);
  check('M5 verdict names the full count', d.verdict.includes('200 shield incident(s)'));
}

// --- M6: System Restore status (structural + honest non-Windows) ------
console.log('M6 rollback');
{
  const rb = require(path.join(LIB, 'rollback.js'));
  const src = srcOf('src/lib/rollback.js');
  check('M6 RPSessionInterval query is gone', !src.includes('SystemRestoreConfig'));
  check('M6 reads the real per-drive SystemRestore CIM class', src.includes('ClassName SystemRestore') && src.includes('Disabled'));
  check('M6 returns drives + enabled', src.includes('drives') && src.includes('enabled'));
  const st = await rb.restoreStatus();
  check('M6 non-Windows returns honestly unavailable', st.available === false && /Windows/.test(st.reason || ''));
}

// --- M7: VirusTotal engine count + response size cap ------------------
console.log('M7 cloudrep');
{
  // Stub https.get before requiring cloudrep (it requires https at top).
  const origGet = https.get;
  function fakeGet(body, statusCode) {
    return function (url, options, cb) {
      if (typeof options === 'function') { cb = options; options = {}; }
      const req = new EventEmitter();
      req.destroy = () => {};
      const res = new EventEmitter();
      res.statusCode = statusCode || 200;
      res.resume = () => {};
      queueMicrotask(() => {
        cb(res);
        if (body !== null) res.emit('data', body);
        res.emit('end');
      });
      return req;
    };
  }
  const vtBody = JSON.stringify({ data: { attributes: { last_analysis_stats: {
    harmless: 5, malicious: 2, suspicious: 1, undetected: 60,
    timeout: 3, 'confirmed-timeout': 1, failure: 0, 'type-unsupported': 0 } } } });
  https.get = fakeGet(vtBody, 200);
  const cloudrep = require(path.join(LIB, 'cloudrep.js'));
  const r = await cloudrep.checkHash('a'.repeat(64), { provider: 'virustotal', apiKey: 'x' });
  check('M7 engine total includes timeout categories (2 of 72, not 68)',
    r.ok === true && r.detail === '2 of 72 engines flagged this file.', `detail=${r.detail}`);
  https.get = fakeGet('x'.repeat(6 * 1024 * 1024), 200); // 6 MB reply
  const big = await cloudrep.checkHash('a'.repeat(64), { provider: 'virustotal', apiKey: 'x' });
  check('M7 oversize reply is refused, not swallowed', big.ok === false && /too large/i.test(big.error || ''),
    `error=${big.error}`);
  https.get = origGet;
}

// --- M8: extension browser mix-up (BragJack) --------------------------
console.log('M8 agentguard');
{
  const ag = require(path.join(LIB, 'agentguard.js'));
  const noBrowser = { extensions: [
    { name: 'ChatGPT for Chrome', browser: undefined, permissions: [] },
    { name: 'Traffic Sniffer', browser: undefined, permissions: ['webRequest', '<all_urls>'] },
  ] };
  const r1 = await ag.inventory(noBrowser);
  check('M8 two browser-less records are NOT flagged as the same browser', r1.bragjack === null);
  const chrome = { extensions: [
    { name: 'ChatGPT for Chrome', browser: 'Chrome', permissions: [] },
    { name: 'Traffic Sniffer', browser: 'Chrome', permissions: ['webRequest', '<all_urls>'] },
  ] };
  const r2 = await ag.inventory(chrome);
  check('M8 same-browser pair still flags BragJack', !!r2.bragjack && r2.bragjack.browser === 'Chrome');
}

// --- M9: canary content checks -----------------------------------------
console.log('M9 canary');
{
  const canary = require(path.join(LIB, 'canary.js'));
  const name = canary.CANARY_NAME;
  const p1 = canary.plant();
  check('M9 plant() plants 3 canaries', p1.planted.length === 3 && p1.failed.length === 0,
    `planted=${p1.planted.length}`);
  const s1 = canary.status();
  check('M9 fresh canaries are intact, allPlanted true',
    s1.allPlanted === true && s1.canaries.every((c) => c.intact === true && c.tampered === false));
  // Tamper one.
  const docsCanary = path.join(FAKE_HOME, 'Documents', name);
  fs.writeFileSync(docsCanary, 'TOTALLY NOT A CANARY');
  const s2 = canary.status();
  const docsState = s2.canaries.find((c) => c.dir.endsWith('Documents'));
  check('M9 tampered canary reads tampered, not healthy',
    docsState.tampered === true && docsState.intact === false && s2.allPlanted === false);
  const p2 = canary.plant();
  check('M9 re-plant does not claim the tampered file as planted',
    p2.planted.length === 2 && p2.failed.length === 1 && /not a BamBoost canary/i.test(p2.failed[0].error));
  const d1 = canary.disarm();
  check('M9 disarm removes only real canaries and leaves the foreign file',
    d1.removed.length === 2 && d1.failed.length === 1 && fs.existsSync(docsCanary)
    && fs.readFileSync(docsCanary, 'utf8') === 'TOTALLY NOT A CANARY');
  // Foreign file with the canary name is never overwritten.
  const deskCanary = path.join(FAKE_HOME, 'Desktop', name);
  fs.writeFileSync(deskCanary, 'someone else put this here');
  const p3 = canary.plant();
  check('M9 plant() refuses to overwrite a foreign file of the same name',
    fs.readFileSync(deskCanary, 'utf8') === 'someone else put this here'
    && p3.failed.some((f) => f.file === deskCanary));
  // Live watcher consumes the tampered flag (structural: main.js is the
  // Electron entry and cannot be required headlessly — the trip logic is
  // verified by inspection of the polling loop, not by execution).
  const mainSrc = srcOf('src/main.js');
  check('M9 live watcher trips once on a tampered canary (structural)',
    mainSrc.includes('if (c.tampered)') && mainSrc.includes('canaryTamperedTripped')
    && mainSrc.includes("touchedFiles: [{ file: path.basename(c.file), event: 'change' }]"));
}

// --- M10: signature-download hang --------------------------------------
console.log('M10 engine updateSignatures');
{
  const origGet = https.get;
  function fakeGetHang() {
    return function (url, options, cb) {
      if (typeof options === 'function') { cb = options; options = {}; }
      const req = new EventEmitter();
      req.destroy = () => {};
      const res = new EventEmitter();
      res.statusCode = 200;
      res.resume = () => {};
      queueMicrotask(() => {
        cb(res);
        res.emit('data', 'x'.repeat(6 * 1024 * 1024)); // over 5 MB, then never 'end'
      });
      return req;
    };
  }
  https.get = fakeGetHang();
  const engine = require(path.join(LIB, 'engine.js'));
  const hang = await Promise.race([
    engine.updateSignatures('https://example.invalid/feed.json').then((v) => ({ settled: true, v })),
    new Promise((r) => setTimeout(() => r({ settled: false }), 3000)),
  ]);
  check('M10 oversize signature download resolves (no hang) with an error',
    hang.settled === true && hang.v.ok === false && /too large/i.test(hang.v.error || ''),
    hang.settled ? `error=${hang.v.error}` : 'PROMISE NEVER SETTLED');
  function fakeGetOk(body) {
    return function (url, options, cb) {
      if (typeof options === 'function') { cb = options; options = {}; }
      const req = new EventEmitter();
      req.destroy = () => {};
      const res = new EventEmitter();
      res.statusCode = 200;
      res.resume = () => {};
      queueMicrotask(() => { cb(res); res.emit('data', body); res.emit('end'); });
      return req;
    };
  }
  https.get = fakeGetOk(JSON.stringify({ hashes: [{ sha256: 'A'.repeat(64) }], date: '2026-11-26' }));
  const okRes = await engine.updateSignatures('https://example.invalid/feed.json');
  check('M10 normal feed still works and hashes are lowercased on ingest',
    okRes.ok === true && okRes.count === 1 && okRes.hashes[0].sha256 === 'a'.repeat(64));
  https.get = origGet;
}

// --- M11: behaviour-check holes ----------------------------------------
console.log('M11 behavioral');
{
  const beh = require(path.join(LIB, 'behavioral.js'));
  // Fake powershell on PATH that records its args and prints '[]'.
  const binDir = tmpdir('bin');
  const logFile = path.join(binDir, 'ps-args.log');
  fs.writeFileSync(path.join(binDir, 'powershell'),
    `#!/bin/sh\necho "$@" >> ${JSON.stringify(logFile)}\nprintf '[]'\n`);
  fs.chmodSync(path.join(binDir, 'powershell'), 0o755);
  const origPath = process.env.PATH;
  process.env.PATH = binDir + path.delimiter + origPath;
  const origPlatform = process.platform;
  let platformFaked = false;
  try { Object.defineProperty(process, 'platform', { value: 'win32' }); platformFaked = process.platform === 'win32'; } catch (e) { /* cannot fake */ }
  if (platformFaked) {
    // commandLinesFor is internal — drive it through scanLolBins, whose
    // candidates carry the pids (including a hostile string pid).
    const lolMixed = await beh.scanLolBins([
      { pid: 123, name: 'powershell.exe', ppid: 9999 },
      { pid: '1; rm -rf /', name: 'cmd.exe', ppid: 9999 },
    ]);
    const args = fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8') : '';
    check('M11 only integer pids reach the WMI query',
      /ProcessId IN \(123\)/.test(args) && !/rm -rf/.test(args),
      `query args: ${args.trim().slice(0, 160)}`);
    check('M11 LOLBin with unknown parent is flagged as unusual, not skipped',
      lolMixed.available === true && lolMixed.evidence.length === 2
      && lolMixed.evidence.every((e) => e.parent === null && /unknown parent/i.test(e.detail)),
      `evidence=${JSON.stringify(lolMixed.evidence).slice(0, 200)}`);
    const lolNormal = await beh.scanLolBins([
      { pid: 100, name: 'powershell.exe', ppid: 200 },
      { pid: 200, name: 'explorer.exe', ppid: 4 },
    ]);
    check('M11 LOLBin with a normal parent and no flags is still not reported',
      lolNormal.available === true && lolNormal.evidence.length === 0);
  } else {
    console.log('  SKIP M11 live checks — process.platform cannot be faked on this runtime (source assertions only)');
    const src = srcOf('src/lib/behavioral.js');
    check('M11 (source) pids filtered to integers', src.includes('Number.isInteger(p)'));
    check('M11 (source) unknown parent counts as unusual', src.includes('unknownParent'));
  }
  try { Object.defineProperty(process, 'platform', { value: origPlatform }); } catch (e) {}
  process.env.PATH = origPath;
}

// --- M12: OneDrive message (structural — live path is Windows-only) ----
console.log('M12 backup');
{
  const src = srcOf('src/lib/backup.js');
  check('M12 "files sync to the cloud" wording is gone', !src.includes('files sync to the cloud.'));
  check('M12 wording now says sync state is not visible', src.includes('cannot see whether they have actually synced'));
  const backup = require(path.join(LIB, 'backup.js'));
  const st = await backup.status();
  check('M12 live status never claims a sync it cannot see',
    st.folders.every((f) => !/sync to the cloud/i.test(f.evidence)));
}

// --- M13: Device Manager launch (honest non-Windows + spawn logic) -----
console.log('M13 undo devmgmt');
{
  const undo = require(path.join(LIB, 'undo.js'));
  const src = srcOf('src/lib/undo.js');
  check('M13 fire-and-forget launch is gone',
    !src.includes('return { ok: true, opened: true };'),
    'no synchronous unconditional success return remains in the devmgmt branch');
  check('M13 launch success is judged from the spawn event', src.includes("child.once('spawn'") && src.includes("child.once('error'"));
  const res = await undo.performUndo({ kind: 'driver', title: 'Driver changed: test', detail: '' }, {});
  check('M13 non-Windows reports Device Manager honestly unavailable',
    res.ok === false && /Windows/.test(res.error || ''), `error=${res.error}`);
}

// --- M14: Recycle Bin list on Linux (.trashinfo) -----------------------
console.log('M14 recovery');
{
  const rec = require(path.join(LIB, 'recovery.js'));
  const trashFiles = path.join(FAKE_HOME, '.local', 'share', 'Trash', 'files');
  const trashInfo = path.join(FAKE_HOME, '.local', 'share', 'Trash', 'info');
  fs.mkdirSync(trashFiles, { recursive: true });
  fs.mkdirSync(trashInfo, { recursive: true });
  const origPath = path.join(FAKE_HOME, 'Documents', 'report.txt');
  fs.writeFileSync(path.join(trashFiles, 'report.txt'), 'important report');
  fs.writeFileSync(path.join(trashInfo, 'report.txt.trashinfo'),
    '[Trash Info]\nPath=' + encodeURIComponent(origPath).replace(/%2F/g, '/') + '\nDeletionDate=2026-11-25T10:00:00\n');
  fs.writeFileSync(path.join(trashFiles, 'orphan.txt'), 'no metadata for me');
  const items = rec.list();
  check('M14 Linux Trash lists the trashed file with its real original path',
    items.length === 1 && items[0].originalPath === origPath,
    `items=${items.length} path=${items[0] && items[0].originalPath}`);
  check('M14 trashed file without .trashinfo is skipped, not guessed',
    items.every((i) => i.id !== 'orphan.txt'));
  // DeletionDate in .trashinfo has no timezone: it is local time. Compare
  // against the same local wall-clock time rendered to ISO, so the check
  // passes in any timezone (it failed under America/Vancouver, where
  // 10:00 local is 17:00Z, while the old literal expected 10:00Z).
  const expectedDeletedAt = new Date(2026, 10, 25, 10, 0, 0).toISOString();
  check('M14 deletion date parses from .trashinfo',
    items[0].deletedAt === expectedDeletedAt, `deletedAt=${items[0].deletedAt}`);
  const rst = rec.restore(items[0]);
  check('M14 restore moves the file back and clears the .trashinfo',
    rst.ok === true && rst.restoredTo === origPath && fs.existsSync(origPath)
    && !fs.existsSync(path.join(trashInfo, 'report.txt.trashinfo'))
    && !fs.existsSync(path.join(trashFiles, 'report.txt')));
}

// --- M2: Folder Guard rolling window -----------------------------------
console.log('M2 watcher FolderGuard');
{
  const { FolderGuard } = require(path.join(LIB, 'watcher.js'));
  const realNow = Date.now;
  let fakeNow = 1000000;
  Date.now = () => fakeNow;
  try {
    // Burst split across the old fixed window: 49 events spread over
    // 0–9 s, then 49 more at 10.5 s. Old code reset at the boundary and
    // never fired; the rolling window still sees ~95 in 10 s.
    const bursts = [];
    const g = new FolderGuard((b) => bursts.push(b));
    const dirA = path.join(FAKE_HOME, 'Documents');
    const dirB = path.join(FAKE_HOME, 'Pictures');
    for (let i = 0; i < 49; i++) { fakeNow = 1000000 + Math.floor((i * 9000) / 48); g._hit(dirA, 'change', `f${i}.txt`); }
    fakeNow = 1010500;
    for (let i = 0; i < 49; i++) g._hit(dirA, 'change', `g${i}.txt`);
    check('M2 burst split across the old window boundary fires',
      bursts.length === 1,
      `bursts=${bursts.length} — fired mid-second-batch at changes=${bursts[0] && bursts[0].changes}, i.e. counting events from both sides of the boundary (old fixed-window code fired 0 here)`);
    check('M2 burst file list is filtered to the guarded folder',
      bursts.length === 1 && bursts[0].touchedFiles.every((t) => t.dir === dirA));
    // Per-folder cooldown: a burst in Pictures 1 s later still fires.
    fakeNow = 1011500;
    for (let i = 0; i < 50; i++) g._hit(dirB, 'change', `h${i}.txt`);
    check('M2 a burst in a second folder is not silenced by the first folder cooldown',
      bursts.length === 2 && bursts[1].dir === dirB, `bursts=${bursts.length}`);
  } finally { Date.now = realNow; }
}

console.log(`\n${pass} passed, ${fail} failed${fail ? ' — ' + failures.join(', ') : ''}`);
process.exit(fail ? 1 : 0);
