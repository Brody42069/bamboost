#!/usr/bin/env node
'use strict';
/**
 * verify-minor-66-72-n.mjs — targeted re-verification for Minor-tier
 * round 3 (M66–M72 + the 19 open N-entries).
 *
 * Fresh checks against real-shaped input (temp dirs, fake HOME, real
 * child processes, stubbed fs writes, live _waitStable timing). The
 * live-Windows paths (M67's sandboxed window on Windows, M66's native
 * dialogs, N3's CIM kill, N7/N13's robocopy half, N14's WMI read) are
 * verified structurally + on their honest non-Windows branch — the
 * live Windows proof still needs Brody's PC.
 *
 * Exit 0 = all checks pass. Any FAIL exits 1.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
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
function eq(name, got, want) {
  check(name, got === want, `got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
}
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'bb-verify-r3-'));
process.on('exit', () => { try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch (e) { /* best effort */ } });

// Fake Electron in the require cache BEFORE any app module loads, so
// secrets.js / watcher.js get a safeStorage that can be made to fail.
// (Plain node has no Electron; the fake is only for these checks.)
const electronPath = require.resolve('electron');
const fakeSafeStorage = {
  isEncryptionAvailable: () => true,
  encryptString: () => { throw new Error('DPAPI down (test)'); },
  decryptString: (b) => Buffer.isBuffer(b) ? b.toString('utf8') : String(b),
};
require.cache[electronPath] = {
  id: electronPath, filename: electronPath, loaded: true,
  exports: {
    app: {}, BrowserWindow: function () {}, ipcMain: {}, dialog: {}, shell: {},
    Menu: {}, Tray: function () {}, Notification: function () {}, clipboard: {},
    globalShortcut: {}, nativeImage: {}, powerSaveBlocker: {},
    safeStorage: fakeSafeStorage,
  },
};

const mainSrc = fs.readFileSync(path.join(ROOT, 'src', 'main.js'), 'utf8');
const appSrc = fs.readFileSync(path.join(ROOT, 'src', 'renderer', 'app.js'), 'utf8');
const storeSrc = fs.readFileSync(path.join(LIB, 'store.js'), 'utf8');

function section(title) { console.log(`\n== ${title} ==`); }

// ---------------------------------------------------------------- M66
section('M66 — delete confirmations list the paths');
check('M66 filescan no longer truncates to 10', !mainSrc.includes('paths.slice(0, 10)'));
check('M66 filescan detail lists paths', mainSrc.includes("detail: paths.join('\\n')"));
check('M66 photos/installers detail lists paths', (mainSrc.match(/detail: paths\.join\('\\n'\)/g) || []).length >= 2);
check('M66 cleanup detail shows each item folder', mainSrc.includes('(${c.dir})'));
check('M66 shredder dialog lists paths', mainSrc.includes("detail: (paths || []).join('\\n')"));

// ---------------------------------------------------------------- M67
section('M67 — renderer sandboxed');
const sandboxTrue = (mainSrc.match(/sandbox: true/g) || []).length;
check('M67 main + widget windows sandboxed', sandboxTrue >= 2, `${sandboxTrue} sandbox:true in main.js`);
check('M67 no sandbox:false left in main.js', !mainSrc.includes('sandbox: false'));
const preloadSrc = fs.readFileSync(path.join(ROOT, 'src', 'preload.js'), 'utf8');
check('M67 preload uses only contextBridge/ipcRenderer from electron', preloadSrc.includes('contextBridge') && preloadSrc.includes('ipcRenderer') && (preloadSrc.match(/require\(/g) || []).length === 1);

// ---------------------------------------------------------------- M68
section('M68 — dead app:open-external handler gone');
check('M68 no app:open-external handler registered', !mainSrc.includes("ipcMain.handle('app:open-external'") && !preloadSrc.includes('app:open-external'));
check('M68 open-path still wired (main + preload)', mainSrc.includes('app:open-path') && preloadSrc.includes('app:open-path'));

// ---------------------------------------------------------------- M69
section('M69 — score computed once per request');
{
  const start = mainSrc.indexOf('score:compute');
  const end = mainSrc.indexOf('ipcMain.handle', start + 1);
  const block = mainSrc.slice(start, end === -1 ? start + 800 : end).replace(/\/\/.*$/gm, '');
  const calls = (block.match(/computeScore\(ctx\)/g) || []).length;
  eq('M69 computeScore(ctx) called exactly once in handler', calls, 1);
  check('M69 mood reuses the computed score', block.includes('computeMood(ctx, sc.score)'));
}

// ---------------------------------------------------------------- M70
section('M70 — Control Centre import validation');
{
  const cc = require(path.join(LIB, 'controlcentre.js'));
  const base = {
    kind: 'bamboost-control-centre',
    toggles: { autopilot: true, telemetryPoll: 5000 },
    profiles: [{ id: 'p1', name: 'Test', toggles: { autopilot: true }, trigger: { type: 'time', days: [1], start: '09:00', end: '17:00' }, powerPlan: 'Balanced' }],
    schedules: [{ id: 's1', feature: 'cleanup', label: 'Daily cleanup', freq: 'daily', hour: 9, minute: 30, enabled: true, lastRun: null }],
    procRules: [{ exe: 'game.exe', priority: 'high' }],
    disallowed: ['notepad.exe'],
    keepRunning: [{ exe: 'node.exe', path: process.execPath }],
    profileOrder: ['p1', 'no-such-profile'],
    homeSsid: 'MyWifi',
  };
  const good = cc.validateImport(JSON.parse(JSON.stringify(base)));
  // The one expected skip: the deliberately unknown profileOrder id.
  check('M70 valid import passes with only the expected profileOrder skip', good.skipped.length === 1 && good.skipped[0].includes('profileOrder'), good.skipped.join('; '));
  eq('M70 valid toggles kept', Object.keys(good.valid.toggles).length, 2);
  eq('M70 unknown profileOrder id dropped', good.valid.profileOrder.length, 1);

  const bad = JSON.parse(JSON.stringify(base));
  bad.toggles.autopilot = 'yes';            // wrong type for a boolean row
  bad.toggles.telemetryPoll = 9999;         // not a listed select option
  bad.toggles.noSuchToggle = true;          // unknown id
  bad.profiles[0].toggles.noSuchToggle = 1; // unknown id inside a profile
  bad.profiles[0].trigger = { type: 'warp', when: 'never' }; // bad trigger
  bad.schedules[0].freq = 'yearly';         // bad frequency
  bad.procRules[0].priority = 'warp-speed'; // not a priority
  bad.disallowed[0] = '';                   // empty name
  bad.keepRunning[0].path = '/definitely/not/here/evil.exe'; // missing file
  bad.homeSsid = 42;                        // not a string
  const res = cc.validateImport(bad);
  const skipped = res.skipped.join(' | ');
  check('M70 wrong-type toggle skipped', skipped.includes("toggle 'autopilot'"));
  check('M70 invalid select option skipped', skipped.includes("toggle 'telemetryPoll'"));
  check('M70 unknown toggle skipped', skipped.includes("toggle 'noSuchToggle'"));
  check('M70 bad profile trigger skipped', skipped.includes("profile 'p1'"));
  check('M70 bad schedule skipped', skipped.includes("schedule 's1'"));
  check('M70 bad procRule skipped', skipped.includes("proc rule 'game.exe'"));
  check('M70 empty disallowed skipped', skipped.includes('disallowed'));
  check('M70 keepRunning with missing path skipped', skipped.includes("keep-running entry 'node.exe' (launch path does not exist)"));
  check('M70 non-string homeSsid skipped', skipped.includes('homeSsid'));
  check('M70 nothing invalid was applied', Object.keys(res.valid.toggles).length === 0 && (res.valid.profiles || []).length === 0 && (res.valid.schedules || []).length === 0 && (res.valid.procRules || []).length === 0 && (res.valid.disallowed || []).length === 0 && (res.valid.keepRunning || []).length === 0 && res.valid.homeSsid === undefined);
  check('M70 cc:import applies the validated copy + names skips', mainSrc.includes('validateImport(data)') && mainSrc.includes('skipped.join'));
}

// ---------------------------------------------------------------- M71
section('M71 — disallowed-process timeline not spammed');
check('M71 cooldown constant present', mainSrc.includes('DISALLOWED_EVENT_COOLDOWN_MS'));
check('M71 per-exe last-event map present', mainSrc.includes('lastDisallowedEventAt'));
check('M71 event only written when the cooldown has passed', /lastDisallowedEventAt\.get\(exe\) \|\| 0/.test(mainSrc) && /Date\.now\(\) - lastAt >= DISALLOWED_EVENT_COOLDOWN_MS/.test(mainSrc));

// ---------------------------------------------------------------- M72
section('M72 — overlay no longer fetches about:blank');
check('M72 fetch(about:blank) gone', !mainSrc.includes("fetch('about:blank')"));
check('M72 overlay interval still updates its text', mainSrc.includes('overlayWindow.webContents.executeJavaScript') && mainSrc.includes('Feed the overlay real numbers'));

// ---------------------------------------------------------------- N2
section('N2 — encryptSecret fails closed');
{
  const secretsThrow = require(path.join(LIB, 'secrets.js'));
  let threw = false;
  try { secretsThrow.encryptSecret('s3cr3t'); } catch (e) { threw = true; }
  check('N2 encryptSecret throws when encryption fails', threw);
  check('N2 legacy no-protection path still returns plaintext (documented)', (() => {
    fakeSafeStorage.isEncryptionAvailable = () => false;
    delete require.cache[require.resolve(path.join(LIB, 'secrets.js'))];
    const s2 = require(path.join(LIB, 'secrets.js'));
    const out = s2.encryptSecret('plain');
    fakeSafeStorage.isEncryptionAvailable = () => true;
    return out === 'plain';
  })());
  // Store.save() must not write plaintext when encryption throws.
  fakeSafeStorage.encryptString = () => { throw new Error('DPAPI down (test)'); };
  delete require.cache[require.resolve(path.join(LIB, 'secrets.js'))];
  delete require.cache[require.resolve(path.join(LIB, 'store.js'))];
  const { Store } = require(path.join(LIB, 'store.js'));
  const ud = fs.mkdtempSync(path.join(tmpRoot, 'ud-'));
  const store = new Store(ud);
  store.data.cloudRep = { apiKey: 'VT-SECRET-XYZ' };
  store.save();
  const written = fs.existsSync(store.file) ? fs.readFileSync(store.file, 'utf8') : '';
  check('N2 store.save() writes no plaintext secret on encrypt failure', !written.includes('VT-SECRET-XYZ'));
  check('N2 file left unwritten on encrypt failure (fail closed)', written === '');
  // Working encryption round-trips through the dpapi: prefix.
  fakeSafeStorage.encryptString = (s) => Buffer.from(s, 'utf8');
  fakeSafeStorage.decryptString = (b) => (Buffer.isBuffer(b) ? b.toString('utf8') : String(b));
  delete require.cache[require.resolve(path.join(LIB, 'secrets.js'))];
  const secretsOk = require(path.join(LIB, 'secrets.js'));
  const enc = secretsOk.encryptSecret('abc123');
  check('N2 working encrypt returns dpapi: prefix', enc.startsWith('dpapi:'));
  eq('N2 working decrypt round-trips', secretsOk.decryptSecret(enc), 'abc123');
}

// ---------------------------------------------------------------- N3
section('N3 — banking end() only kills a proven session PID');
{
  const banking = require(path.join(LIB, 'banking.js'));
  const markerDir = fs.mkdtempSync(path.join(tmpRoot, 'bank-profile-'));
  // The marker rides as a plain positional argument: node rejects
  // --user-data-dir as a bad option, so a real browser-style flag
  // cannot be used for the test child. What the check under test
  // needs is only "the profile dir appears in the cmdline".
  const child = spawn(process.execPath, ['-e', 'setTimeout(()=>{},60000)', markerDir], { stdio: 'ignore' });
  await new Promise((r) => setTimeout(r, 300));
  check('N3 test child is actually alive before the check', child.exitCode === null && child.signalCode === null);
  eq('N3 pidMatchesSession true for the real session child', await banking.pidMatchesSession(child.pid, 'node', markerDir), true);
  eq('N3 pidMatchesSession false for a different profile dir', await banking.pidMatchesSession(child.pid, 'node', '/tmp/not-this-profile'), false);
  eq('N3 pidMatchesSession false for a dead pid', await banking.pidMatchesSession(999999, 'node', markerDir), false);
  // end() with the matching PID kills the child and removes the profile.
  const storeStub = { data: { banking: { active: true, pid: child.pid, profileDir: markerDir, browser: 'Google Chrome' } }, save() {}, addEvent() {} };
  const res = await banking.end(storeStub);
  await new Promise((r) => setTimeout(r, 200));
  check('N3 end() reports ok + profile removed', res.ok === true && res.profileRemoved === true);
  check('N3 end() actually killed the matching child', child.exitCode !== null || child.signalCode !== null);
  check('N3 end() removed the profile dir', !fs.existsSync(markerDir));
  // end() with a MISMATCHED pid must leave the child alive.
  const marker2 = fs.mkdtempSync(path.join(tmpRoot, 'bank-profile2-'));
  const other = spawn(process.execPath, ['-e', 'setTimeout(()=>{},60000)', marker2], { stdio: 'ignore' });
  await new Promise((r) => setTimeout(r, 300));
  check('N3 mismatch test child is actually alive before the check', other.exitCode === null && other.signalCode === null);
  const storeStub2 = { data: { banking: { active: true, pid: other.pid, profileDir: '/tmp/not-this-profile', browser: 'Google Chrome' } }, save() {}, addEvent() {} };
  await banking.end(storeStub2);
  await new Promise((r) => setTimeout(r, 200));
  check('N3 end() does NOT kill a child whose cmdline lacks the profile dir', other.exitCode === null && other.signalCode === null);
  try { other.kill('SIGKILL'); } catch (e) { /* already gone */ }
}

// ---------------------------------------------------------------- N7/N13
section('N7/N13 — Linux cp backup copies CONTENTS, not a nested folder');
{
  const rb = require(path.join(LIB, 'realbackup.js'));
  const fakeHome = fs.mkdtempSync(path.join(tmpRoot, 'home-'));
  const docs = path.join(fakeHome, 'Documents');
  fs.mkdirSync(docs, { recursive: true });
  fs.writeFileSync(path.join(docs, 'file.txt'), 'hello');
  fs.mkdirSync(path.join(docs, 'Sub'), { recursive: true });
  fs.writeFileSync(path.join(docs, 'Sub', 'inner.txt'), 'inner');
  const dest = fs.mkdtempSync(path.join(tmpRoot, 'dest-'));
  const realHome = process.env.HOME;
  process.env.HOME = fakeHome; // folderPaths() reads os.homedir()
  let res;
  try {
    const storeStub = { data: { realBackup: { dest, folders: ['Documents'] } }, save() {}, addEvent() {} };
    res = await rb.runBackup(storeStub);
    check('N7/N13 cp backup reports success', res.ok === true, res.error || JSON.stringify(res.results || []));
    check('N7/N13 file lands at dest/Documents/file.txt', fs.existsSync(path.join(dest, 'Documents', 'file.txt')));
    check('N7/N13 NO nested dest/Documents/Documents', !fs.existsSync(path.join(dest, 'Documents', 'Documents')));
    check('N7/N13 subfolder contents copied', fs.existsSync(path.join(dest, 'Documents', 'Sub', 'inner.txt')));
    check('N7/N13 fingerprint record written for the real file', !!((storeStub.data.realBackup.backupFingerprints || {})['Documents/file.txt']));
  } finally {
    process.env.HOME = realHome;
  }
}

// ---------------------------------------------------------------- N12
section('N12 — restartServiceCommand rejects non-strings');
{
  const repair = require(path.join(LIB, 'repair.js'));
  eq('N12 null rejected', repair.restartServiceCommand(null).ok, false);
  eq('N12 undefined rejected', repair.restartServiceCommand(undefined).ok, false);
  eq('N12 number rejected', repair.restartServiceCommand(123).ok, false);
  eq('N12 empty string rejected', repair.restartServiceCommand('').ok, false);
  eq('N12 bad name rejected', repair.restartServiceCommand('bad name!').ok, false);
  eq('N12 bthserv accepted', repair.restartServiceCommand('bthserv').ok, true);
  check('N12 error names the problem', repair.restartServiceCommand(null).error.includes('service name'));
}

// ---------------------------------------------------------------- N14
section('N14 — parseBiosDate rejects impossible dates');
{
  const hw = require(path.join(LIB, 'hardware.js'));
  const p = hw.parseBiosDate;
  check('N14 valid WMI datetime parses', p('20210115000000.000000+000') instanceof Date && p('20210115000000.000000+000').getUTCFullYear() === 2021);
  check('N14 valid ISO parses', p('2021-01-15T00:00:00') instanceof Date);
  eq('N14 Feb 30 ISO rejected (no rollover to Mar 2)', p('2021-02-30T00:00:00'), null);
  eq('N14 Feb 30 WMI rejected', p('20210230000000.000000+000'), null);
  eq('N14 month 13 rejected', p('2021-13-01T00:00:00'), null);
  eq('N14 hour 25 rejected', p('2021-01-01T25:00:00'), null);
  eq('N14 Feb 29 2023 rejected (not a leap year)', p('2023-02-29T00:00:00'), null);
  check('N14 Feb 29 2024 accepted (leap year)', p('2024-02-29T00:00:00') instanceof Date);
  check('N14 /Date(...)/ still parses', p('/Date(1609459200000)/') instanceof Date);
  eq('N14 garbage rejected', p('not a date at all xyz'), null);
  eq('N14 empty rejected', p(''), null);
}

// ---------------------------------------------------------------- N15
section('N15 — coach.evaluate() tolerates no data');
{
  const coach = require(path.join(LIB, 'coach.js'));
  let threw = false, out;
  try { out = coach.evaluate(); } catch (e) { threw = true; }
  check('N15 evaluate() with no argument does not throw', !threw);
  check('N15 evaluate() returns an array', Array.isArray(out));
  check('N15 evaluate(undefined) returns an array', Array.isArray(coach.evaluate(undefined)));
  check('N15 evaluate({}) returns an array', Array.isArray(coach.evaluate({})));
}

// ---------------------------------------------------------------- N16
section('N16 — "frees RAM" wording gone where tabs only pause');
check('N16 governor dialog says memory stays held', mainSrc.includes('stays held'));
check('N16 no "to free RAM" in the governor dialog', !/pause.*to free RAM|free RAM/i.test(mainSrc.slice(mainSrc.indexOf('governor:apply'), mainSrc.indexOf('governor:apply') + 2000)));
{
  const ccSrc = fs.readFileSync(path.join(LIB, 'controlcentre.js'), 'utf8');
  check('N16 tabAutoSleep one-liner says memory stays held', ccSrc.includes('their memory stays held'));
  check('N16 browserGovernor one-liner says not freed', ccSrc.includes('they are not freed'));
}

// ---------------------------------------------------------------- N17
section('N17 — usageToday defaults hoursWarned on old records');
{
  const parental = require(path.join(LIB, 'parental.js'));
  const storeStub = { data: { parental: { children: [{ id: 'kid1', name: 'Kid' }], usage: {} } }, save() {} };
  parental.ensureParental(storeStub);
  const today = parental.todayStr();
  storeStub.data.parental.usage[`kid1:${today}`] = { minutes: 42, warned: true, closedToday: false }; // old record: no hoursWarned
  eq('N17 old record reads hoursWarned false', parental.usageToday(storeStub, 'kid1').hoursWarned, false);
  eq('N17 old record keeps its minutes', parental.usageToday(storeStub, 'kid1').minutes, 42);
  storeStub.data.parental.usage[`kid1:${today}`].hoursWarned = true;
  eq('N17 a true flag is kept', parental.usageToday(storeStub, 'kid1').hoursWarned, true);
  eq('N17 missing record returns full defaults', JSON.stringify(parental.usageToday(storeStub, 'nobody')), JSON.stringify({ minutes: 0, warned: false, closedToday: false, hoursWarned: false }));
}

// ---------------------------------------------------------------- N19
section('N19 — vaultEntry falls back to the sidecar mtime');
{
  const rem = require(path.join(LIB, 'remediation.js'));
  const ud = fs.mkdtempSync(path.join(tmpRoot, 'ud-rem-'));
  const vault = path.join(ud, 'remediation-vault');
  fs.mkdirSync(vault, { recursive: true });
  const origDir = fs.mkdtempSync(path.join(tmpRoot, 'orig-'));
  const live = path.join(origDir, 'file.txt');
  fs.writeFileSync(live, 'live copy');
  // Sidecar WITHOUT an `at` field, mtime = 2021-01-01.
  const sidecar = path.join(vault, 'file.txt.json');
  fs.writeFileSync(sidecar, JSON.stringify({ original: live, size: 9 }));
  fs.utimesSync(sidecar, new Date('2021-01-01T00:00:00Z'), new Date('2021-01-01T00:00:00Z'));
  fs.writeFileSync(path.join(vault, 'file.txt'), 'vault copy');
  const entry = rem.vaultEntry({}, ud, 'file.txt');
  check('N19 currentNewer true when the live file is newer than the sidecar mtime', entry.currentNewer === true);
  check('N19 quarantinedAt falls back to the sidecar mtime', entry.quarantinedAt === '2021-01-01T00:00:00.000Z', entry.quarantinedAt);
  // With a real `at` and an older live file, currentNewer is false.
  const live2 = path.join(origDir, 'old.txt');
  fs.writeFileSync(live2, 'old live');
  fs.utimesSync(live2, new Date('2020-01-01T00:00:00Z'), new Date('2020-01-01T00:00:00Z'));
  fs.writeFileSync(path.join(vault, 'old.txt.json'), JSON.stringify({ original: live2, size: 8, at: '2021-06-01T00:00:00.000Z' }));
  fs.writeFileSync(path.join(vault, 'old.txt'), 'vault copy 2');
  const entry2 = rem.vaultEntry({}, ud, 'old.txt');
  check('N19 currentNewer false when the live file predates the copy', entry2.currentNewer === false);
  eq('N19 at-based quarantinedAt kept', entry2.quarantinedAt, '2021-06-01T00:00:00.000Z');
  // An `at` that exists but does not parse falls back the same way.
  fs.writeFileSync(path.join(vault, 'bad.txt.json'), JSON.stringify({ original: live2, size: 8, at: 'not-a-date' }));
  fs.writeFileSync(path.join(vault, 'bad.txt'), 'vault copy 3');
  fs.utimesSync(path.join(vault, 'bad.txt.json'), new Date('2022-03-04T00:00:00Z'), new Date('2022-03-04T00:00:00Z'));
  const entry3 = rem.vaultEntry({}, ud, 'bad.txt');
  eq('N19 unparseable at falls back to the sidecar mtime', entry3.quarantinedAt, '2022-03-04T00:00:00.000Z');
  check('N19 unparseable at still compares against the sidecar mtime (live file older → false)', entry3.currentNewer === false);
}

// ---------------------------------------------------------------- N20
section('N20 — listQuarantine shows the original size');
{
  const { DownloadsWatcher } = require(path.join(LIB, 'watcher.js'));
  const ud = fs.mkdtempSync(path.join(tmpRoot, 'ud-watch-'));
  const q = path.join(ud, 'quarantine');
  fs.mkdirSync(q, { recursive: true });
  const body = Buffer.alloc(7777, 0x41);
  fs.writeFileSync(path.join(q, 'bad.exe.QUARANTINE'), Buffer.concat([Buffer.alloc(28, 0), body]));
  fs.writeFileSync(path.join(q, 'bad.exe.QUARANTINE.json'), JSON.stringify({ size: 7777, quarantinedAt: '2021-01-01T00:00:00.000Z' }));
  const w = new DownloadsWatcher(ud, () => {});
  const list = w.listQuarantine();
  eq('N20 listQuarantine size is the original 7777, not 7805', list[0] && list[0].size, 7777);
}

// ---------------------------------------------------------------- N21
section('N21 — shred-vault keeps a note whose file failed to shred');
{
  const shredder = require(path.join(LIB, 'shredder.js'));
  const vault = fs.mkdtempSync(path.join(tmpRoot, 'vault-'));
  const storeStub = { data: {}, save() {}, addEvent() {} };
  const goodFile = path.join(vault, 'good.exe.QUARANTINE');
  const goodNote = goodFile + '.json';
  fs.writeFileSync(goodFile, 'good file');
  fs.writeFileSync(goodNote, JSON.stringify({ original: 'C:\\good.exe' }));
  const target = path.join(vault, 'target.exe');
  fs.writeFileSync(target, 'real target');
  const linkFile = path.join(vault, 'link.exe.QUARANTINE');
  fs.symlinkSync(target, linkFile); // shredding refuses links
  const linkNote = linkFile + '.json';
  fs.writeFileSync(linkNote, JSON.stringify({ original: 'C:\\link.exe' }));
  const orphanNote = path.join(vault, 'orphan.exe.QUARANTINE.json');
  fs.writeFileSync(orphanNote, JSON.stringify({ original: 'C:\\orphan.exe' }));
  const res = shredder.shredVault(storeStub, [goodFile, goodNote, linkFile, linkNote, orphanNote]);
  check('N21 good file shredded', !fs.existsSync(goodFile));
  check('N21 good note shredded once its file was gone', !fs.existsSync(goodNote));
  check('N21 link file survives (shredding refuses links)', fs.existsSync(linkFile));
  check('N21 link note KEPT so the file keeps its record', fs.existsSync(linkNote));
  check('N21 orphan note shredded (its file is already gone)', !fs.existsSync(orphanNote));
  eq('N21 shredded count is 3 (good file + good note + orphan note)', res.shredded, 3);
}

// ---------------------------------------------------------------- N22
section('N22 — _waitStable needs three identical samples');
{
  const { DownloadsWatcher } = require(path.join(LIB, 'watcher.js'));
  const w = new DownloadsWatcher(fs.mkdtempSync(path.join(tmpRoot, 'ud-w2-')), () => {});
  const stableFile = path.join(tmpRoot, 'stable.bin');
  fs.writeFileSync(stableFile, Buffer.alloc(100, 1));
  // One attempt = only one unchanged comparison: not enough any more.
  eq('N22 maxAttempts=1 on a stable file is NOT stable', (await w._waitStable(stableFile, 10, 1)).stable, false);
  eq('N22 maxAttempts=2 on a stable file IS stable', (await w._waitStable(stableFile, 10, 2)).stable, true);
  // A file still growing never counts as stable.
  const growing = path.join(tmpRoot, 'growing.bin');
  fs.writeFileSync(growing, Buffer.alloc(10, 1));
  const growTimer = setInterval(() => { try { fs.appendFileSync(growing, Buffer.alloc(10, 2)); } catch (e) { /* done */ } }, 8);
  const growRes = await w._waitStable(growing, 10, 5);
  clearInterval(growTimer);
  eq('N22 still-growing file is NOT stable', growRes.stable, false);
}

// ---------------------------------------------------------------- N25
section('N25 — clipboard log no longer shows the address');
check('N25 no l.address display branch in app.js', !appSrc.includes('l.address'));
{
  // The live copy-time toast ("Verify it character-by-character…")
  // is a real-time warning and stays; what must be gone is the
  // stored-log display. Scope the check to loadClipboardLog itself.
  const start = appSrc.indexOf('async function loadClipboardLog()');
  const end = appSrc.indexOf('\nasync function ', start + 1);
  const body = appSrc.slice(start, end === -1 ? start + 3000 : end);
  check('N25 loadClipboardLog shows no address or verify line', !body.includes('l.address') && !body.includes('Verify it character-by-character'));
}
check('N25 log still shows kind + time', appSrc.includes('Clipboard contents changed') && appSrc.includes('wallet address on clipboard'));

// ---------------------------------------------------------------- N26
section('N26 — store comment matches the no-address rule');
{
  const line = storeSrc.split('\n').find((l) => l.includes('clipboardLog: []'));
  check('N26 comment no longer claims { ts, kind, address, text }', line && !line.includes('address, text'));
  check('N26 comment states NO address or text is stored', line && line.includes('NO address'));
}

// ---------------------------------------------------------------- N28
section('N28 — quarantine dialogs do NOT render literal backslash-n (verified not a bug)');
{
  // The finding claimed the dialogs used "\\n" (literal backslash-n).
  // Check the actual bytes of both quarantine dialogs — the one at
  // main.js:1750 (detail 'Full path: …\n\n…') and the one at ~3292
  // (message 'Move this file…\n\n${file}'): each must contain a single
  // backslash + n (a real newline escape) and never two backslashes + n.
  const dialogLines = mainSrc.split('\n').filter((l) => l.includes('Full path:') || l.includes('Move this file to the quarantine vault?'));
  check('N28 both quarantine dialogs found', dialogLines.length >= 2, `${dialogLines.length} lines`);
  const allSingle = dialogLines.every((l) => l.includes('\\n') && !l.includes('\\\\n'));
  check('N28 dialog strings use real newline escapes, not literal \\n', allSingle);
  const pyScan = fs.readFileSync(path.join(ROOT, 'src', 'main.js'), 'utf8');
  check('N28 no double-backslash-n anywhere in main.js', !pyScan.includes('\\\\n'));
}

// ---------------------------------------------------------------- N29
section('N29 — Recycle Bin refusal reachable without a context');
{
  const rec = require(path.join(LIB, 'recovery.js'));
  const binPath = path.join(os.homedir(), '.local', 'share', 'Trash', 'files', 'evil.exe');
  const noCtx = rec.classifyRestorePath(binPath);
  eq('N29 bin path refused with no ctx', noCtx.ok, false);
  check('N29 refusal names the Recycle Bin', (noCtx.error || '').includes('Recycle Bin'));
  const normal = rec.classifyRestorePath(path.join(os.homedir(), 'Documents', 'photo.jpg'));
  check('N29 a normal home file is still allowed', normal.ok === true);
  const withCtx = rec.classifyRestorePath(binPath, { recycleBin: path.join(os.homedir(), '.local', 'share', 'Trash', 'files') });
  eq('N29 explicit ctx still refuses the bin', withCtx.ok, false);
}

// ---------------------------------------------------------------- N30
section('N30 — failed game-config write records the backup');
{
  const gameopt = require(path.join(LIB, 'gameopt.js'));
  const fakeHome = fs.mkdtempSync(path.join(tmpRoot, 'home-g-'));
  const realHome = process.env.HOME;
  process.env.HOME = fakeHome; // expand() maps %LOCALAPPDATA% under home
  try {
    const cfgDir = path.join(fakeHome, 'AppData', 'Local', 'FortniteGame', 'Saved', 'Config', 'WindowsClient');
    fs.mkdirSync(cfgDir, { recursive: true });
    const cfg = path.join(cfgDir, 'GameUserSettings.ini');
    const original = '[ScalabilityGroups]\nsg.ResolutionQuality=100.000000\nsg.ViewDistanceQuality=2\nsg.ShadowQuality=2\n';
    fs.writeFileSync(cfg, original);
    const storeStub = { data: {}, save() {}, addEvent() {} };
    // Force the write to fail — the backup must still be recorded.
    const realWrite = fs.writeFileSync;
    fs.writeFileSync = () => { throw new Error('disk full (test)'); };
    let res;
    try { res = gameopt.apply(storeStub, 'Fortnite', 120, fakeHome); }
    finally { fs.writeFileSync = realWrite; }
    check('N30 apply reports failure when the write fails', res.ok === false);
    check('N30 failure message says the backup is recorded', (res.error || '').includes('recorded'));
    const recs = (storeStub.data.gameopt && storeStub.data.gameopt.records) || [];
    eq('N30 exactly one record written', recs.length, 1);
    eq('N30 the record is flagged failed', recs[0] && recs[0].failed, true);
    check('N30 the record carries the backup path', !!(recs[0] && recs[0].backupPath));
    check('N30 the backup file exists on disk', !!(recs[0] && recs[0].backupPath && fs.existsSync(recs[0].backupPath)));
    check('N30 the backup holds the original config', !!(recs[0] && recs[0].backupPath && fs.readFileSync(recs[0].backupPath, 'utf8') === original));
    // Revert restores the original from the recorded backup.
    const rev = gameopt.revert(storeStub, recs[0].backupId);
    check('N30 Revert succeeds from the failed record', rev.ok === true, rev.error || '');
    check('N30 config restored to the original text', fs.readFileSync(cfg, 'utf8') === original);
    check('N30 renderer warns on failed records', appSrc.includes("r.failed ? `<div style=\"color:var(--amber);"));
  } finally {
    process.env.HOME = realHome;
  }
}

// ---------------------------------------------------------------- N31
section('N31 — chromium cache covers Code Cache + GPUCache per profile');
{
  const cleanup = require(path.join(LIB, 'cleanup.js'));
  const ud = fs.mkdtempSync(path.join(tmpRoot, 'userdata-'));
  for (const prof of ['Default', 'Profile 1']) {
    for (const sub of ['Cache', 'Code Cache', 'GPUCache']) {
      const d = path.join(ud, prof, sub);
      fs.mkdirSync(d, { recursive: true });
      fs.writeFileSync(path.join(d, 'x.bin'), Buffer.alloc(100, 0));
    }
  }
  const size = cleanup.chromiumCacheSize(ud);
  eq('N31 all 6 cache dirs summed (600 bytes)', size.bytes, 600);
  eq('N31 all 6 cache dirs counted (6 files)', size.files, 6);
}

// ---------------------------------------------------------------- N32
section('N32 — invalid feed URL error names the cause');
{
  const cloudrep = require(path.join(LIB, 'cloudrep.js'));
  const res = await cloudrep.checkHash('aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899', { provider: 'generic', feedUrl: 'not a url' });
  check('N32 generic feed with a bad URL fails', res.ok === false);
  check('N32 error includes the underlying reason', (res.error || '').includes('Invalid URL'), res.error || '');
  check('N32 error still names the feed URL', (res.error || '').includes('not a url'));
}

// ---------------------------------------------------------------- summary
console.log(`\n${pass} passed, ${fail} failed.`);
if (fail) {
  console.log('Failures:');
  for (const f of failures) console.log('  - ' + f);
  process.exit(1);
}
console.log('All round-3 checks pass.');
