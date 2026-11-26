'use strict';
/**
 * test-updater.js — v1.2.3 one-click updater test (no network, no Electron).
 *
 * Tests src/lib/app-updater.js against a stub autoUpdater that honours
 * the electron-updater contract (checkForUpdates / downloadUpdate /
 * quitAndInstall / setFeedURL / 'download-progress' / 'error'):
 *   1. update config is the GitHub provider for Brody42069/bamboost
 *   2. release-notes normalisation (string / array / null)
 *   3. check() with a newer version -> available + 'updater:available' sent
 *   4. check() with the same version -> up-to-date
 *   5. check() with the feed down (rejected promise) -> quiet
 *      'unavailable', no throw
 *   6. check() returning null (source run, not packaged) -> honest
 *      'unavailable', no throw
 *   7. downloadAndInstall() with no available update -> refused
 *   8. downloadAndInstall() after an available update -> download
 *      runs, progress is forwarded, and the install step is reached:
 *      with BAMBOOST_TEST_NO_INSTALL=1 a marker file is written and
 *      the status becomes install-ready; without it, quitAndInstall
 *      is called (silent install, run after)
 *   9. downloadAndInstall() with a failed download -> error status,
 *      no install call
 *  10. BAMBOOST_UPDATE_FEED_URL set -> forceDevUpdateConfig + generic
 *      feed override (the headless-harness hook)
 *  11. checkOnLaunch(): off by default -> no check; on -> a check is
 *      scheduled (30s timer, invoked immediately here via a patched
 *      setTimeout)
 *  12. status() reports version / auto / installed / state
 *
 * The real end-to-end flow (real app + local feed server + CDP clicks)
 * lives in scripts/verify-v123.mjs. Nothing here touches the network,
 * the real app dir, the real userData, or any GitHub repo.
 * Run: node scripts/test-updater.js
 */
const fs = require('fs');
const path = require('path');
const os = require('os');
const { EventEmitter } = require('events');

const ROOT = path.join(__dirname, '..');
const { createAppUpdater, UPDATE_CONFIG, normalizeReleaseNotes } = require(path.join(ROOT, 'src', 'lib', 'app-updater'));

let passed = 0;
let failed = 0;
function check(name, ok, detail) {
  if (ok) { passed++; console.log('PASS  ' + name); }
  else { failed++; console.log('FAIL  ' + name + (detail ? ' — ' + detail : '')); }
}

function makeStub(overrides) {
  const stub = new EventEmitter();
  stub.autoDownload = true;
  stub.autoInstallOnAppQuit = true;
  stub.forceDevUpdateConfig = false;
  stub.calls = { check: 0, download: 0, quitAndInstall: [], setFeedURL: [] };
  stub.checkResult = { isUpdateAvailable: false, updateInfo: { version: '1.2.2', releaseNotes: null } };
  stub.checkError = null;
  stub.checkNull = false;
  stub.downloadError = null;
  stub.checkForUpdates = async () => {
    stub.calls.check++;
    if (stub.checkError) throw stub.checkError;
    if (stub.checkNull) return null;
    return stub.checkResult;
  };
  stub.downloadUpdate = async () => {
    stub.calls.download++;
    stub.emit('download-progress', { percent: 50, transferred: 5, total: 10 });
    stub.emit('download-progress', { percent: 100, transferred: 10, total: 10 });
    if (stub.downloadError) throw stub.downloadError;
    return '/tmp/fake/BamBoost-Setup-1.2.3.exe';
  };
  stub.quitAndInstall = (silent, runAfter) => { stub.calls.quitAndInstall.push({ silent, runAfter }); };
  stub.setFeedURL = (opts) => { stub.calls.setFeedURL.push(opts); };
  Object.assign(stub, overrides || {});
  return stub;
}

function makeDeps(stub, opts) {
  const tmpUserData = fs.mkdtempSync(path.join(os.tmpdir(), 'bamboost-upd-test-'));
  const sent = [];
  const o = opts || {};
  return {
    stub,
    tmpUserData,
    sent,
    deps: {
      autoUpdater: stub,
      app: {
        getVersion: () => o.version || '1.2.2',
        getPath: (name) => (name === 'userData' ? tmpUserData : path.join(tmpUserData, name)),
        isPackaged: !!o.packaged,
        quit: () => {},
      },
      store: { data: { settings: { updateCheckAuto: !!o.auto } } },
      send: (channel, payload) => { sent.push({ channel, payload }); },
    },
  };
}

async function main() {
  // 1. Config.
  check('update config is GitHub provider Brody42069/bamboost',
    UPDATE_CONFIG.provider === 'github' && UPDATE_CONFIG.owner === 'Brody42069' && UPDATE_CONFIG.repo === 'bamboost',
    JSON.stringify(UPDATE_CONFIG));

  // 2. Release notes.
  check('release notes: string passes through', normalizeReleaseNotes('Fixed the thing') === 'Fixed the thing');
  check('release notes: array joins note fields',
    normalizeReleaseNotes([{ note: 'One' }, { note: 'Two' }, {}]) === 'One\nTwo');
  check('release notes: null stays null', normalizeReleaseNotes(null) === null);

  // 3. Newer version available.
  {
    const stub = makeStub();
    stub.checkResult = { isUpdateAvailable: true, updateInfo: { version: '1.2.3', releaseNotes: 'Faster everything' } };
    const { deps, sent } = makeDeps(stub);
    const u = createAppUpdater(deps);
    const r = await u.check();
    check('check: newer version -> available', r.status === 'available' && r.latestVersion === '1.2.3', JSON.stringify(r));
    check('check: available sends updater:available', sent.some((s) => s.channel === 'updater:available' && s.payload.latestVersion === '1.2.3'));
    check('check: autoDownload stays off', stub.autoDownload === false);
    check('check: autoInstallOnAppQuit stays off', stub.autoInstallOnAppQuit === false);
  }

  // 4. Same version.
  {
    const stub = makeStub();
    stub.checkResult = { isUpdateAvailable: false, updateInfo: { version: '1.2.2', releaseNotes: null } };
    const { deps } = makeDeps(stub);
    const u = createAppUpdater(deps);
    const r = await u.check();
    check('check: same version -> up-to-date', r.status === 'up-to-date' && r.latestVersion === '1.2.2', JSON.stringify(r));
  }

  // 5. Feed down.
  {
    const stub = makeStub();
    stub.checkError = new Error('getaddrinfo ENOTFOUND github.com');
    const { deps } = makeDeps(stub);
    const u = createAppUpdater(deps);
    let threw = false;
    let r = null;
    try { r = await u.check(); } catch (e) { threw = true; }
    check('check: feed down -> quiet unavailable, no throw',
      !threw && r && r.status === 'unavailable' && /reach the update feed/.test(r.error || ''), JSON.stringify(r));
  }

  // 6. Not packaged (source run).
  {
    const stub = makeStub();
    stub.checkNull = true;
    const { deps } = makeDeps(stub);
    const u = createAppUpdater(deps);
    const r = await u.check();
    check('check: null result -> honest source-run unavailable',
      r.status === 'unavailable' && /installed app/.test(r.error || ''), JSON.stringify(r));
  }

  // 7. Download with no available update.
  {
    const stub = makeStub();
    const { deps } = makeDeps(stub);
    const u = createAppUpdater(deps);
    const r = await u.downloadAndInstall();
    check('download: refused with no available update', r.ok === false && stub.calls.download === 0, JSON.stringify(r));
  }

  // 8a. Full flow with the test hook (marker file, no quit).
  {
    process.env.BAMBOOST_TEST_NO_INSTALL = '1';
    const stub = makeStub();
    stub.checkResult = { isUpdateAvailable: true, updateInfo: { version: '1.2.3', releaseNotes: null } };
    const { deps, tmpUserData, sent } = makeDeps(stub);
    const u = createAppUpdater(deps);
    await u.check();
    const r = await u.downloadAndInstall();
    const markerPath = path.join(tmpUserData, 'updates', 'install-called.json');
    let marker = null;
    try { marker = JSON.parse(fs.readFileSync(markerPath, 'utf8')); } catch (e) {}
    check('download: progress forwarded to renderer',
      sent.some((s) => s.channel === 'updater:progress' && s.payload.percent === 100));
    check('download: test hook writes install marker, does not quit',
      r.ok === true && r.testMode === true && marker && marker.version === '1.2.3' && stub.calls.quitAndInstall.length === 0,
      JSON.stringify(r) + ' marker=' + JSON.stringify(marker));
    check('download: status becomes install-ready', u.status().status === 'install-ready', u.status().status);
    check('download: install-ready event sent', sent.some((s) => s.channel === 'updater:install-ready'));
    delete process.env.BAMBOOST_TEST_NO_INSTALL;
  }

  // 8b. Full flow without the test hook -> quitAndInstall (silent, run after).
  {
    const stub = makeStub();
    stub.checkResult = { isUpdateAvailable: true, updateInfo: { version: '1.2.3', releaseNotes: null } };
    const { deps } = makeDeps(stub);
    const u = createAppUpdater(deps);
    await u.check();
    const r = await u.downloadAndInstall();
    check('download: real install calls quitAndInstall(true, true)',
      r.ok === true && stub.calls.quitAndInstall.length === 1 && stub.calls.quitAndInstall[0].silent === true && stub.calls.quitAndInstall[0].runAfter === true,
      JSON.stringify(stub.calls.quitAndInstall));
  }

  // 9. Failed download.
  {
    const stub = makeStub();
    stub.checkResult = { isUpdateAvailable: true, updateInfo: { version: '1.2.3', releaseNotes: null } };
    stub.downloadError = new Error('socket hang up');
    const { deps } = makeDeps(stub);
    const u = createAppUpdater(deps);
    await u.check();
    const r = await u.downloadAndInstall();
    check('download: failed download -> error status, no install',
      r.ok === false && u.status().status === 'error' && stub.calls.quitAndInstall.length === 0, JSON.stringify(r));
  }

  // 10. Feed override hook.
  {
    process.env.BAMBOOST_UPDATE_FEED_URL = 'http://127.0.0.1:9/feed/';
    const stub = makeStub();
    const { deps } = makeDeps(stub);
    createAppUpdater(deps);
    check('feed hook: forceDevUpdateConfig on + generic setFeedURL',
      stub.forceDevUpdateConfig === true && stub.calls.setFeedURL.length === 1
      && stub.calls.setFeedURL[0].provider === 'generic'
      && stub.calls.setFeedURL[0].url === 'http://127.0.0.1:9/feed/',
      JSON.stringify(stub.calls.setFeedURL));
    delete process.env.BAMBOOST_UPDATE_FEED_URL;
  }

  // 11. Launch check.
  {
    const stub = makeStub();
    const { deps } = makeDeps(stub, { auto: false });
    const u = createAppUpdater(deps);
    u.checkOnLaunch();
    await new Promise((r) => setTimeout(r, 50));
    check('launch check: off by default -> no check', stub.calls.check === 0);
  }
  {
    const stub = makeStub();
    stub.checkResult = { isUpdateAvailable: false, updateInfo: { version: '1.2.2', releaseNotes: null } };
    const { deps } = makeDeps(stub, { auto: true });
    const u = createAppUpdater(deps);
    const realSetTimeout = global.setTimeout;
    let scheduled = null;
    global.setTimeout = (fn, ms) => { scheduled = { fn, ms }; return 0; };
    try { u.checkOnLaunch(); } finally { global.setTimeout = realSetTimeout; }
    check('launch check: on -> check scheduled at 30s', !!scheduled && scheduled.ms === 30000, JSON.stringify(scheduled && scheduled.ms));
    await scheduled.fn();
    check('launch check: scheduled check runs', stub.calls.check === 1);
  }

  // 12. Status fields.
  {
    const stub = makeStub();
    const { deps } = makeDeps(stub, { auto: true, packaged: true, version: '1.2.2' });
    const u = createAppUpdater(deps);
    const s = u.status();
    check('status: version/auto/installed/idle',
      s.version === '1.2.2' && s.auto === true && s.installed === true && s.status === 'idle', JSON.stringify(s));
  }

  console.log(`\n${passed}/${passed + failed} checks passed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error('Harness error:', e); process.exit(2); });
