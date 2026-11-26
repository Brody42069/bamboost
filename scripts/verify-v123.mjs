'use strict';
/**
 * verify-v123.mjs — headless CDP check of the v1.2.3 one-click updater.
 *
 * Launches the real app under Xvfb with an isolated user-data dir and a
 * LOCAL generic feed server (the BAMBOOST_UPDATE_FEED_URL test hook),
 * signs up a throwaway local account through the real auth screen, opens
 * Settings → BamBoost updates, and checks three scenarios:
 *   1. newer version (1.2.4) — Check finds it, the Update button
 *      appears, pressing it downloads the dummy installer and the flow
 *      reaches the install step (install-called.json marker in
 *      userData/updates, app still running — test mode never quits).
 *   2. same version (1.2.3) — Check reports "latest version".
 *   3. unreachable feed (closed port) — no crash, no popup, the UI
 *      says the feed could not be reached, and no renderer exceptions.
 * Also (scenario 1): the tray is present with the Open/Scan/Quit
 * context menu attached, via the read-only 'tray:status' IPC
 * (v1.2.2 tray-menu fix — right-click showed no menu on Brody's PC).
 * v1.2.3 addition: the startup hardening (startup.log in userData,
 * per-step guards, single-instance lock, tray-failure → show window)
 * is exercised implicitly — every scenario launches the real app
 * through the hardened path, and the harness leaves a startup.log in
 * each scenario's temp user-data dir to read back afterwards.
 *
 * Two harness notes, both learned the hard way:
 *   - electron-updater with forceDevUpdateConfig reads its config from
 *     dev-app-update.yml in the app root, and the download step needs
 *     it on disk (configOnDisk.updaterCacheDirName). The harness writes
 *     that file before launching and deletes it afterwards — it is a
 *     test artifact and must never ship in the zip.
 *   - Each scenario gets its own CDP port (9334/9335/9336): reusing one
 *     port lets a SIGKILLed Electron still holding it answer the next
 *     scenario's CDP calls with the OLD app.
 *
 * Usage: node scripts/verify-v123.mjs
 * (run from the repo root; needs Xvfb running — start it first or use xvfb-run)
 */
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const ELECTRON = path.join(ROOT, 'node_modules', '.bin', 'electron');

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function getJson(url) {
  const res = await fetch(url);
  return res.json();
}

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.events = [];
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method) {
        this.events.push(msg);
      }
    };
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async evaluate(expression) {
    const r = await this.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw new Error('eval failed: ' + JSON.stringify(r.exceptionDetails.exception?.description || r.exceptionDetails.text));
    return r.result.value;
  }
}

/* --- Local feed server --- */
const dummyInstaller = Buffer.concat(Array.from({ length: 64 }, () => Buffer.from('BAMBOOST-TEST-INSTALLER-1.2.4')));
const dummySha512 = crypto.createHash('sha512').update(dummyInstaller).digest('base64');

function latestYml(version) {
  return `version: ${version}
files:
  - url: BamBoost-Setup-${version}.exe
    sha512: ${dummySha512}
    size: ${dummyInstaller.length}
path: BamBoost-Setup-${version}.exe
sha512: ${dummySha512}
releaseDate: '2026-11-25T00:00:00.000Z'
`;
}

let feedVersion = '1.2.4';
const server = http.createServer((req, res) => {
  const pathname = new URL(req.url || '/', 'http://127.0.0.1').pathname;
  // electron-updater asks for a platform channel file: latest.yml on
  // Windows, latest-linux.yml on Linux, latest-mac.yml on macOS. This
  // harness runs on Linux, so serve the same feed at all three names;
  // the production feed is the Windows one (latest.yml).
  if (pathname === '/latest.yml' || pathname === '/latest-linux.yml' || pathname === '/latest-mac.yml') {
    res.writeHead(200, { 'Content-Type': 'text/yaml' });
    res.end(latestYml(feedVersion));
  } else if (pathname.startsWith('/BamBoost-Setup-')) {
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': dummyInstaller.length });
    res.end(dummyInstaller);
  } else { res.writeHead(404); res.end(); }
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const feedPort = server.address().port;
const feedBase = `http://127.0.0.1:${feedPort}/`;

/* --- Helpers --- */
async function waitFor(cdp, expr, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { if (await cdp.evaluate(expr)) return true; } catch { /* not ready */ }
    await sleep(250);
  }
  return false;
}

async function signUp(cdp) {
  const authShown = await waitFor(cdp, `!document.querySelector('#auth-screen').hidden`);
  if (!authShown) return false;
  await cdp.evaluate(`(() => {
    document.querySelector('#link-auth-signup').click();
    document.querySelector('#auth-up-name').value = 'Test User';
    document.querySelector('#auth-up-dob').value = '1990-01-01';
    document.querySelector('#auth-up-email').value = 'test@example.com';
    document.querySelector('#auth-up-password').value = 'TestPass123!';
    document.querySelector('#auth-up-confirm').value = 'TestPass123!';
    return 'ok';
  })()`);
  await cdp.evaluate(`document.querySelector('#btn-auth-signup').click(); 'ok'`);
  const recoveryShown = await waitFor(cdp, `!document.querySelector('#auth-view-recovery').hidden`);
  if (!recoveryShown) return false;
  await cdp.evaluate(`(() => {
    const cb = document.querySelector('#auth-saved-key');
    cb.checked = true;
    cb.dispatchEvent(new Event('change', { bubbles: true }));
    return 'ok';
  })()`);
  await cdp.evaluate(`document.querySelector('#btn-auth-continue').click(); 'ok'`);
  return waitFor(cdp, `document.querySelector('#auth-screen').hidden`);
}

async function openSettings(cdp) {
  await cdp.evaluate(`document.querySelector('.nav-item[data-page="settings"]').click(); 'ok'`);
  return waitFor(cdp, `document.querySelector('#updater-status') && document.querySelector('#updater-status').textContent.includes('Current version')`);
}

async function launchApp(envExtra, port) {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'bamboost-v123-'));
  const userData = path.join(tmpHome, 'user-data');
  const child = spawn(ELECTRON, ['.', '--no-sandbox', `--remote-debugging-port=${port}`, `--user-data-dir=${userData}`], {
    cwd: ROOT,
    env: { ...process.env, HOME: tmpHome, XDG_CONFIG_HOME: path.join(tmpHome, '.config'), ...envExtra },
    stdio: 'ignore',
  });
  let target = null;
  for (let i = 0; i < 60; i++) {
    await sleep(500);
    try {
      const list = await getJson(`http://127.0.0.1:${port}/json/list`);
      target = list.find((t) => t.type === 'page' && t.url.includes('index.html'));
      if (target) break;
    } catch { /* not up yet */ }
  }
  if (!target) { child.kill('SIGKILL'); throw new Error('app did not expose a CDP page target'); }
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  const cdp = new CDP(ws);
  await cdp.send('Runtime.enable');
  await cdp.send('Page.enable');
  return { child, cdp, ws, userData, tmpHome };
}

function collectErrors(cdp) {
  return cdp.events.filter((e) =>
    (e.method === 'Runtime.exceptionThrown') ||
    (e.method === 'Runtime.consoleAPICalled' && e.params.type === 'error'));
}

const results = [];
let failures = 0;
function check(name, ok, detail) {
  results.push({ name, ok, detail });
  if (!ok) failures++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
}

async function main() {
  // electron-updater with forceDevUpdateConfig reads dev-app-update.yml
  // from the app root; without it downloadUpdate() fails ENOENT. This is
  // a test artifact only — written here, deleted in the finally below,
  // never shipped in the zip.
  const devYml = path.join(ROOT, 'dev-app-update.yml');
  fs.writeFileSync(devYml, `provider: generic\nurl: ${feedBase}\nupdaterCacheDirName: bamboost-updater\n`);
  // Linux-only harness need: electron-updater's AppImage updater refuses
  // to download unless the APPIMAGE env var is set (it names the running
  // AppImage). A source run has none, so point it at a dummy file that
  // exists. On Windows this never applies — the NSIS updater has no
  // such requirement.
  const fakeAppImage = path.join(os.tmpdir(), 'bamboost-test-dummy.AppImage');
  fs.writeFileSync(fakeAppImage, 'BAMBOOST-TEST-DUMMY-APPIMAGE');
  try {
  // --- Scenario 1: newer version available -> one-click flow reaches install. ---
  {
    feedVersion = '1.2.4';
    const { child, cdp, ws, userData } = await launchApp({
      BAMBOOST_UPDATE_FEED_URL: feedBase,
      BAMBOOST_TEST_NO_INSTALL: '1',
      APPIMAGE: fakeAppImage,
    }, 9334);
    try {
      check('newer: sign-up unlocks the app', await signUp(cdp));
      const trayStatus = await cdp.evaluate(`window.bam.trayStatus()`);
      check('tray: tray present with Open/Scan/Quit menu attached', !!trayStatus && trayStatus.present === true &&
        JSON.stringify(trayStatus.menuLabels) === JSON.stringify(['Open BamBoost', 'Run ThreatDNA Scan', '---', 'Quit BamBoost']),
        JSON.stringify(trayStatus));
      check('newer: Settings Updates card shows current version 1.2.3', await openSettings(cdp));
      const versionText = await cdp.evaluate(`document.querySelector('#updater-status').textContent`);
      check('newer: status shows version 1.2.3', /1\.2\.3/.test(versionText || ''), versionText);
      check('newer: Check for updates button present', await cdp.evaluate(`!!document.querySelector('#btn-updater-check')`));

      await cdp.evaluate(`document.querySelector('#btn-updater-check').click(); 'ok'`);
      const found = await waitFor(cdp, `!!document.querySelector('#btn-updater-update')`, 30000);
      check('newer: check finds 1.2.4 and shows the Update button', found);
      const statusText = await cdp.evaluate(`document.querySelector('#updater-status').textContent`);
      check('newer: status names version 1.2.4', /1\.2\.4/.test(statusText || ''), statusText);

      await cdp.evaluate(`document.querySelector('#btn-updater-update').click(); 'ok'`);
      const markerPath = path.join(userData, 'updates', 'install-called.json');
      let marker = null;
      for (let i = 0; i < 60; i++) {
        try { marker = JSON.parse(fs.readFileSync(markerPath, 'utf8')); break; } catch { await sleep(500); }
      }
      check('newer: Update downloads and the flow reaches the install step (marker file)', !!marker && marker.version === '1.2.4', JSON.stringify(marker));
      // The marker is written in the main process in the same tick as the
      // 'updater:install-ready' event is sent, but the renderer re-renders
      // the status card asynchronously (IPC round trip) — so wait for the
      // text instead of reading it once.
      const installReady = await waitFor(cdp, `/ready to install/i.test(document.querySelector('#updater-status').textContent || '')`, 15000);
      const afterText = await cdp.evaluate(`document.querySelector('#updater-status').textContent`);
      check('newer: status shows install-ready after download', installReady, afterText);
      check('newer: app still running (test mode did not quit)', child.exitCode === null);
      check('newer: no renderer exceptions or console errors', collectErrors(cdp).length === 0,
        JSON.stringify(collectErrors(cdp).slice(0, 2)));
    } finally {
      try { ws.close(); } catch {}
      child.kill('SIGKILL');
      await sleep(1000);
    }
  }

  // --- Scenario 2: same version -> up to date. ---
  {
    feedVersion = '1.2.3';
    const { child, cdp, ws } = await launchApp({ BAMBOOST_UPDATE_FEED_URL: feedBase }, 9335);
    try {
      check('same: sign-up unlocks the app', await signUp(cdp));
      check('same: Settings Updates card loads', await openSettings(cdp));
      await cdp.evaluate(`document.querySelector('#btn-updater-check').click(); 'ok'`);
      const upToDate = await waitFor(cdp, `document.querySelector('#updater-status').textContent.includes('latest version')`, 30000);
      check('same: check reports latest version', upToDate,
        await cdp.evaluate(`document.querySelector('#updater-status').textContent`));
      check('same: no Update button when up to date', await cdp.evaluate(`!document.querySelector('#btn-updater-update')`));
      check('same: no renderer exceptions or console errors', collectErrors(cdp).length === 0,
        JSON.stringify(collectErrors(cdp).slice(0, 2)));
    } finally {
      try { ws.close(); } catch {}
      child.kill('SIGKILL');
      await sleep(1000);
    }
  }

  // --- Scenario 3: unreachable feed -> quiet, no crash, no popup. ---
  {
    const { child, cdp, ws } = await launchApp({ BAMBOOST_UPDATE_FEED_URL: 'http://127.0.0.1:9/feed/' }, 9336);
    try {
      check('unreachable: sign-up unlocks the app', await signUp(cdp));
      check('unreachable: Settings Updates card loads', await openSettings(cdp));
      await cdp.evaluate(`document.querySelector('#btn-updater-check').click(); 'ok'`);
      const quiet = await waitFor(cdp, `document.querySelector('#updater-status').textContent.includes('reach the update feed')`, 30000);
      check('unreachable: status says the feed could not be reached', quiet,
        await cdp.evaluate(`document.querySelector('#updater-status').textContent`));
      check('unreachable: no Update button on a failed check', await cdp.evaluate(`!document.querySelector('#btn-updater-update')`));
      check('unreachable: app still running (no crash)', child.exitCode === null);
      check('unreachable: no renderer exceptions or console errors', collectErrors(cdp).length === 0,
        JSON.stringify(collectErrors(cdp).slice(0, 2)));
    } finally {
      try { ws.close(); } catch {}
      child.kill('SIGKILL');
      await sleep(1000);
    }
  }

  } finally {
    try { fs.unlinkSync(devYml); } catch {}
    try { fs.unlinkSync(fakeAppImage); } catch {}
    server.close();
  }
  console.log(`\n${results.length - failures}/${results.length} checks passed`);
  process.exit(failures ? 1 : 0);
}

main().catch((e) => { console.error('Harness error:', e); server.close(); process.exit(2); });
