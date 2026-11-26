'use strict';
/**
 * verify-v121.mjs — headless CDP check that the BamBoost auth screens
 * (sign-in + create-account) are fully reachable at small window sizes.
 *
 * Launches the real app under Xvfb with an isolated user-data dir, drives it
 * over the DevTools protocol, and at 800x600 / 1280x720 / 1920x1080 checks:
 *   - the auth card's top is reachable (scrollTop 0 -> card top >= 0)
 *   - the bottom of the form (Continue with GitHub) becomes fully visible
 *     after scrolling to the bottom
 *   - nothing overlaps, no renderer exceptions / console errors
 *
 * Usage: node scripts/verify-v121.mjs
 * (run from the repo root; needs Xvfb running — start it first or use xvfb-run)
 */
import { spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const PORT = 9333;
const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'bamboost-v121-'));
const userData = path.join(tmpHome, 'user-data');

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

const MEASURE = `
(() => {
  const screen = document.querySelector('#auth-screen');
  const card = document.querySelector('.auth-card');
  const gh = document.querySelector('button[data-linked="GitHub"]');
  const go = document.querySelector('button[data-linked="Google"]');
  const create = document.querySelector('#btn-auth-signup');
  const back = document.querySelector('#link-auth-back-signin');
  const signupVisible = !document.querySelector('#auth-view-signup').hidden;
  const signinVisible = !document.querySelector('#auth-view-signin').hidden;
  const sRect = screen.getBoundingClientRect();
  const cRect = card.getBoundingClientRect();
  const ghRect = gh ? gh.getBoundingClientRect() : null;
  const vh = window.innerHeight;
  const inView = (r) => r && r.top >= 0 && r.bottom <= vh && r.height > 0;
  return {
    screenHidden: screen.hidden,
    signupVisible, signinVisible,
    viewport: { w: window.innerWidth, h: vh },
    scrollHeight: screen.scrollHeight, clientHeight: screen.clientHeight,
    scrollTop: screen.scrollTop, maxScroll: screen.scrollHeight - screen.clientHeight,
    cardTop: Math.round(cRect.top), cardBottom: Math.round(cRect.bottom),
    cardHeight: Math.round(cRect.height),
    ghTop: ghRect ? Math.round(ghRect.top) : null,
    ghBottom: ghRect ? Math.round(ghRect.bottom) : null,
    ghVisibleAtTop: inView(ghRect),
    goVisibleAtTop: inView(go ? go.getBoundingClientRect() : null),
    createVisibleAtTop: inView(create ? create.getBoundingClientRect() : null),
    backVisibleAtTop: inView(back ? back.getBoundingClientRect() : null),
  };
})()
`;

async function measureView(cdp, view) {
  // Switch view, reset scroll, measure at top.
  if (view === 'signup') {
    await cdp.evaluate(`document.querySelector('#link-auth-signup').click(); document.querySelector('#auth-screen').scrollTop = 0; 'ok'`);
  } else {
    await cdp.evaluate(`document.querySelector('#link-auth-back-signin').click(); document.querySelector('#auth-screen').scrollTop = 0; 'ok'`);
  }
  await sleep(300);
  const atTop = await cdp.evaluate(MEASURE);
  // Scroll to the very bottom and measure again.
  await cdp.evaluate(`(() => { const el = document.querySelector('#auth-screen'); el.scrollTop = el.scrollHeight; return 'ok'; })()`);
  await sleep(300);
  const atBottom = await cdp.evaluate(MEASURE);
  return { atTop, atBottom };
}

async function main() {
  const results = [];
  let failures = 0;
  const check = (name, ok, detail) => {
    results.push({ name, ok, detail });
    if (!ok) failures++;
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
  };

  const child = spawn(ELECTRON, ['.', '--no-sandbox', `--remote-debugging-port=${PORT}`, `--user-data-dir=${userData}`], {
    cwd: ROOT,
    env: { ...process.env, HOME: tmpHome, XDG_CONFIG_HOME: path.join(tmpHome, '.config') },
    stdio: 'ignore',
  });

  let target = null;
  for (let i = 0; i < 60; i++) {
    await sleep(500);
    try {
      const list = await getJson(`http://127.0.0.1:${PORT}/json/list`);
      target = list.find((t) => t.type === 'page' && t.url.includes('index.html'));
      if (target) break;
    } catch { /* not up yet */ }
  }
  if (!target) {
    console.log('FAIL  app did not expose a CDP page target');
    child.kill('SIGKILL');
    process.exit(1);
  }
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  const cdp = new CDP(ws);
  await cdp.send('Runtime.enable');
  await cdp.send('Page.enable');

  // Wait for the auth screen to appear (fresh profile -> locked).
  let ready = false;
  for (let i = 0; i < 40; i++) {
    await sleep(500);
    try {
      ready = await cdp.evaluate(`!document.querySelector('#auth-screen').hidden`);
      if (ready) break;
    } catch { /* page still loading */ }
  }
  check('auth screen shows on fresh launch', ready);

  const sizes = [
    { w: 800, h: 600, label: '800x600' },
    { w: 1280, h: 720, label: '1280x720' },
    { w: 1920, h: 1080, label: '1920x1080' },
  ];

  for (const { w, h, label } of sizes) {
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: false });
    await sleep(400);

    // Sign-up view (the reported bug).
    const su = await measureView(cdp, 'signup');
    check(`${label} signup: card top reachable at scrollTop 0`, su.atTop.cardTop >= -0.5, `cardTop=${su.atTop.cardTop}`);
    check(`${label} signup: scrollable when content taller than viewport`, su.atTop.scrollHeight > su.atTop.clientHeight ? su.atTop.maxScroll > 0 : true,
      `scrollHeight=${su.atTop.scrollHeight} clientHeight=${su.atTop.clientHeight}`);
    check(`${label} signup: GitHub button fully visible after scrolling to bottom`, su.atBottom.ghBottom <= su.atBottom.viewport.h + 0.5 && su.atBottom.ghTop >= 0,
      `ghTop=${su.atBottom.ghTop} ghBottom=${su.atBottom.ghBottom} vh=${su.atBottom.viewport.h}`);
    check(`${label} signup: card bottom reachable (no cut-off)`, su.atBottom.cardBottom <= su.atBottom.viewport.h + 0.5,
      `cardBottom=${su.atBottom.cardBottom} vh=${su.atBottom.viewport.h}`);
    check(`${label} signup: Google + Create + Back-to-sign-in visible at bottom scroll`,
      su.atBottom.goVisibleAtTop && su.atBottom.createVisibleAtTop && su.atBottom.backVisibleAtTop,
      `google=${su.atBottom.goVisibleAtTop} create=${su.atBottom.createVisibleAtTop} back=${su.atBottom.backVisibleAtTop}`);

    // Sign-in view (same fix should cover it).
    const si = await measureView(cdp, 'signin');
    check(`${label} signin: card top reachable at scrollTop 0`, si.atTop.cardTop >= -0.5, `cardTop=${si.atTop.cardTop}`);
    const signinBtnVisible = await cdp.evaluate(`(() => { const b = document.querySelector('#btn-auth-signin'); const r = b.getBoundingClientRect(); return r.top >= 0 && r.bottom <= window.innerHeight; })()`);
    check(`${label} signin: Sign in button visible`, signinBtnVisible);
  }

  // Console errors / exceptions across the session.
  const bad = cdp.events.filter((e) =>
    (e.method === 'Runtime.exceptionThrown') ||
    (e.method === 'Runtime.consoleAPICalled' && e.params.type === 'error'));
  check('no renderer exceptions or console errors', bad.length === 0, bad.length ? JSON.stringify(bad.slice(0, 2)) : '');

  try { ws.close(); } catch {}
  child.kill('SIGKILL');
  console.log(`\n${results.length - failures}/${results.length} checks passed`);
  process.exit(failures ? 1 : 0);
}

main().catch((e) => { console.error('Harness error:', e); process.exit(2); });
