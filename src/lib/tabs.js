'use strict';
/**
 * tabs.js — Tab Intelligence.
 *
 * Browsers are the biggest RAM eaters on an 8GB laptop. This module shows
 * the REAL cost: browser renderer processes grouped by browser, with real
 * RAM/CPU per process from systeminformation.
 *
 * Tab names: BamBoost never guesses which tab is which. Tab titles/URLs
 * come only from the Chrome DevTools Protocol (CDP) on localhost, which
 * requires the browser to run with --remote-debugging-port. BamBoost can
 * relaunch the browser with that flag — only with the user's explicit
 * confirmation, explaining exactly why, and using the browser's own
 * session restore so tabs come back.
 *
 * "Sleep tab" = suspend the tab's renderer process (NtSuspendProcess on
 * Windows, SIGSTOP elsewhere). The tab stays open; it just stops using
 * CPU and its memory stops growing. Waking it resumes the process.
 * Closing a tab is a separate, explicitly labelled action via CDP
 * /json/close — never confused with sleeping.
 *
 * Auto-sleep rules (user-approved only): renderer processes that have
 * sat at ~0% CPU for the configured idle time get suspended, and the
 * action is logged. Audio/video tabs can still be playing while their
 * renderer shows ~0% CPU at a sample — the rule text says so, and the
 * rule is off by default.
 */

const http = require('http');
const { execFile } = require('child_process');
const gaming = require('./gaming');
const procInfo = require('./process-info');

const BROWSERS = {
  'chrome.exe': { name: 'Chrome', cdpPort: 9222, flag: '--remote-debugging-port=9222' },
  'msedge.exe': { name: 'Edge', cdpPort: 9222, flag: '--remote-debugging-port=9222' },
  'firefox.exe': { name: 'Firefox', cdpPort: null, flag: null }, // Firefox uses a different remote protocol
  'brave.exe': { name: 'Brave', cdpPort: 9222, flag: '--remote-debugging-port=9222' },
  'opera.exe': { name: 'Opera', cdpPort: 9222, flag: '--remote-debugging-port=9222' },
  'vivaldi.exe': { name: 'Vivaldi', cdpPort: 9222, flag: '--remote-debugging-port=9222' },
};
// Linux binary names map to the same browsers.
const BROWSERS_LINUX = {
  chrome: 'Chrome', 'google-chrome': 'Chrome', chromium: 'Chromium',
  'msedge': 'Edge', firefox: 'Firefox', brave: 'Brave', opera: 'Opera', vivaldi: 'Vivaldi',
};

function browserOf(procName) {
  if (!procName) return null;
  const lower = procName.toLowerCase();
  if (BROWSERS[lower]) return BROWSERS[lower].name;
  const base = lower.replace(/\.exe$/, '');
  if (BROWSERS_LINUX[base]) return BROWSERS_LINUX[base];
  return null;
}

function isRenderer(proc) {
  // Chromium renderers carry --type=renderer in their command line.
  const cmd = (proc.params || proc.path || '').toLowerCase();
  return cmd.includes('--type=renderer') || cmd.includes('type=renderer');
}

/** Group the live process list into browsers with per-process costs. */
function groupBrowsers(processList) {
  const groups = {};
  for (const p of processList) {
    const browser = browserOf(p.name);
    if (!browser) continue;
    if (!groups[browser]) groups[browser] = { browser, totalMem: 0, totalCpu: 0, processes: [] };
    const memMB = (p.memRss || 0) / 1024 / 1024;
    groups[browser].totalMem += memMB;
    groups[browser].totalCpu += p.cpu || 0;
    groups[browser].processes.push({
      pid: p.pid, name: p.name, memMB: Math.round(memMB * 10) / 10,
      cpu: p.cpu != null ? Math.round(p.cpu * 10) / 10 : null,
      renderer: isRenderer(p), path: p.path || '', suspended: false,
    });
  }
  return Object.values(groups).sort((a, b) => b.totalMem - a.totalMem);
}

function httpJson(port, path) {
  return new Promise((resolve) => {
    const req = http.get({ host: '127.0.0.1', port, path, timeout: 3000 }, (res) => {
      let body = '';
      res.on('data', (d) => { body += d; });
      res.on('end', () => {
        try { resolve({ ok: true, data: JSON.parse(body) }); }
        catch (e) { resolve({ ok: false, error: 'CDP returned unreadable data.' }); }
      });
    });
    req.on('timeout', () => { req.destroy(); resolve({ ok: false, error: 'CDP did not answer (is the browser running with the debugging port?).' }); });
    req.on('error', (e) => resolve({ ok: false, error: e.message }));
  });
}

/** List open tabs via CDP. Returns { ok, tabs } — tabs have title/url/id. */
async function cdpTabs(port) {
  const res = await httpJson(port || 9222, '/json/list');
  if (!res.ok) return res;
  const tabs = (res.data || [])
    .filter((t) => t.type === 'page')
    .map((t) => ({ id: t.id, title: t.title || '(untitled)', url: t.url || '', favicon: t.faviconUrl || null }));
  return { ok: true, tabs };
}

/** Is CDP reachable right now? */
async function cdpAvailable(port) {
  const res = await httpJson(port || 9222, '/json/version');
  return res.ok;
}

/** Close a tab via CDP HTTP. Labelled "close" — never "sleep". */
async function cdpCloseTab(port, targetId) {
  const res = await httpJson(port || 9222, `/json/close/${encodeURIComponent(targetId)}`);
  return res;
}

/**
 * Relaunch a browser with the remote-debugging flag.
 * The caller MUST have asked the user first: this closes the browser
 * (session restore brings tabs back) and starts it again with the flag.
 * M41: the old code relaunched after a fixed 1.5 s wait, even if the
 * old browser had not exited yet — risking a second copy or a locked
 * profile. Now it waits until the old process is actually gone (up to
 * 15 s) and only then relaunches; if the old process is still there
 * after the timeout it relaunches anyway and says so honestly
 * (oldBrowserExited: false) instead of pretending the wait worked.
 * Returns a promise that resolves when the new process is spawned.
 */
function waitForProcessGone(isGone, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve) => {
    const tick = async () => {
      let gone = false;
      try { gone = await isGone(); } catch (e) { gone = false; }
      if (gone || Date.now() >= deadline) return resolve(gone);
      setTimeout(tick, 250);
    };
    tick();
  });
}

function relaunchWithDebugging(browserExe, flag) {
  return new Promise((resolve) => {
    if (!browserExe) return resolve({ ok: false, error: 'Browser executable path is unknown.' });
    const exe = browserExe.replace(/"/g, '');
    const spawnNew = (oldBrowserExited) => {
      if (process.platform === 'win32') {
        execFile(exe, [flag, '--restore-last-session'], { windowsHide: true, detached: true }, (err) => {
          resolve(err ? { ok: false, error: err.message } : { ok: true, oldBrowserExited });
        });
      } else {
        execFile(exe, [flag], { detached: true }, (err) => {
          resolve(err ? { ok: false, error: err.message } : { ok: true, oldBrowserExited });
        });
      }
    };
    if (process.platform === 'win32') {
      const base = exe.split('\\').pop().toLowerCase();
      const image = base.endsWith('.exe') ? base : base + '.exe';
      // Close gracefully first (lets the browser save its session).
      execFile('taskkill', ['/IM', image], { windowsHide: true }, async () => {
        // Wait until tasklist no longer shows the image (or 15 s).
        const gone = await waitForProcessGone(() => new Promise((res) => {
          execFile('tasklist', ['/FI', `IMAGENAME eq ${image}`, '/NH'], { windowsHide: true }, (err, stdout) => {
            if (err) return res(true); // tasklist itself failed — do not block the relaunch
            res(!new RegExp(image.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i').test(stdout || ''));
          });
        }), 15000);
        spawnNew(gone);
      });
    } else {
      execFile('pkill', ['-f', exe], async () => {
        const gone = await waitForProcessGone(() => new Promise((res) => {
          execFile('pgrep', ['-f', exe], (err) => res(!!err)); // pgrep exits 1 = no match = gone
        }), 15000);
        spawnNew(gone);
      });
    }
  });
}

async function sleepRenderer(pid) {
  // Protection is enforced by the caller (main), which checks the process
  // name against the protected list before ever calling this.
  return gaming.suspendOne(pid);
}

async function wakeRenderer(pid) {
  return gaming.resumeOne(pid);
}

module.exports = { browserOf, groupBrowsers, cdpTabs, cdpAvailable, cdpCloseTab, relaunchWithDebugging, waitForProcessGone, sleepRenderer, wakeRenderer, BROWSERS };
