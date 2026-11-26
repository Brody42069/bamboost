'use strict';
/**
 * app-updater.js — one-click in-app updates (v1.2.2).
 *
 * electron-updater + GitHub Releases (Brody42069/bamboost) + NSIS installer.
 * The flow Brody asked for: "Check for updates" in Settings → Updates,
 * then an "Update" button that downloads the new version, installs it,
 * and restarts BamBoost on it. No manual unzipping, no rebuild.
 *
 * Why NSIS and not portable: a portable exe cannot replace itself while
 * it is running on Windows, so the old updater honestly refused to
 * install there. An installed app (NSIS, per-user, no admin needed)
 * CAN be replaced: electron-updater downloads the new setup exe and
 * runs it silently on quit, and the installer relaunches the app.
 *
 * The old custom updates.json feed (src/lib/updater.js) is gone —
 * there is exactly one updater now. electron-updater reads its feed
 * config from app-update.yml, which electron-builder embeds from the
 * `publish` section of package.json. A release needs the installer
 * AND its latest.yml in GitHub Releases (electron-builder generates
 * both on `npm run dist`); publish them together or the check finds
 * nothing. Until the repo has releases, the feed is dark: every check
 * fails quietly and the UI says so in plain words — never an error
 * popup, never a crash, never a fake "up to date".
 *
 * Honest limits:
 *  - Updates never install without the user pressing Update. The
 *    launch check (opt-in, off by default) only announces.
 *  - There is no in-app rollback any more. The old flow kept the
 *    previous version under userData/rollback/; an NSIS install
 *    replaces the app files, so a bad update is undone by installing
 *    the previous setup exe from GitHub Releases.
 *  - The installer is unsigned, so Windows SmartScreen will warn on
 *    the first install ("More info" → "Run anyway"). That is a
 *    one-time click, not a block.
 *  - autoInstallOnAppQuit is OFF on purpose: a downloaded update
 *    must never install on a normal quit — the Update button is the
 *    only trigger.
 *
 * Test hooks (environment only, never set in production):
 *  - BAMBOOST_UPDATE_FEED_URL — point the updater at a generic feed
 *    URL (a local test server) instead of GitHub Releases.
 *  - BAMBOOST_TEST_NO_INSTALL=1 — record the install step in
 *    userData/updates/install-called.json instead of quitting the app
 *    and running the installer. Lets the headless harness prove the
 *    whole flow reaches the install step.
 */

const fs = require('fs');
const path = require('path');

const UPDATE_OWNER = 'Brody42069';
const UPDATE_REPO = 'bamboost';
// The feed config electron-builder embeds (app-update.yml) from the
// `publish` section of package.json. Kept here too so tests and the
// UI can state where updates come from without reading that file.
const UPDATE_CONFIG = { provider: 'github', owner: UPDATE_OWNER, repo: UPDATE_REPO };

/** electron-updater release notes are a string, an array, or null. */
function normalizeReleaseNotes(notes) {
  if (!notes) return null;
  if (typeof notes === 'string') return notes.slice(0, 2000);
  if (Array.isArray(notes)) {
    const parts = notes.map((n) => (n && n.note) || '').filter(Boolean);
    return parts.length ? parts.join('\n').slice(0, 2000) : null;
  }
  return null;
}

function createAppUpdater(deps) {
  const { app, store, send } = deps;
  // Lazy require: plain-node tests inject a stub autoUpdater instead,
  // and must be able to load this module without Electron present.
  const autoUpdater = deps.autoUpdater || require('electron-updater').autoUpdater;

  // The user presses Update — nothing downloads or installs on its own.
  autoUpdater.autoDownload = false;
  autoUpdater.autoInstallOnAppQuit = false;

  // Test hook: point at a local generic feed instead of GitHub.
  // forceDevUpdateConfig lets the updater run in a source (unpackaged)
  // build, where it would otherwise quietly do nothing.
  if (process.env.BAMBOOST_UPDATE_FEED_URL) {
    autoUpdater.forceDevUpdateConfig = true;
    autoUpdater.setFeedURL({ provider: 'generic', url: process.env.BAMBOOST_UPDATE_FEED_URL });
  }

  let state = { status: 'idle', latestVersion: null, releaseNotes: null, progress: null, error: null };
  let pendingUpdate = null; // UpdateCheckResult of the available update, if any.

  function status() {
    return {
      version: app.getVersion(),
      auto: !!(store && store.data && store.data.settings && store.data.settings.updateCheckAuto),
      installed: !!app.isPackaged,
      status: state.status,
      latestVersion: state.latestVersion,
      releaseNotes: state.releaseNotes,
      progress: state.progress,
      error: state.error,
    };
  }

  autoUpdater.on('download-progress', (p) => {
    state.progress = {
      percent: Math.round(p.percent || 0),
      transferred: p.transferred || 0,
      total: p.total || 0,
    };
    if (state.status === 'downloading') send('updater:progress', state.progress);
  });

  // electron-updater also logs errors itself; this listener only keeps
  // the status honest. Errors never surface as a popup or a crash.
  autoUpdater.on('error', () => {
    if (state.status === 'checking') {
      state = { status: 'unavailable', latestVersion: null, releaseNotes: null, progress: null, error: 'Couldn’t reach the update feed — check again later.' };
    }
  });

  /**
   * Check the feed once. Never throws: every failure becomes a plain
   * 'unavailable' status the UI can show in words.
   */
  async function check() {
    if (state.status === 'checking' || state.status === 'downloading') return status();
    state = { status: 'checking', latestVersion: state.latestVersion, releaseNotes: null, progress: null, error: null };
    let result;
    try {
      result = await autoUpdater.checkForUpdates();
    } catch (e) {
      state = { status: 'unavailable', latestVersion: null, releaseNotes: null, progress: null, error: 'Couldn’t reach the update feed — check again later.' };
      return status();
    }
    if (!result) {
      // Not packaged and no dev config forced — a source run. The
      // installed app never hits this branch.
      state = { status: 'unavailable', latestVersion: null, releaseNotes: null, progress: null, error: 'Updates are checked in the installed app — this is a source run, so there is nothing to check against.' };
      return status();
    }
    const info = result.updateInfo || {};
    if (!result.isUpdateAvailable) {
      pendingUpdate = null;
      state = { status: 'up-to-date', latestVersion: info.version || null, releaseNotes: null, progress: null, error: null };
      return status();
    }
    pendingUpdate = result;
    state = { status: 'available', latestVersion: info.version, releaseNotes: normalizeReleaseNotes(info.releaseNotes), progress: null, error: null };
    send('updater:available', { latestVersion: info.version, releaseNotes: state.releaseNotes });
    return status();
  }

  /**
   * Download the available update, then install it and restart on the
   * new version. The Update button is the only caller.
   */
  async function downloadAndInstall() {
    if (state.status !== 'available' || !pendingUpdate) {
      return { ok: false, error: 'No update is ready to download — check for updates first.' };
    }
    state = { ...state, status: 'downloading', progress: { percent: 0, transferred: 0, total: 0 }, error: null };
    send('updater:progress', state.progress);
    try {
      await autoUpdater.downloadUpdate();
    } catch (e) {
      const detail = (e && e.message) || 'unknown error';
      state = { ...state, status: 'error', error: 'The download did not finish (' + detail + '). Nothing was installed — you can try again.' };
      return { ok: false, error: state.error };
    }
    return installDownloaded();
  }

  function installDownloaded() {
    if (process.env.BAMBOOST_TEST_NO_INSTALL === '1') {
      // Test hook only: prove the flow reached the install step without
      // quitting the app or running an installer.
      const dir = path.join(app.getPath('userData'), 'updates');
      fs.mkdirSync(dir, { recursive: true });
      const marker = { version: state.latestVersion, at: new Date().toISOString(), testMode: true };
      fs.writeFileSync(path.join(dir, 'install-called.json'), JSON.stringify(marker, null, 2), 'utf8');
      state = { ...state, status: 'install-ready', progress: null };
      send('updater:install-ready', { version: state.latestVersion });
      return { ok: true, testMode: true, version: state.latestVersion, detail: 'Test mode: the install step was reached and recorded — the app did not quit and no installer ran.' };
    }
    state = { ...state, status: 'installing', progress: null };
    // Silent NSIS install, run the app again afterwards.
    autoUpdater.quitAndInstall(true, true);
    return { ok: true, version: state.latestVersion, detail: 'Installing BamBoost ' + state.latestVersion + ' — the app will restart on the new version.' };
  }

  /**
   * Opt-in launch check (30s after start, never auto-installs).
   * Silent when nothing is newer, silent on every failure.
   */
  function checkOnLaunch() {
    if (!store || !store.data || !store.data.settings || !store.data.settings.updateCheckAuto) return;
    setTimeout(() => { check().catch(() => {}); }, 30000);
  }

  return { check, downloadAndInstall, installDownloaded, status, checkOnLaunch, UPDATE_CONFIG };
}

module.exports = { createAppUpdater, UPDATE_CONFIG, UPDATE_OWNER, UPDATE_REPO, normalizeReleaseNotes };
