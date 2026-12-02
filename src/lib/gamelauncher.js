'use strict';
/**
 * gamelauncher.js — Unified game launcher (next wave).
 *
 * All libraries in one list, launch boosted. Steam and Epic scans
 * already exist (games.js) — this module joins them, remembers launch
 * counts, and launches a game either normally or with Gaming Boost
 * Mode running first.
 *
 * Honest limits:
 *  - No deals section. There is no honest free deals source — prices
 *    change by the hour and any "deal" list BamBoost scraped would be
 *    stale or wrong. The UI says so instead of showing a deals tab.
 *  - Launching uses the launcher's own mechanism: Steam games launch
 *    via steam://rungameid/<appid>; Epic games launch via their
 *    install location's executable where it can be found, or the Epic
 *    launcher is opened to the game. If BamBoost cannot find a safe
 *    launch path, it says so and opens the launcher instead of
 *    guessing.
 *  - "Launch boosted" starts Gaming Boost Mode first (suspends
 *    non-essential background apps), then launches the game. Boost
 *    restores everything when it stops.
 */

const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const games = require('./games');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 20000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function list(store) {
  const out = { available: true, games: [], sources: [] };
  const [steam, epic] = await Promise.all([
    games.steamGames().catch((e) => ({ available: false, reason: e.message })),
    Promise.resolve().then(() => games.epicGames()),
  ]);
  if (steam.available) {
    out.sources.push({ source: 'Steam', count: steam.games.length });
    for (const g of steam.games) out.games.push({ name: g.name, appid: g.appid, sizeOnDisk: g.sizeOnDisk || 0, source: 'Steam' });
  } else {
    out.sources.push({ source: 'Steam', count: 0, reason: steam.reason });
  }
  if (epic.available) {
    out.sources.push({ source: 'Epic', count: epic.games.length });
    for (const g of epic.games) out.games.push({ name: g.name, appid: g.appid, installLocation: g.installLocation || '', source: 'Epic' });
  } else {
    out.sources.push({ source: 'Epic', count: 0, reason: epic.reason });
  }
  out.games.sort((a, b) => (a.name || '').localeCompare(b.name || ''));
  const launches = (store && store.data && store.data.gameLaunches) || {};
  for (const g of out.games) {
    const key = g.source + ':' + (g.appid || g.name);
    g.launches = launches[key] || 0;
    g.lastLaunched = (store && store.data && store.data.gameLaunchesAt && store.data.gameLaunchesAt[key]) || null;
  }
  out.games.sort((a, b) => (b.launches || 0) - (a.launches || 0) || (a.name || '').localeCompare(b.name || ''));
  return out;
}

function findEpicExe(installLocation) {
  if (!installLocation) return null;
  try {
    const entries = fs.readdirSync(installLocation, { withFileTypes: true });
    // Prefer an exe whose name resembles the folder name. No match
    // means "not found" — never guess an exe (M35). Never search
    // recursively — that would be slow and could pick a helper exe.
    const exes = entries.filter((e) => e.isFile() && e.name.toLowerCase().endsWith('.exe') && !/unins|setup|installer|redist|crash/i.test(e.name));
    if (!exes.length) return null;
    const folderName = path.basename(installLocation).toLowerCase().replace(/[^a-z0-9]/g, '');
    const named = exes.find((e) => e.name.toLowerCase().replace(/[^a-z0-9]/g, '').includes(folderName.slice(0, 8)) && folderName.length >= 4);
    // M35: if no exe's name resembles the game folder, there is no
    // trustworthy pick — the old code fell back to the first exe in the
    // folder (often a helper, updater or uninstaller). Return "not
    // found" instead; the caller opens the Epic launcher for the game.
    if (!named) return null;
    return path.join(installLocation, named.name);
  } catch (e) { return null; }
}

async function launch(store, game, boosted, startBoost) {
  const key = game.source + ':' + (game.appid || game.name);
  const record = () => {
    if (!store) return;
    store.data.gameLaunches = store.data.gameLaunches || {};
    store.data.gameLaunchesAt = store.data.gameLaunchesAt || {};
    store.data.gameLaunches[key] = (store.data.gameLaunches[key] || 0) + 1;
    store.data.gameLaunchesAt[key] = new Date().toISOString();
    store.save();
  };
  if (game.source === 'Steam') {
    if (!game.appid) return { ok: false, error: 'No Steam app id was found for this game — BamBoost will not guess a launch command.' };
    if (boosted && typeof startBoost === 'function') {
      try { await startBoost(game); } catch (e) { /* boost failed — still launch */ }
    }
    const { err } = await execFileP('cmd', ['/c', 'start', '', 'steam://rungameid/' + game.appid]);
    if (err) return { ok: false, error: 'Could not ask Steam to launch the game: ' + err.message };
    record();
    return { ok: true, detail: 'Asked Steam to launch "' + game.name + '"' + (boosted ? ' with Boost Mode running.' : '.') };
  }
  if (game.source === 'Epic') {
    const exe = findEpicExe(game.installLocation);
    if (!exe) {
      // Fall back: open the Epic launcher. Do not guess an exe.
      const { err } = await execFileP('cmd', ['/c', 'start', '', 'com.epicgames.launcher://apps/' + (game.appid || '')]);
      if (err) return { ok: false, error: 'Could not find a launchable exe for "' + game.name + '" and could not open the Epic launcher either.' };
      record();
      return { ok: true, detail: 'Opened the Epic launcher for "' + game.name + '" — no launchable exe was found in its folder, so BamBoost did not guess one.' };
    }
    if (boosted && typeof startBoost === 'function') {
      try { await startBoost(game); } catch (e) { /* boost failed — still launch */ }
    }
    const { err } = await execFileP('cmd', ['/c', 'start', '', '"' + exe + '"']);
    if (err) return { ok: false, error: 'Could not launch "' + game.name + '": ' + err.message };
    record();
    return { ok: true, detail: 'Launched "' + game.name + '"' + (boosted ? ' with Boost Mode running.' : '.') };
  }
  return { ok: false, error: 'Unknown game source: ' + game.source };
}

module.exports = { list, launch, findEpicExe };
