'use strict';
/**
 * games.js — per-game intelligence.
 *
 * Detection (real, no guessing):
 *   - Foreground process name matched against a built-in known-games list
 *     (common Steam/Epic titles by executable name).
 *   - Steam library scan: Steam install path from the registry, then
 *     libraryfolders.vdf + steamapps/appmanifest_*.acf for installed games.
 *   - Epic library scan: ProgramData\Epic\EpicGamesLauncher\Data\Manifests
 *     (*.item files with DisplayName + InstallLocation).
 *
 * Boost profile per game: when a known game is in the foreground, BamBoost
 * can apply Boost Mode with that game's exe excluded (never suspended).
 * Every boost is recorded per game: CPU/RAM before and after, from real
 * telemetry — the record is what makes the feature honest.
 *
 * FPS: BamBoost does NOT hook the game and cannot measure in-game frame
 * rate. The overlay option shows real CPU / RAM / ping while gaming.
 * If a game ever reports its own FPS (some do via their own overlays),
 * that is the game's number, not BamBoost's.
 */

const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');

const KNOWN_GAMES = {
  'fortniteclient-win64-shipping.exe': 'Fortnite',
  'valorant-win64-shipping.exe': 'VALORANT',
  'valorant.exe': 'VALORANT',
  'cs2.exe': 'Counter-Strike 2',
  'csgo.exe': 'Counter-Strike: Global Offensive',
  'dota2.exe': 'Dota 2',
  'league of legends.exe': 'League of Legends',
  'leagueclient.exe': 'League of Legends',
  'minecraft.exe': 'Minecraft',
  // M33: 'javaw.exe' on its own is NOT Minecraft — any Java app runs
  // on javaw (IDEs, servers, other games). It only counts as Minecraft
  // when the command line says so; see identifyGame below.
  'overwatch.exe': 'Overwatch 2',
  'apex.exe': 'Apex Legends',
  'r5apex.exe': 'Apex Legends',
  'gta5.exe': 'Grand Theft Auto V',
  'eldenring.exe': 'Elden Ring',
  'witcher3.exe': 'The Witcher 3',
  'cyberpunk2077.exe': 'Cyberpunk 2077',
  'rocketleague.exe': 'Rocket League',
  'pubg.exe': 'PUBG: Battlegrounds',
  'tslgame.exe': 'PUBG: Battlegrounds',
  'destiny2.exe': 'Destiny 2',
  'warzone.exe': 'Call of Duty: Warzone',
  'modernwarfare.exe': 'Call of Duty',
  'robloxplayerbeta.exe': 'Roblox',
  'amongus.exe': 'Among Us',
  'fallguys_client.exe': 'Fall Guys',
  'rust.exe': 'Rust',
  'terraria.exe': 'Terraria',
  'stardew valley.exe': 'Stardew Valley',
  'baldursgate3.exe': "Baldur's Gate 3",
  'bg3.exe': "Baldur's Gate 3",
  'hogwartslegacy.exe': 'Hogwarts Legacy',
  'red dead redemption 2.exe': 'Red Dead Redemption 2',
  'rdr2.exe': 'Red Dead Redemption 2',
  'fifa23.exe': 'FIFA 23',
  'fc24.exe': 'EA Sports FC 24',
  'fc25.exe': 'EA Sports FC 25',
  'nba2k24.exe': 'NBA 2K24',
  'nba2k25.exe': 'NBA 2K25',
};

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 15000 }, (err, stdout) => {
      resolve({ err, stdout: stdout || '' });
    });
  });
}

/**
 * Identify a game from a foreground process. `commandLine` is the
 * process's full command line (may be null when it could not be read).
 *
 * M33: javaw.exe is a generic Java runtime, not a game — it is only
 * "Minecraft (Java)" when the command line shows a Minecraft launch
 * (the Minecraft jar, its data folder, or a Minecraft system property).
 * Any other Java app, or a javaw with no readable command line, is not
 * identified at all — it must never inherit Minecraft's boost profile.
 */
function identifyGame(processName, commandLine) {
  if (!processName) return null;
  const lower = processName.toLowerCase();
  if (lower === 'javaw.exe') {
    const cmd = commandLine || '';
    if (/minecraft|net\.minecraft|mojang/i.test(cmd)) return 'Minecraft (Java)';
    return null;
  }
  return KNOWN_GAMES[lower] || null;
}

function parseVdf(text) {
  // Minimal VDF parser for libraryfolders.vdf: returns path values.
  const paths = [];
  const re = /"path"\s+"([^"]+)"/gi;
  let m;
  while ((m = re.exec(text))) paths.push(m[1].replace(/\\\\/g, '\\'));
  return paths;
}

function readAcf(file) {
  try {
    const t = fs.readFileSync(file, 'utf8');
    const name = /"name"\s+"([^"]+)"/i.exec(t);
    const appid = /"appid"\s+"(\d+)"/i.exec(t);
    const size = /"SizeOnDisk"\s+"(\d+)"/i.exec(t);
    return { name: name ? name[1] : path.basename(file), appid: appid ? appid[1] : null, sizeOnDisk: size ? parseInt(size[1], 10) : 0 };
  } catch (e) { return null; }
}

async function steamGames() {
  if (process.platform !== 'win32') return { available: false, reason: 'Steam library scan is a Windows feature.' };
  const { err, stdout } = await execFileP('reg', ['query', 'HKCU\\Software\\Valve\\Steam', '/v', 'SteamPath']);
  if (err) return { available: false, reason: 'Steam is not installed (no SteamPath in the registry).' };
  const m = /SteamPath\s+REG_SZ\s+(.+)/i.exec(stdout);
  if (!m) return { available: false, reason: 'Steam path could not be read.' };
  const steamPath = m[1].trim();
  const libs = [steamPath];
  try {
    const vdf = fs.readFileSync(path.join(steamPath, 'steamapps', 'libraryfolders.vdf'), 'utf8');
    libs.push(...parseVdf(vdf));
  } catch (e) { /* single-library install */ }
  const games = [];
  for (const lib of libs) {
    const appsDir = path.join(lib, 'steamapps');
    let files = [];
    try { files = fs.readdirSync(appsDir).filter((f) => /^appmanifest_\d+\.acf$/i.test(f)); } catch (e) { continue; }
    for (const f of files) {
      const g = readAcf(path.join(appsDir, f));
      if (g) games.push({ ...g, source: 'Steam' });
    }
  }
  return { available: true, games, steamPath };
}

function epicGames() {
  if (process.platform !== 'win32') return { available: false, reason: 'Epic library scan is a Windows feature.' };
  const dir = 'C:\\ProgramData\\Epic\\EpicGamesLauncher\\Data\\Manifests';
  let files = [];
  try { files = fs.readdirSync(dir).filter((f) => f.endsWith('.item')); } catch (e) {
    return { available: false, reason: 'Epic Games Launcher data not found.' };
  }
  const games = [];
  for (const f of files) {
    try {
      const j = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
      games.push({ name: j.DisplayName || j.AppName || f, appid: j.AppName || null, installLocation: j.InstallLocation || '', source: 'Epic' });
    } catch (e) { /* skip unreadable manifest */ }
  }
  return { available: true, games };
}

module.exports = { identifyGame, steamGames, epicGames, KNOWN_GAMES };
