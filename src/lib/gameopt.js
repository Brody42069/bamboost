'use strict';
/**
 * gameopt.js — Booster Prime-style game settings optimiser.
 *
 * Pick a game + a target FPS, BamBoost writes better graphics settings
 * into the game's OWN config files, shows exactly what changed, and
 * reverts with one click (the original is backed up and recorded in
 * Time Machine first).
 *
 * NO game hooking, no overlay injection, no memory editing — config
 * files only. That is the honest, visible way to do this, and it is why
 * the feature can exist without breaking the no-hook rule.
 *
 * The config map covers the most-played titles. Each entry lists the
 * config file path (with %LOCALAPPDATA% / %USERPROFILE% expanded at
 * runtime) and the settings to change per target. Only games actually
 * found installed on this PC are offered. A game whose config is not in
 * the map is reported as "not supported yet", never guessed at.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');

function expand(p) {
  return p
    .replace(/%LOCALAPPDATA%/gi, process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'))
    .replace(/%APPDATA%/gi, process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'))
    .replace(/%USERPROFILE%/gi, os.homedir())
    .replace(/%DOCUMENTS%/gi, path.join(os.homedir(), 'Documents'));
}

/**
 * Settings are key=value lines (ini / txt / cfg) unless the entry says
 * otherwise — Minecraft's options.txt uses key:value instead, and the
 * line editor handles both. A setting may name the INI `section` it
 * belongs under; a setting the file doesn't already have is only added
 * under its section, never appended at the end of the file (it would
 * land in the wrong section and the game would ignore it).
 * `low` = the value for the lowest-quality (fastest) preset,
 * `balanced` = the middle preset. The target FPS slider picks the preset:
 *   target >= 144 -> low preset (maximum speed)
 *   target >= 90  -> balanced preset
 *   target < 90   -> only resolution scale + shadows (gentle)
 */
const GAME_MAP = [
  {
    name: 'Fortnite', exe: 'FortniteClient-Win64-Shipping.exe',
    config: '%LOCALAPPDATA%/FortniteGame/Saved/Config/WindowsClient/GameUserSettings.ini',
    settings: [
      { key: 'sg.ResolutionQuality', low: '50.000000', balanced: '75.000000', gentle: '100.000000', section: 'ScalabilityGroups' },
      { key: 'sg.ViewDistanceQuality', low: '0', balanced: '1', gentle: '2', section: 'ScalabilityGroups' },
      { key: 'sg.ShadowQuality', low: '0', balanced: '1', gentle: '2', section: 'ScalabilityGroups' },
      { key: 'sg.PostProcessQuality', low: '0', balanced: '1', gentle: '2', section: 'ScalabilityGroups' },
      { key: 'sg.TextureQuality', low: '0', balanced: '1', gentle: '2', section: 'ScalabilityGroups' },
      { key: 'sg.EffectsQuality', low: '0', balanced: '1', gentle: '2', section: 'ScalabilityGroups' },
      { key: 'sg.FoliageQuality', low: '0', balanced: '1', gentle: '2', section: 'ScalabilityGroups' },
      { key: 'sg.AntiAliasingQuality', low: '0', balanced: '1', gentle: '2', section: 'ScalabilityGroups' },
    ],
  },
  {
    name: 'Minecraft (Java)', exe: 'javaw.exe',
    config: '%APPDATA%/.minecraft/options.txt',
    // options.txt is colon-separated (key:value), and the keys/values below
    // are the real ones from the file (Minecraft Wiki): graphicsMode 0=Fast
    // 1=Fancy 2=Fabulous, particles 0=All 1=Decreased 2=Minimal, maxFps
    // 10-260 (260 = unlimited), renderClouds/entityShadows true/false.
    // The old map used keys this file never had (graphics, clouds) and
    // words the game cannot parse (fast/minimal) — those edits never landed.
    settings: [
      { key: 'renderDistance', low: '6', balanced: '10', gentle: '12' },
      { key: 'graphicsMode', low: '0', balanced: '0', gentle: '1' },
      { key: 'particles', low: '2', balanced: '1', gentle: '0' },
      { key: 'maxFps', low: '260', balanced: '260', gentle: '260' },
      { key: 'renderClouds', low: 'false', balanced: 'false', gentle: 'true' },
      { key: 'entityShadows', low: 'false', balanced: 'false', gentle: 'true' },
    ],
  },
  {
    name: 'Counter-Strike 2', exe: 'cs2.exe',
    config: '%USERPROFILE%/Saved Games/Counter-Strike Global Offensive/cs2/video.txt',
    settings: [
      { key: 'setting.mat_antialias', low: '0', balanced: '2', gentle: '4' },
      { key: 'setting.gpu_mem_level', low: '0', balanced: '1', gentle: '2' },
      { key: 'setting.mat_queue_mode', low: '2', balanced: '2', gentle: '2' },
    ],
  },
  {
    name: 'Apex Legends', exe: 'r5apex.exe',
    config: '%USERPROFILE%/Saved Games/Respawn/Apex/local/videoconfig.txt',
    settings: [
      { key: 'setting.csm_enabled', low: '0', balanced: '0', gentle: '1' },
      { key: 'setting.r_lod_switch_scale', low: '0.4', balanced: '0.6', gentle: '1' },
      { key: 'setting.dvs_enable', low: '0', balanced: '0', gentle: '1' },
      { key: 'setting.mat_antialias', low: '0', balanced: '2', gentle: '4' },
    ],
  },
  {
    name: 'Rocket League', exe: 'RocketLeague.exe',
    config: '%USERPROFILE%/Documents/My Games/Rocket League/TAGame/Config/TASystemSettings.ini',
    settings: [
      { key: 'DynamicLights', low: 'False', balanced: 'True', gentle: 'True', section: 'SystemSettings' },
      { key: 'MotionBlur', low: 'False', balanced: 'False', gentle: 'True', section: 'SystemSettings' },
      { key: 'AmbientOcclusion', low: 'False', balanced: 'False', gentle: 'True', section: 'SystemSettings' },
      { key: 'DepthOfField', low: 'False', balanced: 'False', gentle: 'True', section: 'SystemSettings' },
      { key: 'Bloom', low: 'False', balanced: 'False', gentle: 'True', section: 'SystemSettings' },
    ],
  },
  {
    name: 'League of Legends', exe: 'LeagueClient.exe',
    config: '%USERPROFILE%/Documents/League of Legends/Config/game.cfg',
    settings: [
      { key: 'Shadows', low: '0', balanced: '1', gentle: '2' },
      { key: 'EffectsQuality', low: '0', balanced: '1', gentle: '2' },
      { key: 'EnvironmentQuality', low: '0', balanced: '1', gentle: '2' },
      { key: 'CharacterQuality', low: '0', balanced: '1', gentle: '2' },
    ],
  },
  {
    name: 'Grand Theft Auto V', exe: 'GTA5.exe',
    config: '%USERPROFILE%/Documents/Rockstar Games/GTA V/settings.xml',
    settings: [], // XML — handled by targeted line edits below
    xml: [
      { tag: 'ShadowQuality', low: '0', balanced: '1', gentle: '2' },
      { tag: 'ReflectionQuality', low: '0', balanced: '1', gentle: '2' },
      { tag: 'GrassQuality', low: '0', balanced: '1', gentle: '2' },
      { tag: 'ParticleQuality', low: '0', balanced: '1', gentle: '2' },
    ],
  },
  {
    name: 'Valorant', exe: 'VALORANT-Win64-Shipping.exe',
    config: '%LOCALAPPDATA%/VALORANT/Saved/Config/Windows/GameUserSettings.ini',
    settings: [
      { key: 'sg.ResolutionQuality', low: '50.000000', balanced: '75.000000', gentle: '100.000000', section: 'ScalabilityGroups' },
      { key: 'sg.ShadowQuality', low: '0', balanced: '1', gentle: '2', section: 'ScalabilityGroups' },
      { key: 'sg.PostProcessQuality', low: '0', balanced: '1', gentle: '2', section: 'ScalabilityGroups' },
      { key: 'sg.EffectsQuality', low: '0', balanced: '1', gentle: '2', section: 'ScalabilityGroups' },
      { key: 'sg.AntiAliasingQuality', low: '0', balanced: '1', gentle: '2', section: 'ScalabilityGroups' },
    ],
  },
  {
    name: 'Elden Ring', exe: 'eldenring.exe',
    config: '%APPDATA%/EldenRing/GraphicsConfig.xml',
    settings: [],
    xml: [
      { tag: 'ShadowQuality', low: 'LOW', balanced: 'MEDIUM', gentle: 'HIGH' },
      { tag: 'EffectsQuality', low: 'LOW', balanced: 'MEDIUM', gentle: 'HIGH' },
      { tag: 'ShaderQuality', low: 'LOW', balanced: 'MEDIUM', gentle: 'HIGH' },
      { tag: 'Antialiasing', low: 'OFF', balanced: 'ON', gentle: 'ON' },
    ],
  },
  {
    name: 'Cyberpunk 2077', exe: 'Cyberpunk2077.exe',
    config: '%USERPROFILE%/Saved Games/CD Projekt Red/Cyberpunk 2077/UserSettings.json',
    settings: [], // JSON — handled by key edits below
    json: [
      { path: 'graphics.quality.shadows', low: 'Low', balanced: 'Medium', gentle: 'High' },
      { path: 'graphics.quality.reflections', low: 'Low', balanced: 'Medium', gentle: 'High' },
      { path: 'graphics.quality.ambientOcclusion', low: 'Low', balanced: 'Medium', gentle: 'High' },
      { path: 'graphics.quality.antialiasing', low: 'Off', balanced: 'Medium', gentle: 'High' },
    ],
  },
];

/** Which mapped games are actually installed (config file exists). */
function supportedGames() {
  return GAME_MAP.map((g) => {
    const configPath = expand(g.config);
    return { name: g.name, exe: g.exe, configPath, installed: fs.existsSync(configPath) };
  });
}

function presetFor(targetFps) {
  if (targetFps >= 144) return 'low';
  if (targetFps >= 90) return 'balanced';
  return 'gentle';
}

function applyLineEdits(text, settings, preset) {
  const changes = [];
  const skipped = [];
  const lines = text.split(/\r?\n/);
  const seen = new Set();
  const out = lines.map((line) => {
    for (const s of settings) {
      // Lines are key=value (INI) or key:value (Minecraft options.txt).
      // The separator found in the file is kept, so the game still reads it.
      const m = new RegExp(`^\\s*${s.key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*([=:])`, 'i').exec(line);
      if (m) {
        seen.add(s.key);
        const before = line.trim();
        const after = `${s.key}${m[1]}${s[preset]}`;
        if (before !== after) changes.push({ key: s.key, from: before, to: after });
        return after;
      }
    }
    return line;
  });
  // A key the file does not already contain is only added when we know
  // the section it belongs under (inserted right under that heading, or
  // under a new heading of its own at the end of the file). A key with
  // no known section is reported as skipped, never appended at the end
  // of the file where it would land in the wrong section and be ignored
  // while the UI claimed it changed.
  const bySection = new Map();
  for (const s of settings) {
    if (seen.has(s.key)) continue;
    if (s.section) {
      if (!bySection.has(s.section)) bySection.set(s.section, []);
      bySection.get(s.section).push(s);
    } else {
      skipped.push({ key: s.key, reason: 'Not already in the config file, and no section is known for it — left alone rather than appended where the game would ignore it.' });
    }
  }
  for (const [section, ss] of bySection) {
    const headerRe = new RegExp(`^\\s*\\[${section.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\]\\s*$`, 'i');
    const idx = out.findIndex((l) => headerRe.test(l));
    const insert = ss.map((s) => `${s.key}=${s[preset]}`);
    if (idx >= 0) out.splice(idx + 1, 0, ...insert);
    else out.push(`[${section}]`, ...insert);
    for (const s of ss) changes.push({ key: s.key, from: '(not set)', to: `${s.key}=${s[preset]}` });
  }
  return { text: out.join('\n'), changes, skipped };
}

function applyXmlEdits(text, xmlSettings, preset) {
  const changes = [];
  let out = text;
  for (const s of xmlSettings) {
    const esc = s.tag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const forms = [
      // GTA V: <ShadowQuality value="2" /> — attribute form.
      new RegExp(`(<${esc}\\b[^>]*?\\bvalue\\s*=\\s*")([^"]*)(")`, 'i'),
      new RegExp(`(<${esc}\\b[^>]*?\\bvalue\\s*=\\s*')([^']*)(')`, 'i'),
      // Elden Ring: <ShadowQuality>LOW</ShadowQuality> — element-text form.
      new RegExp(`(<${esc}>)([^<]*)(</${esc}>)`, 'i'),
    ];
    for (const re of forms) {
      const m = re.exec(out);
      if (!m) continue;
      if (m[2] !== s[preset]) changes.push({ key: s.tag, from: m[2], to: s[preset] });
      out = out.replace(re, (match, p1, p2, p3) => p1 + s[preset] + p3);
      break;
    }
  }
  return { text: out, changes };
}

function setJsonPath(obj, dotted, value) {
  const parts = dotted.split('.');
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    if (cur[parts[i]] == null || typeof cur[parts[i]] !== 'object') cur[parts[i]] = {};
    cur = cur[parts[i]];
  }
  cur[parts[parts.length - 1]] = value;
}
function getJsonPath(obj, dotted) {
  const parts = dotted.split('.');
  let cur = obj;
  for (const p of parts) { if (cur == null) return undefined; cur = cur[p]; }
  return cur;
}

/** Apply a target-FPS optimisation to a game. Backs up the original first. */
function apply(store, gameName, targetFps, userDataDir) {
  const game = GAME_MAP.find((g) => g.name === gameName);
  if (!game) return { ok: false, error: `${gameName} is not in the supported map yet — BamBoost never guesses at a game's config.` };
  const configPath = expand(game.config);
  if (!fs.existsSync(configPath)) return { ok: false, error: `${gameName} does not look installed on this PC (no config at ${configPath}).` };
  const preset = presetFor(targetFps);
  let text;
  let encoding = 'utf8';
  try {
    // Elden Ring's GraphicsConfig.xml is UTF-16 (its own declaration says
    // so). Reading it as UTF-8 would garble every line and no edit would
    // ever match, so detect the UTF-16LE byte-order mark and decode it —
    // and write it back in the same encoding.
    const raw = fs.readFileSync(configPath);
    if (raw[0] === 0xFF && raw[1] === 0xFE) {
      encoding = 'utf16le';
      text = raw.toString('utf16le');
      if (text.charCodeAt(0) === 0xFEFF) text = text.slice(1);
    } else {
      text = raw.toString('utf8');
    }
  } catch (e) { return { ok: false, error: 'Could not read the config file: ' + e.message }; }
  // M38: the backup is made only AFTER the config validates and there
  // is something to change. The old code backed up first, so an invalid
  // config (or one that already matched) left an orphan backup behind.
  let result;
  if (game.json) {
    let json;
    try { json = JSON.parse(text); } catch (e) { return { ok: false, error: 'Config file is not valid JSON — left untouched.' }; }
    const changes = [];
    for (const s of game.json) {
      const before = getJsonPath(json, s.path);
      if (before !== s[preset]) changes.push({ key: s.path, from: String(before ?? '(not set)'), to: s[preset] });
      setJsonPath(json, s.path, s[preset]);
    }
    result = { text: JSON.stringify(json, null, 2), changes };
  } else if (game.xml) {
    result = applyXmlEdits(text, game.xml, preset);
  } else {
    result = applyLineEdits(text, game.settings, preset);
  }
  if (!result.changes.length) {
    const skipped = result.skipped || [];
    if (skipped.length) {
      return { ok: true, game: gameName, targetFps, preset, changes: [], skipped, note: `No settings changed — ${skipped.length} setting(s) were not already in the config file and were left alone (${skipped.map((s) => s.key).join(', ')}). The settings that were already there already match this target.` };
    }
    return { ok: true, game: gameName, targetFps, preset, changes: [], skipped: [], note: 'Your settings already match this target — nothing changed.' };
  }
  // M38: back up the original only now — the config is valid and there
  // are real changes to write. (The old code backed up before
  // validation, orphaning a backup on every invalid or unchanged file.)
  const backupDir = path.join(userDataDir, 'gameopt-backups');
  fs.mkdirSync(backupDir, { recursive: true });
  const backupId = Date.now().toString(36) + '-' + gameName.replace(/[^a-z0-9]/gi, '').toLowerCase();
  const backupPath = path.join(backupDir, backupId + path.extname(configPath));
  try {
    fs.copyFileSync(configPath, backupPath);
  } catch (e) { return { ok: false, error: 'Could not back up the config file, so nothing was changed: ' + e.message }; }
  try {
    const toWrite = encoding === 'utf16le' ? Buffer.from('\uFEFF' + result.text, 'utf16le') : result.text;
    fs.writeFileSync(configPath, toWrite, 'utf8');
  } catch (e) {
    // N30: the backup was made before the write, so a failed write
    // used to leave it in gameopt-backups with NO record pointing at
    // it — invisible in the UI, unrestorable from it. The backup is
    // still the only good copy if the write failed halfway, so it is
    // RECORDED (flagged failed) instead of deleted: it shows in the
    // records list with the existing Revert button, which restores it.
    const failedRecord = { game: gameName, appliedAt: new Date().toISOString(), targetFps, preset, changes: result.changes, skipped: result.skipped || [], backupId, backupPath, configPath, failed: true, error: e.message };
    store.data.gameopt = store.data.gameopt || { records: [] };
    const failedRecords = store.data.gameopt.records || [];
    failedRecords.unshift(failedRecord);
    store.data.gameopt.records = failedRecords.slice(0, 50);
    store.save();
    store.addEvent('action', `Game settings optimisation failed: ${gameName}`, `The write failed (${e.message}). The original config was backed up first and is recorded here — Revert restores it.`, 'warning');
    return { ok: false, error: 'Could not write the config file: ' + e.message + ' The original was backed up and is recorded, so Revert can restore it.' };
  }
  const record = { game: gameName, appliedAt: new Date().toISOString(), targetFps, preset, changes: result.changes, skipped: result.skipped || [], backupId, backupPath, configPath };
  // M38: older saves may not have a gameopt section at all — default
  // it instead of throwing on store.data.gameopt.records.
  store.data.gameopt = store.data.gameopt || { records: [] };
  const records = store.data.gameopt.records || [];
  records.unshift(record);
  store.data.gameopt.records = records.slice(0, 50);
  store.save();
  const skippedNote = (result.skipped || []).length ? ` Left alone (not already in the file): ${(result.skipped || []).map((s) => s.key).join(', ')}.` : '';
  store.addEvent('action', `Game settings optimised: ${gameName} → ${targetFps} FPS target (${preset} preset)`,
    result.changes.map((c) => `${c.key}: ${c.from} → ${c.to}`).join('; ') + skippedNote, 'success');
  return { ok: true, ...record };
}

/** One-click revert: restore the backed-up original. */
function revert(store, backupId) {
  // M38: older saves may not have a gameopt section — default it.
  const records = (store.data.gameopt || {}).records || [];
  const rec = records.find((r) => r.backupId === backupId);
  if (!rec) return { ok: false, error: 'No backup found for that optimisation.' };
  try {
    fs.copyFileSync(rec.backupPath, rec.configPath);
  } catch (e) { return { ok: false, error: 'Could not restore the backup: ' + e.message }; }
  store.data.gameopt = store.data.gameopt || { records: [] };
  store.data.gameopt.records = records.filter((r) => r.backupId !== backupId);
  store.save();
  store.addEvent('action', `Game settings reverted: ${rec.game}`, 'Original config restored from backup.', 'success');
  return { ok: true, game: rec.game };
}

module.exports = { supportedGames, apply, revert, presetFor, GAME_MAP, applyLineEdits, applyXmlEdits };
