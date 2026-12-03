'use strict';
/**
 * main.js — BamBoost Electron main process.
 *
 * Responsibilities:
 *  - Create the app window (Nebula Dark, frosted-glass UI lives in the renderer).
 *  - Own the local data store (Time Machine events, Impact counters, Discoveries).
 *  - Expose REAL system operations to the renderer through a small, safe IPC
 *    surface (see preload.js). The renderer can never touch Node directly.
 *  - Enforce the hard protection rules: protected system processes can never
 *    be killed, suspended or deprioritised from the UI, no matter what the
 *    renderer asks for.
 *
 * Privacy: BamBoost makes no network requests of its own. No analytics,
 * no trackers, no phoning home. Everything stays on this PC.
 */

const { app, BrowserWindow, ipcMain, shell, dialog, Tray, nativeImage, powerMonitor } = require('electron');
const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');

const { Store } = require('./lib/store');
const telemetry = require('./lib/telemetry');
const powershell = require('./lib/powershell');
const runPs = powershell.runPs;
const startup = require('./lib/startup');
const coach = require('./lib/coach');
const security = require('./lib/security');
const programs = require('./lib/programs');
const gaming = require('./lib/gaming');
const { computeScore, computeMood } = require('./lib/score');
const procInfo = require('./lib/process-info');
const { DownloadsWatcher, FolderGuard } = require('./lib/watcher');
const cleanup = require('./lib/cleanup');
const filescan = require('./lib/filescan');
const updates = require('./lib/updates');
const idle = require('./lib/idle');
const idlecleanup = require('./lib/idlecleanup');
const healthReport = require('./lib/health-report');
const undo = require('./lib/undo');
const autopilot = require('./lib/autopilot');
const games = require('./lib/games');
const battery = require('./lib/battery');
const privacy = require('./lib/privacy');
const winget = require('./lib/winget');
const rescue = require('./lib/rescue');
const debloat = require('./lib/debloat');
const extensions = require('./lib/extensions');
const usage = require('./lib/usage');
const breach = require('./lib/breach');
const lan = require('./lib/lan');
const backup = require('./lib/backup');
const staging = require('./lib/staging');
const family = require('./lib/family');
const tabs = require('./lib/tabs');
const selfheal = require('./lib/selfheal');
const behavioral = require('./lib/behavioral');
const canary = require('./lib/canary');
// The 25 ideas (P0/P1/P2)
const crash = require('./lib/crash');
const ssd = require('./lib/ssd');
const capsule = require('./lib/capsule');
const ram = require('./lib/ram');
const reputation = require('./lib/reputation');
const gamedoctor = require('./lib/gamedoctor');
const miccam = require('./lib/miccam');
const wifi = require('./lib/wifi');
const photos = require('./lib/photos');
const recovery = require('./lib/recovery');
const report = require('./lib/report');
const clipboard = require('./lib/clipboard');
const hibernate = require('./lib/hibernate');
const smarthibernation = require('./lib/smarthibernation');
const hibernationcheck = require('./lib/hibernationcheck');
const fan = require('./lib/fan');
const installers = require('./lib/installers');
const contextmenu = require('./lib/contextmenu');
const profiledoctor = require('./lib/profiledoctor');
const profiledoctorScheduled = require('./lib/profiledoctor-scheduled');
const energy = require('./lib/energy');
const powerprofiles = require('./lib/powerprofiles');
const gameprofiles = require('./lib/gameprofiles');
const rollback = require('./lib/rollback');
const focus = require('./lib/focus');
const threatdigest = require('./lib/threatdigest');
const ports = require('./lib/ports');
const usb = require('./lib/usb');
const cfaprompt = require('./lib/cfaprompt');
const usbguard = require('./lib/usbguard');
const languard = require('./lib/languard');
const guarddigest = require('./lib/guarddigest');
// Part 2 — AI optimization (Brody's actual use)
const aimode = require('./lib/aimode');
const vram = require('./lib/vram');
const models = require('./lib/models');
const standby = require('./lib/standby');
const mempressure = require('./lib/mempressure');
const governor = require('./lib/governor');
const storage = require('./lib/storage');
// Part 3 — BamShield Engine
const engine = require('./lib/engine');
// Control Centre + top 8 missing features (2026-11-24)
const controlcentre = require('./lib/controlcentre');
const sleepmode = require('./lib/sleepmode');
const respguard = require('./lib/respguard');
const remediation = require('./lib/remediation');
const realbackup = require('./lib/realbackup');
const banking = require('./lib/banking');
const breachmail = require('./lib/breachmail');
const gameopt = require('./lib/gameopt');
const shredder = require('./lib/shredder');
const tamper = require('./lib/tamper');
const cloudrep = require('./lib/cloudrep');
// --- Batch 3: AI Threat Shield + next wave + Repair Centre + updater ---
const modelintake = require('./lib/modelintake');
const agentguard = require('./lib/agentguard');
const scamcheck = require('./lib/scamcheck');
const recall = require('./lib/recall');
const hardware = require('./lib/hardware');
const predictive = require('./lib/predictive');
const gamelauncher = require('./lib/gamelauncher');
const parental = require('./lib/parental');
const routerscan = require('./lib/routerscan');
const { buildTrayMenu, loadTrayIcon } = require('./lib/tray-menu'); // v1.2.2: tray context menu (extracted for testing)
const appUpdaterLib = require('./lib/app-updater'); // v1.2.2: one-click updates (electron-updater + GitHub Releases + NSIS)
const widget = require('./lib/widget');
const repair = require('./lib/repair');
const repaircentre = require('./lib/repaircentre');
const repairqueue = require('./lib/repairqueue');
// --- Batch 5: mandatory sign-in, local scrypt auth + cloud-ready client ---
const auth = require('./lib/auth');
const authStore = require('./lib/authStore');
const authClient = require('./lib/authClient');
const loginLimiter = auth.createRateLimiter({ maxAttempts: 5, windowMs: 60 * 1000 });

// --- v1.2.3: startup hardening -------------------------------------------
// Brody's PC ran v1.2.2 with no window and no tray icon — only a Task
// Manager process. Two causes were found in the code:
//   (a) nothing in the startup path caught errors, so any throw before
//       createWindow() left the app alive, invisible, and silent;
//   (b) the installed copy and the portable copy share %APPDATA%\bamboost,
//       so the installer could launch a second invisible process while
//       the old one kept running.
// The fixes: a startup log (startup.log in userData), per-step guards so
// the window is always attempted, a single-instance lock, and a tray
// failure that falls back to showing the window.
const startupLog = require('./lib/startup-log');
try {
  startupLog.init(app.getPath('userData'));
} catch (e) { /* logging must never block startup */ }
startupLog.log('process', 'process start (v' + app.getVersion() + ', packaged=' + app.isPackaged + ', execPath=' + process.execPath + ')');

// Single-instance lock: one BamBoost at a time, whichever copy started
// first. A second launch quits at once; the running copy shows its
// window via the 'second-instance' event below.
let gotSingleInstanceLock = true;
try {
  gotSingleInstanceLock = app.requestSingleInstanceLock();
} catch (e) {
  startupLog.log('instance', 'requestSingleInstanceLock threw: ' + (e && e.message ? e.message : String(e)) + ' — continuing without a lock');
  gotSingleInstanceLock = true;
}
if (!gotSingleInstanceLock) {
  startupLog.log('instance', 'another BamBoost is already running — this copy quits, the running one will show its window');
  app.quit();
} else {
  app.on('second-instance', () => {
    startupLog.log('instance', 'second instance started — focusing the running window');
    showWindowSafely('second-instance');
  });
}

// Last-resort net: an uncaught error anywhere in the main process is
// logged to startup.log and the window is (re)shown, so the app can
// never again sit invisible with no error and no way in. Recovery
// attempts are capped and spaced out so a repeatedly-throwing startup
// cannot hot-loop.
let crashRecoveryTries = 0;
let lastCrashRecoveryAt = 0;
function recoverFromCrash(context, err) {
  const detail = err && err.stack ? String(err.stack) : String(err);
  startupLog.log('crash', context + ': ' + detail);
  const now = Date.now();
  if (crashRecoveryTries >= 3 || now - lastCrashRecoveryAt < 5000) return;
  crashRecoveryTries++;
  lastCrashRecoveryAt = now;
  showWindowSafely('crash-recovery');
}
process.on('uncaughtException', (err) => { try { recoverFromCrash('UNCAUGHT EXCEPTION', err); } catch (e) { /* never throw from the handler */ } });
process.on('unhandledRejection', (reason) => { try { recoverFromCrash('UNHANDLED REJECTION', reason); } catch (e) { /* never throw from the handler */ } });

let store = null;
let appUpdater = null; // v1.2.2: one-click updater (created in whenReady, once the store exists)
let mainWindow = null;
let widgetWindow = null;
let tray = null;
let trayMenu = null; // v1.2.2: module-level ref so the tray menu can't be dropped
let isQuitting = false;
let downloadsWatcher = null;
let folderGuard = null;
// M71: when a disallowed process was last reported on the timeline, per
// exe. The 20-second enforcement loop used to add a Time Machine event
// on EVERY tick while the process kept respawning — one entry per exe
// per 10 minutes is enough to know it happened, without flooding the
// timeline. (The kill itself still runs every tick.)
const lastDisallowedEventAt = new Map();
const DISALLOWED_EVENT_COOLDOWN_MS = 10 * 60 * 1000;
let respGuardTimer = null;
let sleepTimer = null;
let ccTimer = null;
let lolbinTimer = null;
let parentalTimer = null;
let remediationWatchers = [];

/* ------------------------------------------------------------------ */
/* Discovery catalogue — cosmetic/advanced rewards only.              */
/* Protection and performance features are NEVER locked.              */
/* ------------------------------------------------------------------ */
const DISCOVERIES = {
  'first-why': { name: 'Curious Mind', desc: 'You asked "Why is this running?" for the first time.' },
  'memory-detective': { name: 'Memory Detective', desc: 'You found the heaviest process on your PC.' },
  'startup-investigator': { name: 'Startup Investigator', desc: 'You disabled a startup item.' },
  'system-historian': { name: 'System Historian', desc: 'You explored the Time Machine timeline.' },
  'security-analyst': { name: 'Security Analyst', desc: 'You ran a ThreatDNA scan.' },
  'game-booster': { name: 'Game Booster', desc: 'You ran Boost Mode for the first time.' },
  'coach-listener': { name: 'Coach Listener', desc: 'You followed a BamCoach recommendation.' },
  'impact-watcher': { name: 'Impact Watcher', desc: 'You checked what BamBoost has done for you.' },
};

function unlock(id) {
  if (!store) return { newly: false };
  const newly = store.unlockDiscovery(id);
  if (newly) {
    store.addEvent('action', `Discovery unlocked: ${DISCOVERIES[id].name}`, DISCOVERIES[id].desc, 'success');
  }
  return { newly, discovery: DISCOVERIES[id] };
}

function sendToRenderer(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

// Poll mode: 'fast' = window visible, 'slow' = minimized / tray.
// The renderer reads it via the app:poll-mode event (2 s vs 30 s
// refresh). The main process tracks it too, so its own loops can go
// genuinely quiet while hidden — before this fix (2026-11-27) only
// the renderer slowed down and respGuard / game detection kept firing
// at full rate while the window was hidden.
let pollMode = 'fast';
function setPollMode(mode) {
  pollMode = mode;
  sendToRenderer('app:poll-mode', mode);
}

/**
 * Adaptive polling tiers (perf sprint, 2026-12-02). The loops below
 * were already 'fast' (window visible) vs 'slow' (hidden/minimised)
 * since v1.2.4; the tiers below add what that split missed: the
 * machine's own state. 'slow' now also covers on-battery and idle,
 * and 'deep' covers hidden AND idle — nobody is at the machine, so
 * the guards can wait longer between samples. Nothing here spawns a
 * process: powerMonitor reads are in-process Electron calls, and a
 * failure reads as "not idle / on AC" (fail-open — the loops stay at
 * full rate rather than going quiet on a misread).
 */
let powerOnBattery = false;
function idleSeconds() {
  try { return powerMonitor.getSystemIdleTime(); } catch (e) { return 0; }
}
function pollTier() {
  const idle = idleSeconds();
  if (pollMode === 'slow' && idle >= 600) return 'deep';
  if (pollMode === 'slow' || powerOnBattery || idle >= 300) return 'slow';
  return 'fast';
}
function trackPowerState() {
  // Called once the app is ready (powerMonitor is only reliable after
  // that). The listeners keep powerOnBattery current without polling.
  try { powerOnBattery = powerMonitor.isOnBatteryPower(); } catch (e) { powerOnBattery = false; }
  try {
    powerMonitor.on('on-battery', () => { powerOnBattery = true; });
    powerMonitor.on('on-ac', () => { powerOnBattery = false; });
  } catch (e) { /* power events unavailable — tier falls back to window/idle only */ }
}

/**
 * guarded(fn) — overlap guard for async interval callbacks (perf fix,
 * 2026-11-27). A slow run (a powershell spawn outliving its interval)
 * used to let the next run start on top of it, so spawns piled up
 * until the laptop froze. Now a run that is still in flight is simply
 * skipped — never queued, never doubled. No interval below may call
 * setInterval with a bare async callback; wrap it in guarded().
 */
function guarded(fn) {
  let busy = false;
  const wrapped = async (...args) => {
    if (busy) return;
    busy = true;
    try { await fn(...args); } finally { busy = false; }
  };
  wrapped.isBusy = () => busy;
  return wrapped;
}

// v1.2.3: show the window without ever letting a failure in the
// attempt itself throw back at the caller (used by the tray fallback,
// the second-instance handler and the crash-recovery net).
function showWindowSafely(context) {
  try { showWindow(); } catch (e) {
    startupLog.log('window', 'showWindow failed (' + context + '): ' + (e && e.message ? e.message : String(e)));
  }
}

function createTray() {
  if (tray) return;
  let icon = null;
  try {
    // Icon from bytes (see src/lib/tray-menu.js): never a bare path, with
    // fallbacks, so the tray is never half-initialised.
    icon = loadTrayIcon(path.join(__dirname, '..', 'assets'), process.platform);
  } catch (e) {
    icon = null;
    startupLog.log('tray', 'loadTrayIcon threw: ' + (e && e.message ? e.message : String(e)));
  }
  if (!icon || icon.isEmpty()) {
    // An invisible tray icon is as bad as no tray at all: once the
    // window is hidden there is no way back in. Log it loudly and fall
    // back to the window instead of creating a tray nobody can see.
    startupLog.log('tray', 'FAILED: no usable tray icon — showing the main window instead (see startup.log)');
    tray = null;
    showWindowSafely('tray-no-icon');
    return;
  }
  try {
    tray = new Tray(icon);
    tray.setToolTip('BamBoost — Know What\'s Happening');
    // The menu lives in its own module so it can be unit-tested, and the
    // reference is kept at module level so nothing can drop it.
    rebuildTrayMenu(null);
    // Fallback path: if the menu was never attached (the v1.2.2 bug —
    // icon present, no menu on right-click), Electron DOES emit the
    // 'right-click' event, so pop the menu up explicitly. When a menu IS
    // attached, Windows never emits this event, so this cannot double-show.
    tray.on('right-click', () => {
      try { tray.popUpContextMenu(trayMenu); }
      catch (e) { console.error('[bamboost] tray right-click menu failed:', e.message); }
    });
    tray.on('click', () => showWindow());
    startupLog.log('tray', 'tray ready, menu: ' + trayMenu.items.map((i) => i.label || i.type).join(', '));
  } catch (e) {
    startupLog.log('tray', 'FAILED: ' + (e && e.message ? e.message : String(e)) + ' — showing the main window instead so there is always a way in');
    tray = null;
    showWindowSafely('tray-failed');
  }
}

function showWindow() {
  if (!mainWindow) { createWindow(); return; }
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
  setPollMode('fast');
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 800,
    minWidth: 1024,
    minHeight: 640,
    backgroundColor: '#0C1018',
    title: 'BamBoost',
    icon: path.join(__dirname, '..', 'assets', 'icon-256.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      // M67: sandboxed — the preload only uses contextBridge/ipcRenderer,
      // which still work under a sandbox (verified: window.bam loads).
      sandbox: true,
    },
  });
  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  startupLog.log('window', 'window created (visible=' + mainWindow.isVisible() + ')');
  mainWindow.once('show', () => startupLog.log('window', 'window shown'));
  // Close to tray: BamBoost keeps watching quietly instead of quitting.
  mainWindow.on('close', (e) => {
    if (!isQuitting) {
      if (!tray) {
        // v1.2.3: no tray to hide into — closing must really quit, or
        // the app becomes an invisible Task Manager ghost with no way
        // back in (the v1.2.2 failure mode on Brody's PC).
        startupLog.log('window', 'close with no tray — letting the window close for real (app will quit)');
        return;
      }
      e.preventDefault();
      mainWindow.hide();
      setPollMode('slow');
      if (tray) tray.displayBalloon({
        title: 'BamBoost is still running',
        content: 'Click the tray icon to open it again. Telemetry polling drops to every 30 seconds while hidden.',
      });
    }
  });
  mainWindow.on('closed', () => { mainWindow = null; });
  // Lightweight by design: slow polling while minimized.
  mainWindow.on('minimize', () => setPollMode('slow'));
  mainWindow.on('restore', () => setPollMode('fast'));
  mainWindow.on('show', () => setPollMode('fast'));
  createTray();
}

app.on('before-quit', () => {
  isQuitting = true;
  // Perf fix 2026-11-27: release both persistent shells so the app
  // leaves no powershell.exe behind on quit.
  try { telemetry.stopPersistentShell(); } catch (e) { /* best-effort */ }
  try { powershell.stop(); } catch (e) { /* best-effort */ }
});

/* ------------------------------------------------------------------ */
/* App lifecycle + Time Machine launch diffs                          */
/* ------------------------------------------------------------------ */
/* ---------------- Behavioral shield + canary trip handling -------- */

/** Score a folder-guard burst as a possible ransomware event. */
async function handleBurst(burst) {
  // Behavioural shield toggle (Control Centre): off means bursts are only
  // logged by the folder guard, never scored or acted on.
  if (store.data.settings.behavioralShield === false) return;
  const changes = (folderGuard ? folderGuard.recentChanges(15) : [])
    .concat((burst.touchedFiles || []).map((t) => ({ ts: Date.now(), dir: burst.dir, file: t.file, event: t.event })));
  // A canary trip is an attack by definition — even a single touch counts.
  const canaryTouched = changes.filter((c) => canary.isCanary(c.file));
  const score = behavioral.scoreChanges(changes);
  if (!score.isAttack && !canaryTouched.length) return;
  const reasons = [...score.reasons];
  if (canaryTouched.length) reasons.unshift(`Canary tripwire touched: ${canaryTouched.map((c) => c.file).join(', ')}`);
  const suspect = await behavioral.identifySuspect();
  const incident = {
    id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
    ts: new Date().toISOString(),
    dir: burst.dir,
    reasons,
    touchedFiles: [...new Set(changes.map((c) => c.file))].slice(0, 100),
    canaryTrip: canaryTouched.length > 0,
    suspect: suspect.available && suspect.suspects.length ? suspect.suspects[0] : null,
    suspects: suspect.available ? suspect.suspects : [],
    suspectNote: suspect.available
      ? (suspect.suspects.length
        ? 'Suspect identified by disk-write volume over 2 seconds — evidence, not certainty.'
        : 'No process was writing heavily in the 2 seconds after the burst — the culprit may have finished, or writes went elsewhere.')
      : ('Could not measure disk writers: ' + (suspect.reason || 'unknown')),
    actions: [],
    restored: [],
  };
  store.data.shieldIncidents.unshift(incident);
  store.data.shieldIncidents = store.data.shieldIncidents.slice(0, 20);
  store.save();
  store.addEvent('threat', incident.canaryTrip ? 'CANARY TRIP — possible ransomware' : 'Possible ransomware burst detected',
    `${reasons.join('; ')}. ${incident.suspect ? 'Suspect: ' + incident.suspect.name + ' (PID ' + incident.suspect.pid + ', wrote ' + Math.round(incident.suspect.bytesWrittenIn2s / 1024 / 1024) + ' MB in 2s).' : incident.suspectNote}`,
    'danger');
  sendToRenderer('shield:incident', incident);
  // Canary auto-kill: only if the user explicitly enabled it in advance.
  if (incident.canaryTrip && store.data.canaryAutoKill && incident.suspect) {
    await killSuspect(incident, incident.suspect, 'Canary trip — auto-kill was enabled by the user.');
  }
}

/** Kill a suspected ransomware process (protection enforced, logged). */
async function killSuspect(incident, suspect, why) {
  if (!suspect || !suspect.pid) return { ok: false, error: 'No suspect process to kill.' };
  const name = (suspect.name || '').toLowerCase();
  if (procInfo.PROTECTED.has(name)) return { ok: false, error: `${suspect.name} is a protected system process and can never be killed by BamBoost.` };
  try {
    if (process.platform === 'win32') {
      await new Promise((resolve) => {
        const { execFile } = require('child_process');
        execFile('taskkill', ['/F', '/PID', String(suspect.pid)], { windowsHide: true }, () => resolve());
      });
    } else {
      process.kill(suspect.pid, 'SIGKILL');
    }
    const entry = { at: new Date().toISOString(), action: 'killed', pid: suspect.pid, name: suspect.name, why };
    incident.actions.push(entry);
    store.addImpact('threatsFlagged', 1);
    store.addImpact('actionsTaken', 1);
    store.save();
    store.addEvent('threat', `Stopped process: ${suspect.name} (PID ${suspect.pid})`, why, 'success');
    sendToRenderer('shield:incident-updated', incident);
    return { ok: true };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

/* ---------------- Control Centre live services -------------------- */
/* Start/stop functions so the Control Centre toggles flip real work. */

function startDownloadsWatcher() {
  try {
    if (downloadsWatcher) return;
    downloadsWatcher = new DownloadsWatcher(app.getPath('userData'), (finding) => {
      const sev = finding.severity === 'danger' ? 'danger' : finding.severity === 'warning' ? 'warning' : 'info';
      store.addEvent('threat', `New download flagged: ${finding.file}`,
        finding.issues.map((i) => i.detail).join(' ') || 'No issues found — signature valid.',
        finding.issues.length ? sev : 'success');
      if (finding.issues.length) store.addImpact('threatsFlagged', 1);
      if (finding.reputation) {
        store.data.reputationHistory.unshift({ ts: finding.ts, file: finding.file, hash: finding.reputation.hash, verdict: finding.reputation.verdict, reason: finding.reputation.reason });
        store.data.reputationHistory = store.data.reputationHistory.slice(0, 100);
        if (finding.reputation.verdict === 'unknown' && !finding.issues.length && finding.reputation.hash) {
          const known = new Set(store.data.knownGoodHashes || []);
          known.add(finding.reputation.hash);
          store.data.knownGoodHashes = [...known];
        }
        store.save();
      }
      sendToRenderer('shield:finding', finding);
    });
    const dw = downloadsWatcher.start();
    if (!dw.ok) console.error('[bamboost] downloads watcher:', dw.reason);
    downloadsWatcher.modelIntakeEnabled = store.data.settings.modelIntake !== false;
    downloadsWatcher.reputationEnabled = store.data.settings.reputationCheck !== false;
  } catch (e) { console.error('[bamboost] downloads watcher failed:', e.message); }
}
function stopDownloadsWatcher() {
  try { if (downloadsWatcher) { downloadsWatcher.stop(); downloadsWatcher = null; } } catch (e) { /* already stopped */ }
}
function startFolderGuard() {
  try {
    if (folderGuard) return;
    folderGuard = new FolderGuard((burst) => {
      store.data.guardBursts.unshift(burst);
      store.data.guardBursts = store.data.guardBursts.slice(0, 20);
      store.save();
      store.addEvent('threat', `Unusual burst of file changes in ${burst.dir}`,
        `${burst.changes} changes in ${burst.windowSec}s. ${burst.note}`, 'warning');
      sendToRenderer('guard:burst', burst);
      handleBurst(burst).catch(() => {});
    });
    folderGuard.start();
  } catch (e) { console.error('[bamboost] folder guard failed:', e.message); }
}
function stopFolderGuard() {
  try { if (folderGuard) { folderGuard.stop(); folderGuard = null; } } catch (e) { /* already stopped */ }
}

function startRespGuard() {
  if (respGuardTimer) return;
  // Perf fix 2026-11-27: was every 1.5 s — the fastest loop in the
  // app — and it re-read the FULL process list (the heaviest query
  // BamBoost makes: two powershell.exe spawns) on every tick. 5 s is
  // plenty for a guard that watches for a process going unresponsive,
  // and the process list itself is now cached 3 s in telemetry.js.
  // In slow (hidden/tray) mode it runs at most every 15 s. Guarded so
  // a slow tick can never overlap the next one.
  let lastRunAt = 0;
  const tick = guarded(async () => {
    if (pollMode === 'slow' && Date.now() - lastRunAt < 15000) return;
    // Deep tier (hidden AND idle 10+ min): nobody is at the machine
    // to feel a stutter, so the guard waits up to 60 s between
    // samples. The 15 s line above is kept verbatim — the v1.2.4
    // verify script asserts it — the deep line only ever extends it.
    if (pollTier() === 'deep' && Date.now() - lastRunAt < 60000) return;
    lastRunAt = Date.now();
    try {
      if (!store.data.settings.respGuard) return;
      const meter = controlcentre.meterStart();
      const procs = await telemetry.getProcesses();
      const fg = await foregroundExeNames();
      await respguard.tick(store, procs.list || [], fg);
      controlcentre.meterEnd('respGuard', meter);
    } catch (e) { /* guard must never crash the app */ }
  });
  respGuardTimer = setInterval(tick, 5000);
}
function stopRespGuard() {
  if (respGuardTimer) { clearInterval(respGuardTimer); respGuardTimer = null; }
}

function startSleepWatcher() {
  if (sleepTimer) return;
  // Adaptive (2026-12-02): the watcher only matters while someone is
  // using the PC. Hidden / on battery / idle: 60 s is plenty; hidden
  // AND idle 10+ min: 120 s. The 30 s interval itself is unchanged,
  // so returning to the window resumes full rate at once.
  let lastSleepRunAt = 0;
  sleepTimer = setInterval(guarded(async () => {
    const tier = pollTier();
    if (tier === 'deep' && Date.now() - lastSleepRunAt < 120000) return;
    if (tier === 'slow' && Date.now() - lastSleepRunAt < 60000) return;
    lastSleepRunAt = Date.now();
    try {
      if (!store.data.settings.sleepMode) return;
      const meter = controlcentre.meterStart();
      const procs = await telemetry.getProcesses();
      await sleepmode.tick(store, procs.list || []);
      controlcentre.meterEnd('sleepMode', meter);
    } catch (e) { /* watcher must never crash the app */ }
  }), 30000);
}
function stopSleepWatcher() {
  if (sleepTimer) { clearInterval(sleepTimer); sleepTimer = null; }
}

/* ---------------- Batch 3 live services --------------------------- */

/** Desktop widget window (small always-on-top window, toggleable). */
function createWidgetWindow() {
  if (widgetWindow || !mainWindow) return;
  const pos = (store.data.widgetPosition || {});
  widgetWindow = new BrowserWindow({
    width: 300, height: 190,
    x: pos.x != null ? pos.x : undefined, y: pos.y != null ? pos.y : undefined,
    frame: false, resizable: false, alwaysOnTop: store.data.settings.widgetAlwaysOnTop !== false,
    skipTaskbar: true, backgroundColor: '#0C1018', title: 'BamBoost Widget',
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  widgetWindow.loadFile(path.join(__dirname, 'renderer', 'widget.html'));
  widgetWindow.on('moved', () => {
    try { const [x, y] = widgetWindow.getPosition(); store.data.widgetPosition = { x, y }; store.save(); } catch (e) {}
  });
  widgetWindow.on('closed', () => { widgetWindow = null; });
}
function destroyWidgetWindow() {
  try { if (widgetWindow) { widgetWindow.close(); widgetWindow = null; } } catch (e) { widgetWindow = null; }
}
async function pushWidgetSnapshot() {
  if (!widgetWindow || widgetWindow.isDestroyed()) return;
  try {
    const snap = await widget.snapshot(store);
    widgetWindow.webContents.send('widget:snapshot', snap);
  } catch (e) { /* widget is best-effort */ }
}

/** LOLBin + shadow-copy tripwire watch (every 60s, Windows only). */
function startLolbinWatch() {
  if (lolbinTimer) return;
  lolbinTimer = setInterval(guarded(async () => {
    try {
      if (!store.data.settings.lolbinWatch) return;
      if (process.platform !== 'win32') return;
      const procs = await telemetry.getProcesses();
      const res = await behavioral.scanLolBins(procs.list || []);
      if (!res.available) return;
      const trip = await behavioral.checkShadowTripwire(store, res.evidence);
      const danger = res.evidence.filter((e) => e.level === 'danger');
      if (trip.triggered) {
        store.addEvent('threat', 'SHADOW-COPY TRIPWIRE — backups are being deleted', trip.reasons.join(' '), 'danger');
        sendToRenderer('shield:lolbin', { evidence: res.evidence, tripwire: trip });
      } else if (danger.length) {
        store.addEvent('threat', `Suspicious system-tool use: ${danger.length} item(s)`, danger.map((d) => d.detail).join(' '), 'warning');
        sendToRenderer('shield:lolbin', { evidence: res.evidence, tripwire: trip });
      }
    } catch (e) { /* watch must never crash the app */ }
  }), 60 * 1000);
}
function stopLolbinWatch() {
  if (lolbinTimer) { clearInterval(lolbinTimer); lolbinTimer = null; }
}

/** Parental controls tick (every 60s): foreground sampling + enforcement. */
function startParentalTick() {
  if (parentalTimer) return;
  parentalTimer = setInterval(guarded(async () => {
    try {
      if (!store.data.settings.parentalControls) return;
      if (!parental.children(store).some((c) => c.enabled)) return;
      const fg = await foregroundExeNames();
      const procs = await telemetry.getProcesses();
      const res = await parental.tick(store, fg, procs.list || [], async (pid, name) => {
        if (procInfo.PROTECTED.has((name || '').toLowerCase())) return;
        if (process.platform === 'win32') {
          await new Promise((resolve) => { execFile('taskkill', ['/F', '/PID', String(pid)], { windowsHide: true }, () => resolve()); });
        } else { try { process.kill(pid, 'SIGKILL'); } catch (e) {} }
      });
      for (const w of res.warnings) {
        store.addEvent('action', `Parental controls: ${w.child}`, w.text, 'warning');
      }
      for (const a of res.actions) {
        store.addEvent('action', `Parental controls: closed ${a.name} for ${a.child}`, a.why, 'info');
        store.addImpact('actionsTaken', 1);
      }
      if (res.warnings.length || res.actions.length) sendToRenderer('parental:update', res);
    } catch (e) { /* tick must never crash the app */ }
  }), 60 * 1000);
}
function stopParentalTick() {
  if (parentalTimer) { clearInterval(parentalTimer); parentalTimer = null; }
}

/** Repair Centre context: snapshot via Driver Time Capsule + log. */
async function repairCapsuleSnapshot() {
  try {
    const res = await capsule.snapshot(app.getPath('userData'), 'Repair Centre (before fix)');
    if (res && res.ok) {
      store.data.capsuleRecords.unshift(res.record);
      store.data.capsuleRecords = store.data.capsuleRecords.slice(0, 20);
      store.save();
      // The capsule id rides alongside the path (F4 idea 8): the
      // queue used to recover it from the path basename. The path
      // field stays for compatibility — the id is now explicit.
      return { ok: true, path: res.record.dir, capsuleId: res.record.id };
    }
    return { ok: false, error: (res && res.error) || 'Capsule snapshot failed' };
  } catch (e) { return { ok: false, error: e.message }; }
}
function repairLogEntry(entry) {
  store.data.repairLog = store.data.repairLog || [];
  store.data.repairLog.unshift(entry);
  store.data.repairLog = store.data.repairLog.slice(0, 100);
  store.save();
  store.addEvent('action', `Repair Centre: ${entry.kind}`, `${entry.device || 'device'} — ${entry.detail || ''}${entry.needsRestart ? ' Needs a restart.' : ''}`, entry.ok ? 'success' : 'warning');
  if (entry.ok) {
    store.addImpact('problemsDiagnosed', 1);
    store.addImpact('actionsTaken', 1);
  }
}

/** Record today's CPU temperature for the predictive fan timeline. */
async function recordTempHistory() {
  try {
    if (!store.data.settings.tempHistory) return;
    const fanRes = await fan.probe();
    if (fanRes.cpuTemp == null) return;
    const today = new Date().toISOString().slice(0, 10);
    const hist = store.data.tempHistory || [];
    const existing = hist.find((h) => h.date === today);
    if (existing) existing.cpuTemp = Math.max(existing.cpuTemp, fanRes.cpuTemp);
    else hist.push({ date: today, cpuTemp: fanRes.cpuTemp });
    store.data.tempHistory = hist.slice(-90);
    store.save();
  } catch (e) { /* recording must never crash the app */ }
}

/** Remediation copies: watch protected folders, snapshot on first change. */
function startRemediationWatch() {
  stopRemediationWatch();
  if (process.platform !== 'win32') return; // paths below are Windows shell folders
  try {
    const folders = realbackup.folderPaths();
    for (const name of ['Documents', 'Pictures', 'Desktop']) {
      const dir = folders[name];
      if (!dir || !fs.existsSync(dir)) continue;
      const w = fs.watch(dir, { recursive: false }, (event, filename) => {
        try {
          if (!store.data.settings.remediationCopies) return;
          if (!filename) return;
          const full = path.join(dir, filename);
          if (!fs.existsSync(full) || fs.statSync(full).isDirectory()) return;
          remediation.snapshotFile(store, app.getPath('userData'), full);
        } catch (e) { /* a file that vanished mid-copy is not an error */ }
      });
      w.on('error', () => {});
      remediationWatchers.push(w);
    }
  } catch (e) { console.error('[bamboost] remediation watch failed:', e.message); }
}
function stopRemediationWatch() {
  for (const w of remediationWatchers) { try { w.close(); } catch (e) { /* already closed */ } }
  remediationWatchers = [];
}

/** Restore normal startup entries for every staged app and clear the
 * staged list (dead-switch wiring, 2026-12-02). Used when Startup
 * staging is flipped off: staging:add disables each app's normal
 * entry, so merely skipping runStaged would strand the apps — they
 * would never launch at all. Mirrors the staging:remove logic. */
async function unstageAllStagedApps() {
  const staged = [...(store.data.stagedApps || [])];
  if (!staged.length) return;
  store.data.stagedApps = [];
  store.save();
  let failed = 0;
  try {
    const st = await startup.list();
    for (const app of staged) {
      const target = st.available ? (st.entries || []).find((e) => e.name === app.name) : null;
      const res = target ? await startup.setEnabled(target, true) : { ok: false };
      if (!res.ok) failed++;
    }
  } catch (e) { failed = staged.length; }
  store.addEvent('action', 'Startup staging off — normal entries restored',
    failed ? `${staged.length - failed} of ${staged.length} app(s) restored to normal startup; ${failed} could not be re-enabled — check the Startup page.` : `All ${staged.length} staged app(s) restored to normal startup.`,
    failed ? 'warning' : 'info');
}

/** Apply one Control Centre toggle — flip the real behaviour, not just a flag. */
function applyToggle(id, enabled) {
  switch (id) {
    case 'downloadsWatcher': if (enabled) startDownloadsWatcher(); else stopDownloadsWatcher(); break;
    case 'folderGuard': if (enabled) startFolderGuard(); else stopFolderGuard(); break;
    case 'respGuard': if (enabled) startRespGuard(); else stopRespGuard(); break;
    case 'sleepMode': if (enabled) startSleepWatcher(); else stopSleepWatcher(); break;
    case 'canaryFiles':
      if (enabled) canary.arm().catch(() => {});
      else canary.disarm(); // disarm() is sync and returns a plain result — .catch on it throws TypeError
      break;
    case 'remediationCopies': if (enabled) startRemediationWatch(); else stopRemediationWatch(); break;
    case 'tamperProtect': if (enabled) tamper.writeBackup(store, app.getPath('userData')); break;
    case 'desktopWidget': if (enabled) createWidgetWindow(); else destroyWidgetWindow(); break;
    case 'lolbinWatch': if (enabled) startLolbinWatch(); else stopLolbinWatch(); break;
    case 'parentalControls': if (enabled) startParentalTick(); else stopParentalTick(); break;
    case 'modelIntake': if (downloadsWatcher) downloadsWatcher.modelIntakeEnabled = enabled !== false; break;
    case 'startupStaging': if (!enabled) unstageAllStagedApps().catch(() => {}); break;
    case 'reputationCheck': if (downloadsWatcher) downloadsWatcher.reputationEnabled = enabled !== false; break;
    case 'batteryBrain':
      // Dead-switch wiring (2026-12-02): turning the tracker off also
      // clears the stored full-since timestamp, so a stale value can
      // never later produce a wrong "full for X minutes" tip.
      if (!enabled && store.data.batteryFullSince) { store.data.batteryFullSince = null; store.save(); }
      break;
    case 'perGameProfiles':
      // Feature build (2026-12-02): flipping the toggle off while a
      // profile is active restores the previous plan + stops the
      // profile boost at once, instead of waiting for the game to end.
      // restore() is idempotent, so calling it here is safe.
      if (!enabled) gameprofiles.restore(store, { setPlan: (guid) => powerprofiles.setActive(guid), stopBoost: (paused) => gaming.stopBoost(paused) }).catch(() => {});
      break;
    default: break; // other toggles are read live from the store by their feature code
  }
}

/** Foreground exe names (lowercased) — shared by resp guard + profiles. */
// The foreground window changes on a human timescale, not every 1.5 s,
// so the name is cached 3 s and respGuard + parental + game detection
// share one read. Runs through the shared shell (src/lib/powershell.js):
// the old code cold-started a fresh powershell.exe — and recompiled the
// C# foreground type with Add-Type — on EVERY call, and respGuard called
// it every 1.5 s. The type is defined once per shell session (the
// PSTypeName guard); the game-detection script below uses the same
// 'BamFg' class, so whichever runs first defines it for both.
const FG_SCRIPT = `if (-not ([System.Management.Automation.PSTypeName]'BamFg').Type) { Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class BamFg { [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow(); [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint p); }' }; $h=[BamFg]::GetForegroundWindow(); $p=0; [BamFg]::GetWindowThreadProcessId($h,[ref]$p)|Out-Null; (Get-Process -Id $p -ErrorAction SilentlyContinue).ProcessName`;
let _fgCache = null; // { at, value }
async function foregroundExeNames() {
  if (process.platform !== 'win32') return [];
  const now = Date.now();
  if (_fgCache && now - _fgCache.at < 3000) return _fgCache.value;
  const stdout = await runPs(FG_SCRIPT, { timeoutMs: 5000 });
  const name = (stdout || '').trim();
  const value = name ? [(name + '.exe').toLowerCase()] : [];
  _fgCache = { at: now, value };
  return value;
}

/* ---------------- Situation profiles (Control Centre) --------------- */
function getProfiles() {
  return store.data.ccProfiles || controlcentre.defaultProfiles();
}
async function applyProfile(profile) {
  // Snapshot the toggles this profile changes, so they restore when it ends.
  const snap = {};
  for (const id of Object.keys(profile.toggles || {})) {
    const row = controlcentre.CATALOGUE.find((r) => r.id === id);
    if (row && row.path) snap[id] = controlcentre.getPath(store, row.path);
  }
  const beforeMB = await availableMB();
  store.data.ccProfileSnapshot = { profileId: profile.id, toggles: snap, powerMode: store.data.ccPowerMode };
  for (const [id, val] of Object.entries(profile.toggles || {})) {
    const row = controlcentre.CATALOGUE.find((r) => r.id === id);
    if (!row || !row.path) continue;
    controlcentre.setPath(store, row.path, val);
    if (row.live) applyToggle(id, val === true);
  }
  store.data.ccActiveProfile = profile.id;
  store.save();
  if (store.data.settings.tamperProtect) tamper.writeBackup(store, app.getPath('userData'));
  const profEntry = controlcentre.logChange(store, `Profile applied: ${profile.name}`, null, null, 'profile: ' + profile.name);
  measureSettingsDelta(null, beforeMB, profEntry);
  // Power plan (only if the user lets BamBoost switch plans at all).
  if (profile.powerPlan && store.data.settings.powerPlanSwitching !== false) {
    try {
      const plans = await battery.powerPlans();
      const match = (plans || []).find((p) => (p.name || '').toLowerCase().includes(profile.powerPlan.toLowerCase().split(' ')[0]));
      if (match) await battery.setPowerPlan(match.guid, match.name);
    } catch (e) { /* plan switch is best-effort */ }
  }
  store.addEvent('action', `Profile applied: ${profile.name}`, profile.desc, 'info');
}
async function clearProfile() {
  const snap = store.data.ccProfileSnapshot;
  if (!snap) { store.data.ccActiveProfile = null; store.save(); return; }
  const beforeMB = await availableMB();
  for (const [id, val] of Object.entries(snap.toggles || {})) {
    const row = controlcentre.CATALOGUE.find((r) => r.id === id);
    if (!row || !row.path) continue;
    controlcentre.setPath(store, row.path, val);
    if (row.live) applyToggle(id, val === true);
  }
  if (snap.powerMode) store.data.ccPowerMode = snap.powerMode;
  store.data.ccActiveProfile = null;
  store.data.ccProfileSnapshot = null;
  store.save();
  if (store.data.settings.tamperProtect) tamper.writeBackup(store, app.getPath('userData'));
  const clearEntry = controlcentre.logChange(store, 'Profile ended — previous settings restored', null, null, 'profile ended');
  measureSettingsDelta(null, beforeMB, clearEntry);
}
/** Find the first matching profile (in priority order) and apply/clear it.
 *  ctx is merged into a persistent context — each caller patches only the
 *  part it knows (foreground app, battery, wifi), so a battery match is
 *  never cleared by a foreground check that doesn't know the battery. */
let profileCtx = { now: new Date(), foregroundExe: null, isFullscreenGame: false, battery: null, wifiUntrusted: null };
async function evaluateProfiles(patch) {
  try {
    Object.assign(profileCtx, patch || {}, { now: new Date() });
    const profiles = getProfiles();
    const order = store.data.ccProfileOrder || profiles.map((p) => p.id);
    const match = order.map((id) => profiles.find((p) => p.id === id)).find((p) => p && controlcentre.profileMatches(p, profileCtx));
    const active = store.data.ccActiveProfile;
    if (match && match.id !== active) {
      if (active) await clearProfile();
      await applyProfile(match);
      sendToRenderer('cc:profile', { id: match.id, name: match.name });
    } else if (!match && active) {
      await clearProfile();
      sendToRenderer('cc:profile', { id: null, name: null });
    }
  } catch (e) { /* profile switching is best-effort */ }
}
/** Run one due schedule, behind the idle/fullscreen/battery gate. */
// Ideas build 2026-12-02 (F1/F2): guard + audit findings folded into
// the Monday digest. The line-builders are pure (guarddigest.js /
// recall.js / hardware.js / routerscan.js); this helper only scopes
// the stored results to "since the last digest" and appends the lines
// to the digest object. Best-effort throughout: a guard that never
// ran contributes nothing, and a failed fresh read is skipped —
// never fabricated. Called after the Monday audits run, and from the
// manual "view digest" path (which builds fresh on demand).
async function appendDigestExtraLines(d) {
  try {
    const lastAt = d && d.generatedAt ? new Date(d.generatedAt).getTime() : 0;
    let cfa = null; let cfaBlocked = null;
    try { cfa = await cfaprompt.readCfaState(); } catch (e) { /* unreadable: no line */ }
    try { cfaBlocked = await cfaprompt.readBlockedAttempts(); } catch (e) { /* unreadable: no line */ }
    const brandNewUsb = (store.data.usbSeen || []).filter((x) => x.firstSeen && new Date(x.firstSeen).getTime() > lastAt);
    const recentMiccam = (store.data.miccamLog || []).filter((e) => e.at && new Date(e.at).getTime() > lastAt);
    const guardLines = guarddigest.guardDigestLines({
      cfa, cfaBlocked,
      usb: brandNewUsb.length ? { brandNew: brandNewUsb } : null,
      miccam: recentMiccam.length ? { recent: recentMiccam } : null,
      ports: store.data.portsAudit || null,
      lan: store.data.networkGuardianLast || null,
      scopeLabel: 'this week',
    });
    const auditLines = [
      ...recall.auditDigestLines(store.data.lastRecallAudit),
      ...hardware.auditDigestLines(store.data.lastHardwareCheck),
      ...routerscan.auditDigestLines(store.data.lastRouterScan),
    ];
    if (guardLines.length) d.guardLines = guardLines;
    if (auditLines.length) d.auditLines = auditLines;
  } catch (e) { /* digest extras are best-effort */ }
  return d;
}

// Live mic/cam tray label (ideas build 2026-12-02, F1): rebuilt from
// the 60 s checker only when the label changes — no new loop.
let lastMiccamTrayLabel = null;
function rebuildTrayMenu(miccamLabel) {
  if (!tray) return;
  trayMenu = buildTrayMenu({
    onOpen: () => showWindow(),
    onScan: async () => {
      showWindow();
      const procs = await telemetry.getProcesses();
      const res = security.threatScan(procs.list);
      sendToRenderer('shield:scan-result', res);
    },
    onQuit: () => { isQuitting = true; app.quit(); },
    miccamLabel: miccamLabel || null,
  });
  tray.setContextMenu(trayMenu);
}

async function runSchedule(sched) {
  try {
    const allowed = await idle.scanAllowed();
    if (!allowed.ok) {
      // Not idle right now — leave lastRun alone is wrong (we already set
      // it), so reschedule by clearing it: the next check recomputes.
      const schedules = store.data.ccSchedules || controlcentre.defaultSchedules();
      const s = schedules.find((x) => x.id === sched.id);
      if (s) { s.lastRun = null; store.data.ccSchedules = schedules; store.save(); }
      return;
    }
    if (sched.id === 'sched-engine-full') {
      const t0 = Date.now();
      const res = await engine.fullScan(engineSignatures(), (p) => sendToRenderer('engine:progress', p));
      const record = { id: Date.now().toString(36), at: new Date().toISOString(), mode: 'full', scanned: res.scanned, findings: res.findings.length, durationMs: Date.now() - t0 };
      store.data.engineScans.unshift(record);
      store.data.engineScans = store.data.engineScans.slice(0, 50);
      store.save();
      store.addEvent('action', `Scheduled full scan finished: ${res.findings.length} finding(s)`, `Scanned ${res.scanned} files.`, res.findings.length ? 'warning' : 'success');
    } else if (sched.id === 'sched-cleanup') {
      store.addEvent('action', 'Monthly disk cleanup reminder', 'It is the first Friday of the month. Open Performance → Honest disk cleanup to see what can go — nothing is deleted without your say-so.', 'info');
      sendToRenderer('cc:schedule-due', { id: sched.id, label: sched.label });
    } else if (sched.id === 'sched-digest') {
      // Dead-switch wiring (2026-12-02): the weekly digest only runs
      // when its Control Centre toggle is on. The manual "view digest"
      // path builds fresh on demand and stays ungated.
      // digest() is sync and builds from the real store + the quarantine
      // vault count. The old code called a get() method that never
      // existed and read a headline field the digest never had, so the
      // Monday run threw and was silently swallowed.
      if (store.data.settings.threatDigest !== false) {
        const d = threatdigest.digest(store, quarantineVaultCount());
        store.data.threatDigest = d;
        store.save();
        store.addEvent('action', 'Weekly Threat Intel Digest ready', d.verdict || 'Nothing new this week.', 'info');
      }
      // Weekly Protection audits (feature build 2026-12-02): recall /
      // hardware / router, each gated on its own Control Centre toggle.
      // They ride the Monday digest cadence but do NOT depend on the
      // digest toggle. Results are stored for the Security page; only
      // a real problem raises an event.
      if (store.data.settings.recallAudit !== false) {
        try {
          const ra = await recall.audit();
          store.data.lastRecallAudit = { at: new Date().toISOString(), ...ra };
          if (ra.available && (ra.status === 'on' || ra.status === 'saving-disabled')) store.addEvent('action', 'Recall audit: ' + ra.headline, ra.detail, 'warning');
        } catch (e) { /* a failed weekly audit is logged, never fatal */ }
      }
      if (store.data.settings.hardwareTrust !== false) {
        try {
          const hc = await hardware.check();
          store.data.lastHardwareCheck = { at: new Date().toISOString(), ...hc };
          if (hc.available) {
            const bad = (hc.checks || []).filter((c) => c.state === 'bad' || c.state === 'warn');
            if (bad.length) store.addEvent('action', 'Hardware trust: ' + bad.map((c) => c.name).join(', ') + ' need attention', bad.map((c) => c.detail).join(' '), 'warning');
          }
        } catch (e) { /* best-effort */ }
      }
      if (store.data.settings.routerScan !== false) {
        try {
          const rs = await routerscan.scan();
          store.data.lastRouterScan = { at: new Date().toISOString(), ...rs };
          if (rs.available && rs.findings && rs.findings.length) store.addEvent('action', 'Router scan: ' + rs.findings.length + ' finding(s)', rs.findings.map((f) => f.text).join(' '), rs.findings.some((f) => f.level === 'danger') ? 'warning' : 'info');
        } catch (e) { /* best-effort */ }
      }
      // Ideas build (F1/F2): fold the guard + audit findings into the
      // digest. Runs after the audits above so this week's results are
      // in the lines; the final store.save() below persists them.
      if (store.data.threatDigest) await appendDigestExtraLines(store.data.threatDigest);
      store.save();
    } else if (sched.id === 'sched-profile-doctor' && store.data.settings.profileDoctor !== false) {
      // Weekly Browser Profile Doctor (feature build 2026-12-02): check
      // only, never changes a profile.
      try {
        const report = await profiledoctorScheduled.runWeeklyCheck({ history: store.data.profileDoctorHistory || [] });
        store.data.profileDoctorHistory = profiledoctorScheduled.appendWeeklyRecord(store.data.profileDoctorHistory || [], report);
        store.data.profileDoctorLastCheck = report;
        store.save();
        store.addEvent('action', 'Weekly browser profile check done', report.available ? report.summary : (report.reason || 'Check failed.'), report.available && (report.bloatFound || report.issueCount) ? 'warning' : (report.available ? 'success' : 'warning'));
      } catch (e) { /* scheduled check is best-effort; a failure is not a result */ }
    } else if (sched.id === 'sched-backup') {
      await realbackup.runBackup(store);
    } else if (sched.id === 'sched-breach' && store.data.settings.breachMail === true) {
      // Dead-switch wiring (2026-12-02): the scheduled breach check
      // only runs when its Control Centre toggle is on (=== true: this
      // toggle defaults OFF / opt-in). Two gates guard this run — the
      // toggle here and the schedule's own `enabled` (off by default)
      // — plus checkAll() itself honestly no-ops until Brody provides
      // an HIBP API key. The manual "check now" path stays ungated.
      await breachmail.checkAll(store);
    }
  } catch (e) { /* a failed scheduled run is logged, never fatal */ }
}

/** Current Wi-Fi SSID (Windows) — for the Public Wi-Fi profile trigger.
 * Cached 5 minutes (perf sprint, 2026-12-02): the old code spawned a
 * fresh netsh.exe on every 60-second Control Centre check, even when
 * no profile uses the Wi-Fi trigger at all. The trade-off, stated
 * plainly: a network change now takes up to 5 minutes to flip a
 * Wi-Fi-triggered profile, instead of up to 60 seconds. */
let _ssidCache = { at: 0, value: null };
async function currentSsid() {
  if (process.platform !== 'win32') return null;
  if (Date.now() - _ssidCache.at < 5 * 60 * 1000) return _ssidCache.value;
  return new Promise((resolve) => {
    execFile('netsh', ['wlan', 'show', 'interfaces'], { windowsHide: true, timeout: 10000 }, (err, stdout) => {
      // A failed read caches as "unknown" for 5 minutes too — a PC
      // with no Wi-Fi adapter used to respawn netsh every 60 s
      // forever, learning nothing new each time.
      if (err) { _ssidCache = { at: Date.now(), value: null }; return resolve(null); }
      const m = /^\s*SSID\s*:\s*(.+)$/im.exec(stdout || '');
      const value = m ? m[1].trim() : null;
      _ssidCache = { at: Date.now(), value };
      resolve(value);
    });
  });
}

/** Canary watcher: poll canary mtimes every 10s while armed. */
let canaryMtimes = new Map();
let canaryTamperedTripped = new Set(); // files already tripped as tampered
let lastCanaryPollAt = 0;
setInterval(() => {
  try {
    if (!store.data.canaryArmed) return;
    // Deep tier (hidden AND idle 10+ min): at most every 30 s. A
    // canary trip is still caught — just up to 20 s later — while
    // nobody is at the machine. The check itself is only fs.stat
    // calls, so this saves wakeups, not spawns.
    if (pollTier() === 'deep' && Date.now() - lastCanaryPollAt < 30000) return;
    lastCanaryPollAt = Date.now();
    const st = canary.status();
    for (const c of st.canaries) {
      if (!c.exists) {
        // Deleted or renamed — trip (only if we previously saw it).
        if (canaryMtimes.has(c.file)) {
          canaryMtimes.delete(c.file);
          canaryTamperedTripped.delete(c.file);
          handleBurst({ dir: path.dirname(c.file), changes: 1, windowSec: 0, touchedFiles: [{ file: path.basename(c.file), event: 'rename' }] }).catch(() => {});
        }
        continue;
      }
      if (c.tampered) {
        // Contents changed but the file is still there (M9): a tampered
        // canary used to read as healthy here. Trip once per file, even
        // if the change time was preserved — the mtime check below
        // cannot see that. Skipping the mtime branch avoids a double trip.
        if (!canaryTamperedTripped.has(c.file) && canaryMtimes.has(c.file)) {
          canaryTamperedTripped.add(c.file);
          handleBurst({ dir: path.dirname(c.file), changes: 1, windowSec: 0, touchedFiles: [{ file: path.basename(c.file), event: 'change' }] }).catch(() => {});
        }
        continue;
      }
      canaryTamperedTripped.delete(c.file);
      const prev = canaryMtimes.get(c.file);
      if (prev && prev !== c.mtime) {
        canaryMtimes.set(c.file, c.mtime);
        handleBurst({ dir: path.dirname(c.file), changes: 1, windowSec: 0, touchedFiles: [{ file: path.basename(c.file), event: 'change' }] }).catch(() => {});
      } else if (!prev) {
        canaryMtimes.set(c.file, c.mtime);
      }
    }
  } catch (e) { /* canary polling is best-effort */ }
}, 10000);

/* ---------------- Clipboard Guardian watcher ---------------------- */
/* Opt-in only. Polls the clipboard once a second; Windows does not say
   WHICH app read the clipboard, so BamBoost never names a thief — it
   only logs when the contents change and warns on wallet addresses. */
let lastClipboardText = null;
setInterval(() => {
  try {
    if (!store || !store.data.clipboardGuard) return;
    const text = clipboard.readText();
    if (text === lastClipboardText) return;
    const prev = lastClipboardText;
    lastClipboardText = text;
    if (!text) return;
    const addr = clipboard.detectAddress(text);
    if (addr) {
      // I47 (Brody's decision): NO wallet-address history is saved at
      // all. The log keeps kind + timestamp only — never the address
      // itself — and the renderer is told the kind only, so no address
      // crosses IPC either. The in-the-moment warning below still fires.
      store.data.clipboardLog.unshift({ ts: new Date().toISOString(), kind: addr.kind });
      store.data.clipboardLog = store.data.clipboardLog.slice(0, 100);
      store.save();
      store.addEvent('threat', `Wallet address on clipboard (${addr.kind})`, `A ${addr.kind} address is on your clipboard. Verify it character-by-character before sending — clipboard-swapping malware changes addresses silently.`, 'warning');
      sendToRenderer('clipboard:address', { kind: addr.kind });
    } else if (prev != null) {
      // Contents changed to something else — log the change, not the text.
      store.data.clipboardLog.unshift({ ts: new Date().toISOString(), kind: 'changed', address: null, text: null });
      store.data.clipboardLog = store.data.clipboardLog.slice(0, 100);
      store.save();
    }
  } catch (e) { /* clipboard polling is best-effort */ }
}, 1000);

/* ---------------- Self-heal + tab auto-sleep background loops ------ */
let rendererIdleSamples = new Map(); // pid -> consecutive ~0% CPU samples
setInterval(guarded(async () => {
  try {
    // Self-heal sampling (every 5 min).
    const s = await selfheal.sample(store);
    selfheal.recordSample(store, s);
    // CFA prompt (Control Centre toggle): at most once a day, offer
    // to switch on Windows' own protected-folders shield when it is
    // off. Never switches anything by itself — the offer is a timeline
    // event + renderer push; the switch itself is guard:cfa-set, which
    // asks the user in a dialog first.
    if (store.data.settings.cfaPrompt !== false) {
      try {
        const cfa = await cfaprompt.readCfaState();
        if (cfa.available && !cfa.enabled && cfaprompt.promptDue(store.data.cfaLastPromptAt, Date.now())) {
          store.data.cfaLastPromptAt = new Date().toISOString();
          store.save();
          store.addEvent('threat', 'Controlled Folder Access is off', 'Windows is not guarding Documents, Pictures and Desktop against ransomware-style changes. Open Security to switch it on — BamBoost will never switch it on without asking.', 'warning');
          sendToRenderer('cfa:offer', { enabled: false, label: cfa.label });
        }
      } catch (e) { /* CFA prompt is best-effort */ }
    }
    // USB Guardian (Control Centre toggle): poll for brand-new USB
    // devices every 5 min. Record + flag only — never blocks.
    if (store.data.settings.usbGuardian !== false) {
      try {
        const res = await usbguard.listDevices();
        if (res.available) {
          const diff = usbguard.diffDevices(store.data.usbSeen || [], res.devices);
          store.data.usbSeen = usbguard.recordSeen(store.data.usbSeen || [], res.devices);
          store.save();
          if (diff.brandNew.length) {
            const names = diff.brandNew.map((d) => `${d.name} (${d.deviceId})`).join('; ');
            store.addEvent('threat', `New USB device${diff.brandNew.length > 1 ? 's' : ''}: ${diff.brandNew.map((d) => d.name).join(', ')}`, `First seen just now: ${names}. If you recognise it, mark it as yours on the Security page. BamBoost records it only — nothing is blocked.`, 'warning');
            sendToRenderer('usb:new-device', { devices: diff.brandNew });
          }
        }
      } catch (e) { /* USB polling is best-effort */ }
    }
    // Mic/Camera Guard (Control Centre toggle): fold the ConsentStore
    // last-use timestamps into the persisted access log. Windows only
    // keeps the last use per app, so the diff is what makes it a log.
    if (store.data.settings.miccamGuard !== false) {
      try {
        const h = await miccam.allHistory();
        const { log, added } = miccam.buildLog(store.data.miccamLog || [], h);
        if (added.length) {
          store.data.miccamLog = log;
          store.save();
        }
      } catch (e) { /* mic/cam logging is best-effort */ }
    }
    // RAM Advisor sampling (5-min samples, 7-day ring buffer).
    // Gated on the Control Centre toggle (dead-switch audit,
    // 2026-12-02): the toggle defaults to on in the store, so this
    // changes nothing until someone turns it off — then the sampling
    // (a Get-Counter read every 5 min) stops and the RAM Advisor
    // honestly says it has no recent samples. `!== false` so an
    // older store file without the key keeps sampling.
    if (store.data.settings.mempressureSampling !== false) {
      try {
        const rs = await ram.sample();
        store.data.ramSamples.push(rs);
        store.data.ramSamples = store.data.ramSamples.slice(-2016);
        store.save();
      } catch (e) { /* RAM sampling is best-effort */ }
    }
    // I39: standby reclaimer "Automatic when RAM is tight" — this loop
    // is its consumer. It runs at most once an hour, only when RAM is
    // actually tight, and its result is logged + announced honestly.
    if (store.data.settings.standbyReclaimer === 'auto') {
      try {
        const auto = await standby.maybeReclaimAuto(store.data.settings, store);
        if (auto.ran) {
          store.addEvent('action', 'Standby memory freed automatically', auto.reason, 'success');
          if (auto.freedMB != null) store.addImpact('ramFreedMB', auto.freedMB);
          sendToRenderer('standby:auto', { ran: auto.ran, freedMB: auto.freedMB, reason: auto.reason });
        }
      } catch (e) { /* auto-reclaim is best-effort */ }
    }
    // Daily score recording (one entry per day, for Health Score History).
    // Gated on the Control Centre toggle (dead-switch audit,
    // 2026-12-02): off means no score is computed or stored that day,
    // so the Impact graph stays empty — honestly, not with invented
    // points. Defaults on in the store; `!== false` keeps older
    // store files recording.
    if (store.data.settings.scoreHistory !== false) {
      try {
        const today = new Date().toISOString().slice(0, 10);
        const hist = store.data.scoreHistory || [];
        if (!hist.some((h) => h.date === today)) {
          const sc = await computeScoreNow();
          if (sc.score != null) {
            hist.push({ date: today, score: sc.score, mood: sc.mood.label });
            store.data.scoreHistory = hist.slice(-365);
            store.save();
          }
        }
      } catch (e) { /* daily recording is best-effort */ }
    }
    // Daily disk-free recording (for the storage forecast). Same
    // toggle gating as the score above: off means no forecast data.
    if (store.data.settings.diskHistory !== false) {
      try {
        const today = new Date().toISOString().slice(0, 10);
        const dh = store.data.diskHistory || [];
        if (!dh.some((h) => h.date === today)) {
          const ov = await telemetry.getOverview();
          if (ov.diskFree != null && ov.diskTotal) {
            dh.push({ date: today, freeGB: Math.round((ov.diskFree / 1024 ** 3) * 10) / 10, totalGB: Math.round((ov.diskTotal / 1024 ** 3) * 10) / 10 });
            store.data.diskHistory = dh.slice(-365);
            store.save();
          }
        }
      } catch (e) { /* daily recording is best-effort */ }
    }
    const evald = selfheal.evaluate(store);
    const rules = store.data.selfHealRules || {};
    const log = (what, why, before, after) => {
      store.data.selfHealLog.unshift({ ts: new Date().toISOString(), what, why, before, after });
      store.data.selfHealLog = store.data.selfHealLog.slice(0, 100);
      store.save();
      store.addEvent('action', `Self-heal: ${what}`, `${why} Before: ${before}. After: ${after}.`, 'success');
      sendToRenderer('selfheal:action', { what, why, before, after });
    };
    // Approved rule: clear temp when disk < 5% free.
    if (rules.clearTempBelow5Pct && evald.disk.available && evald.disk.shrinking && evald.disk.freePct < 5) {
      const before = await cleanup.scan();
      const tempBefore = before.find((i) => i.id === 'temp');
      const res = cleanup.deleteItems(['temp']);
      log('Cleared temporary files', `Disk free fell below 5% (${evald.disk.freeGB} GB free). Rule approved by you in advance.`,
        tempBefore ? `${(tempBefore.bytes / 1024 / 1024).toFixed(0)} MB in %TEMP%` : 'temp files present',
        `${(res.freed / 1024 / 1024).toFixed(1)} MB freed`);
      store.addImpact('storageFreedMB', Math.round(res.freed / 1024 / 1024));
    }
    // Approved rule: restart a leaking browser process.
    if (rules.restartLeakingBrowser) {
      for (const leak of evald.leaks) {
        const isBrowser = !!tabs.browserOf(leak.name + '.exe') || tabs.browserOf(leak.name);
        if (!isBrowser) continue;
        const procs = await telemetry.getProcesses();
        const target = procs.list.find((p) => p.pid === leak.pid);
        if (!target) continue;
        const beforeMB = leak.lastMB;
        const exePath = target.path;
        const { execFile } = require('child_process');
        await new Promise((resolve) => execFile(process.platform === 'win32' ? 'taskkill' : 'kill', process.platform === 'win32' ? ['/F', '/PID', String(leak.pid)] : ['-TERM', String(leak.pid)], { windowsHide: true }, () => resolve()));
        if (exePath) execFile(exePath, [], { windowsHide: true, detached: true }, () => {});
        log(`Restarted leaking ${leak.name}`, `Memory grew ${leak.growthPct}% over ${leak.hours}h (${leak.firstMB} → ${leak.lastMB} MB) — a leak pattern. Rule approved by you in advance. Browser session restore brings tabs back.`,
          `${leak.lastMB} MB`, `${leak.lastMB} MB freed (process restarted)`);
        store.addImpact('actionsTaken', 1);
      }
    }
    // Approved rule: restart a process stuck at high CPU.
    if (rules.restartHighCpuProcess) {
      for (const stuck of evald.highCpu) {
        const procs = await telemetry.getProcesses();
        const target = procs.list.find((p) => p.pid === stuck.pid);
        if (!target || !target.path) continue;
        const exePath = target.path;
        const { execFile } = require('child_process');
        await new Promise((resolve) => execFile(process.platform === 'win32' ? 'taskkill' : 'kill', process.platform === 'win32' ? ['/F', '/PID', String(stuck.pid)] : ['-TERM', String(stuck.pid)], { windowsHide: true }, () => resolve()));
        if (exePath) execFile(exePath, [], { windowsHide: true, detached: true }, () => {});
        log(`Restarted ${stuck.name}`, `Stuck above ${80}% CPU for ${stuck.samples * 5}+ minutes. Rule approved by you in advance.`,
          `${stuck.cpu}% CPU`, 'process restarted');
        store.addImpact('actionsTaken', 1);
      }
    }
    // Tab auto-sleep (user-approved rule, off by default).
    const tabRules = store.data.tabSleepRules || {};
    if (tabRules.enabled) {
      const procs = await telemetry.getProcesses();
      const groups = tabs.groupBrowsers(procs.list);
      const idleNeeded = Math.max(1, Math.round((tabRules.idleMinutes || 30) / 5));
      const seenNow = new Set();
      for (const g of groups) {
        for (const p of g.processes) {
          if (!p.renderer) continue;
          seenNow.add(p.pid);
          const prev = rendererIdleSamples.get(p.pid) || 0;
          const next = (p.cpu == null || p.cpu < 1) ? prev + 1 : 0;
          rendererIdleSamples.set(p.pid, next);
          if (next >= idleNeeded && !(store.data.suspendedRenderers || []).some((r) => r.pid === p.pid)) {
            const res = await tabs.sleepRenderer(p.pid);
            if (res.ok) {
              store.data.suspendedRenderers.push({ pid: p.pid, name: p.name, browser: g.browser, suspendedAt: new Date().toISOString(), memMB: p.memMB });
              store.save();
              store.addEvent('action', `Auto-slept an idle ${g.browser} tab`, `Renderer PID ${p.pid} sat near 0% CPU for ${tabRules.idleMinutes} minutes (${p.memMB} MB). Wake it from the Performance page.`, 'info');
              sendToRenderer('tabs:slept', { pid: p.pid, browser: g.browser });
            }
          }
        }
      }
      for (const pid of [...rendererIdleSamples.keys()]) if (!seenNow.has(pid)) rendererIdleSamples.delete(pid);
    }
  } catch (e) { /* background loops never crash the app */ }
}), 5 * 60 * 1000);

app.whenReady().then(async () => {
  // v1.2.3: a second instance never gets here — it quit at the top of
  // this file after the single-instance lock said no.
  if (!gotSingleInstanceLock) return;
  startupLog.log('ready', 'app ready — startup sequence begins');
  trackPowerState();

  // --- Step 1: store. Guarded: a failure must never block the window.
  let storeFailed = null;
  try {
    store = new Store(app.getPath('userData'));
    startupLog.log('store', 'store loaded from ' + store.file);
  } catch (e) {
    storeFailed = e;
    startupLog.log('store', 'FAILED to load store: ' + (e && e.message ? e.message : String(e)));
  }
  if (storeFailed) {
    // Degraded start, said out loud: the window still opens, and the
    // user is told in plain words instead of silently starting fresh.
    try {
      await dialog.showMessageBox({
        type: 'warning',
        title: 'BamBoost — saved data could not be loaded',
        message: 'BamBoost could not load its saved data, so it is starting with fresh settings. Your old data file was left untouched.',
        detail: 'Startup problem: ' + (storeFailed.message || String(storeFailed)) + '\n\nIf this keeps happening, send Astro the file %APPDATA%\\bamboost\\startup.log.',
        buttons: ['Continue'],
        defaultId: 0,
      });
    } catch (e) { /* a failed dialog must never block the window either */ }
    try {
      store = new Store(app.getPath('userData'));
      storeFailed = null;
      startupLog.log('store', 'store loaded on retry');
    } catch (e2) {
      startupLog.log('store', 'FAILED on retry too: ' + (e2 && e2.message ? e2.message : String(e2)) + ' — continuing degraded (no store)');
    }
  }

  // Feature build (2026-12-02): new default schedules never reach a PC
  // whose ccSchedules are already persisted — merge in any missing
  // default rows once, so a newly added schedule (e.g. the weekly
  // Browser Profile Doctor) actually appears. Never removes rows the
  // user deleted, never resets lastRun.
  try {
    if (store && store.data && Array.isArray(store.data.ccSchedules)) {
      const defaults = controlcentre.defaultSchedules();
      const have = new Set(store.data.ccSchedules.map((s) => s.id));
      let added = false;
      for (const d of defaults) {
        if (!have.has(d.id)) { store.data.ccSchedules.push({ ...d }); added = true; }
      }
      if (added) store.save();
    }
  } catch (e) { /* schedule merge is best-effort */ }

  // I47 (Brody's decision): no wallet-address history is saved at all.
  // Addresses written to clipboardLog before this fix are scrubbed on
  // launch — kind + timestamp survive, the address itself does not.
  try {
    if (store) {
      const log = store.data.clipboardLog || [];
      if (log.some((e) => e && (e.address || e.text))) {
        store.data.clipboardLog = log.map((e) => ({ ts: e.ts, kind: e.kind }));
        store.save();
      }
    }
  } catch (e) { /* scrub is best-effort */ }

  // I35: Focus Mode must end on its own — if the recorded end time
  // already passed while the app was closed, switch notifications
  // back on now instead of leaving them muted.
  try {
    const focusResult = checkFocusExpiry();
    if (focusResult && focusResult.catch) focusResult.catch(() => {});
  } catch (e) {
    startupLog.log('focus', 'checkFocusExpiry failed: ' + (e && e.message ? e.message : String(e)));
  }

  // v1.2.2: one-click updater (electron-updater + GitHub Releases).
  // Created once the store exists; the launch check is opt-in.
  try {
    if (store) {
      appUpdater = appUpdaterLib.createAppUpdater({ app, store, send: sendToRenderer });
      startupLog.log('updater', 'updater created (installed=' + app.isPackaged + ')');
    } else {
      startupLog.log('updater', 'skipped — no store (degraded start)');
    }
  } catch (e) {
    appUpdater = null;
    startupLog.log('updater', 'FAILED to create updater: ' + (e && e.message ? e.message : String(e)) + ' — updates unavailable this run, app continues');
  }

  // --- Step 5: the window — ALWAYS attempted, retried once. ---
  // v1.2.3: no startup failure above (or below) is allowed to silently
  // skip this. If the window cannot be created at all, the user gets a
  // plain-words error dialog instead of an invisible process.
  let windowOpened = false;
  try {
    createWindow();
    windowOpened = true;
    startupLog.log('window', 'createWindow() returned');
  } catch (e) {
    startupLog.log('window', 'FAILED to create window: ' + (e && e.message ? e.message : String(e)) + ' — retrying once');
    try {
      createWindow();
      windowOpened = true;
      startupLog.log('window', 'createWindow() succeeded on retry');
    } catch (e2) {
      startupLog.log('window', 'FAILED on retry too: ' + (e2 && e2.message ? e2.message : String(e2)));
    }
  }
  if (!windowOpened) {
    try {
      await dialog.showMessageBox({
        type: 'error',
        title: 'BamBoost — window could not open',
        message: 'BamBoost is running but its window could not be opened.',
        detail: 'The app is still running in the background. If this keeps happening, send Astro the file %APPDATA%\\bamboost\\startup.log.',
        buttons: ['OK'],
        defaultId: 0,
      });
    } catch (e) { /* a failed dialog must never throw here */ }
  }
  app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });

  // Launch diffs: what changed since BamBoost last ran?
  try {
    const prog = await programs.listPrograms();
    if (prog.available) {
      const prev = store.data.baselines.programs || [];
      const prevNames = new Set(prev.map((p) => p.DisplayName));
      const nowNames = new Set(prog.programs.map((p) => p.DisplayName));
      for (const p of prog.programs) if (!prevNames.has(p.DisplayName)) {
        store.addEvent('install', `Installed: ${p.DisplayName}`, `${p.Publisher || 'Unknown publisher'}${p.DisplayVersion ? ' · v' + p.DisplayVersion : ''}`, 'info');
      }
      for (const p of prev) if (!nowNames.has(p.DisplayName)) {
        store.addEvent('uninstall', `Removed: ${p.DisplayName}`, 'This program is no longer installed.', 'info');
      }
      store.setBaseline('programs', prog.programs.map((p) => ({ DisplayName: p.DisplayName, Publisher: p.Publisher, DisplayVersion: p.DisplayVersion })));
    }
    const gfx = await telemetry.getGraphics();
    // Null guard (perf sprint, 2026-12-02): getGraphics() returns null
    // on a failed read (N35 — unknown, not "no GPU"). A null read must
    // skip the baseline update entirely — NOT fall back to []: writing
    // [] as the baseline would make the next good read look like a
    // driver change and log a fabricated event, and the old code's
    // throw (caught below) at least left the baseline untouched.
    if (gfx) {
      const gfxNow = (gfx.controllers || []).map((c) => `${c.vendor} ${c.model} ${c.driverVersion || ''}`);
      const gfxPrev = store.data.baselines.graphics || [];
      if (gfxPrev.length && JSON.stringify(gfxPrev) !== JSON.stringify(gfxNow)) {
        store.addEvent('driver', 'Graphics driver changed', `Was: ${gfxPrev.join('; ') || 'none'}\nNow: ${gfxNow.join('; ') || 'none'}`, 'warning');
      }
      store.setBaseline('graphics', gfxNow);
    }
  } catch (e) {
    console.error('[bamboost] launch diff failed:', e.message);
  }

  // Record today's measured boot time for the startup-time trend.
  try {
    const bt = await updates.bootTime();
    if (bt.available) {
      const trend = store.data.baselines.bootTrend || [];
      trend.push({ sec: bt.bootSec, at: bt.measuredAt });
      store.data.baselines.bootTrend = trend.slice(-30);
      store.save();
    }
  } catch (e) { /* boot log unreadable — the UI says so */ }

  // BamShield real-time watchers (Downloads + folder guard).
  // Start/stop lives in startDownloadsWatcher()/startFolderGuard() so the
  // Control Centre toggles can flip them live.
  // v1.2.3: guarded as one step — a failure here must not kill the rest
  // of the startup sequence (or the window, which is already open).
  try {
    if (store.data.settings.shieldWatch) startDownloadsWatcher();
    if (store.data.settings.folderGuard) startFolderGuard();

    // Batch 3 live services.
    if (store.data.settings.lolbinWatch) startLolbinWatch();
    if (store.data.settings.parentalControls) startParentalTick();
    if (store.data.settings.desktopWidget) createWidgetWindow();
  } catch (e) {
    startupLog.log('services', 'background services failed to start: ' + (e && e.message ? e.message : String(e)));
  }
  // Widget snapshot push — adaptive (perf sprint, 2026-12-02). The
  // widget is its own always-on-top window, so its cadence follows
  // the WIDGET's visibility, not the main window's: while the widget
  // is visible and the machine is in use it still pushes every 2 s
  // (that is the widget's job — a glanceable live number, including
  // while gaming with the main window hidden). A minimised or hidden
  // widget gets nothing pushed, and when the machine has sat idle
  // 10+ min nobody is looking at it, so it drops to every 30 s
  // (widget.snapshotGapMs). The interval itself stays at 2 s so
  // coming back resumes live numbers at once. Note the widget ALSO
  // polls widget:snapshot itself every 2 s from widget.html — the
  // two paths are a known duplicate (see report); this gate only
  // quiets the push side of it.
  let lastWidgetPushAt = 0;
  setInterval(guarded(async () => {
    if (!widgetWindow || widgetWindow.isDestroyed()) return;
    if (widgetWindow.isMinimized() || !widgetWindow.isVisible()) return;
    const gap = widget.snapshotGapMs(idleSeconds());
    if (Date.now() - lastWidgetPushAt < gap) return;
    lastWidgetPushAt = Date.now();
    await pushWidgetSnapshot();
  }), 2000);
  recordTempHistory();
  setInterval(guarded(() => recordTempHistory()), 60 * 60 * 1000);
  // v1.2.2: opt-in automatic update check on launch (never auto-installs).
  // v1.2.3: guarded — the updater may be null after a failed creation.
  if (appUpdater) appUpdater.checkOnLaunch();

  // Idle-only scheduled ThreatDNA scan: every hour, only when the machine
  // is idle, nothing fullscreen is in front, and not on battery.
  setInterval(guarded(async () => {
    try {
      if (!store.data.settings.idleScans) return;
      const allowed = await idle.scanAllowed();
      if (!allowed.ok) return; // stays quiet — the UI shows the rule
      const procs = await telemetry.getProcesses();
      const res = security.threatScan(procs.list);
      store.addEvent('threat', `Idle ThreatDNA scan: ${res.findings.length ? res.findings.length + ' finding(s)' : 'clean'}`,
        res.findings.length ? res.findings.map((f) => f.title).join('; ') : `Scanned ${res.scanned} processes while you were away.`,
        res.findings.length ? 'warning' : 'success');
      if (res.findings.length) sendToRenderer('shield:scan-result', res);
      // BamShield Engine scheduled scan (Control Centre toggle): same idle
      // gate, quick scan of running processes + startup + temp folders.
      if (store.data.settings.engineScans !== false) {
        const meter = controlcentre.meterStart();
        const st = await startup.list();
        const exeFromCommand = (cmd) => {
          if (!cmd) return null;
          const m = /^"([^"]+\.(?:exe|bat|com|msi))"/i.exec(cmd) || /^(\S+\.(?:exe|bat|com|msi))/i.exec(cmd);
          return m ? m[1] : null;
        };
        const startupPaths = st.available ? st.entries.map((e) => exeFromCommand(e.command)).filter(Boolean) : [];
        const eres = await engine.quickScan(engineSignatures(), (procs.list || []).map((p) => p.path).filter(Boolean), startupPaths);
        controlcentre.meterEnd('engineScans', meter);
        const record = { id: Date.now().toString(36), at: new Date().toISOString(), mode: 'quick', scanned: eres.scanned, findings: eres.findings.length, durationMs: 0 };
        store.data.engineScans.unshift(record);
        store.data.engineScans = store.data.engineScans.slice(0, 50);
        store.save();
        if (eres.findings.length) {
          store.addEvent('threat', `Idle engine scan: ${eres.findings.length} finding(s)`,
            eres.findings.map((f) => f.file).join('; '), 'warning');
        }
      }
      // Port & Firewall Auditor (feature build 2026-12-02): same idle
      // gate as the ThreatDNA scan above, every idle hour.
      if (store.data.settings.portsAuditor !== false) {
        const audit = await ports.runAudit();
        if (audit.available) {
          store.data.portsAudit = audit;
          store.save();
          if (audit.findings.length) {
            store.addEvent('threat', `Port audit: ${audit.findings.length} finding(s)`, audit.findings.map((f) => f.title).join('; '), audit.findings.some((f) => f.severity === 'warning') ? 'warning' : 'info');
            sendToRenderer('ports:audit', audit);
          }
        }
      }
      // Network guardian (feature build 2026-12-02): same idle gate, at
      // most once a day — a full sweep takes up to ~30 s.
      if (store.data.settings.networkGuardian !== false) {
        const lastRun = store.data.networkGuardianLast ? new Date(store.data.networkGuardianLast.at).getTime() : 0;
        if (Date.now() - lastRun >= 24 * 60 * 60 * 1000) {
          const g = await languard.runGuardian(store.data.knownDevices || [], store.data.lanUnknownSeen || []);
          if (g.available) {
            store.data.lanUnknownSeen = languard.recordUnknownSeen(store.data.lanUnknownSeen || [], g.unknown);
            store.data.networkGuardianLast = g;
            store.save();
            if (g.findings.length) {
              store.addEvent('threat', `Network guardian: ${g.findings.length} finding(s)`, g.findings.map((f) => f.title).join('; '), g.findings.some((f) => f.severity === 'warning') ? 'warning' : 'info');
              sendToRenderer('lan:guardian', g);
            }
          }
        }
      }
    } catch (e) { /* never crash the app on a background scan */ }
  }), 60 * 60 * 1000);

  // Startup staging: if BamBoost itself launched at login, launch the
  // staged apps after their delays (in the background — never blocks).
  // Dead-switch wiring (2026-12-02): gated on the Control Centre
  // toggle — with staging off, nothing launches late. The OFF flip
  // itself restores normal entries (see unstageAllStagedApps, called
  // from applyToggle), so this gate can never strand an app.
  if (store.data.settings.startupStaging !== false && store.data.stagedApps && store.data.stagedApps.length) {
    staging.runStaged(store.data.stagedApps, (entry) => {
      store.addEvent('action', `Staged launch: ${entry.name}`,
        entry.ok ? `Launched ${entry.delaySec}s after sign-in.` : `Failed to launch: ${entry.error || 'unknown error'}`,
        entry.ok ? 'success' : 'warning');
    }).catch(() => {});
  }

  // Foreground game detection (Windows only): every 20s, check the
  // foreground window's process. If it's a known game, offer a boost.
  // Perf fix 2026-11-27: the old code cold-started a powershell.exe
  // AND recompiled the C# foreground type with Add-Type every 20 s.
  // Now it runs through the shared shell (the 'BamFg' type is defined
  // once per session, guarded by the PSTypeName check — see
  // foregroundExeNames above) and the interval is guarded so a slow
  // read can never overlap the next one. In slow (hidden/tray) mode
  // it runs at most every 60 s — a hidden window cannot be in front
  // of a game anyway.
  let lastGameSeen = null;
  let currentGameProfileGame = null;  let currentPowerProfileExe = null;
  let previousPowerPlan = null;
  let lastGameCheckAt = 0;
  setInterval(guarded(async () => {
    try {
      if (process.platform !== 'win32') return;
      if (pollMode === 'slow' && Date.now() - lastGameCheckAt < 60000) return;
      // Deep tier (hidden AND idle 10+ min): nobody is playing a game
      // while the machine sits untouched, so detection waits up to
      // 5 min between checks. The 60 s line above is kept verbatim —
      // the v1.2.4 verify script asserts it. A game starting wakes
      // the machine (idle resets), so detection is back to 20 s
      // before the player would notice the boost offer lagging.
      if (pollTier() === 'deep' && Date.now() - lastGameCheckAt < 300000) return;
      lastGameCheckAt = Date.now();
      const ps = `if (-not ([System.Management.Automation.PSTypeName]'BamFg').Type) { Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class BamFg { [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow(); [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint p); }' }; $h=[BamFg]::GetForegroundWindow(); $p=0; [BamFg]::GetWindowThreadProcessId($h,[ref]$p)|Out-Null; $w = Get-CimInstance Win32_Process -Filter "ProcessId=$p" -ErrorAction SilentlyContinue; if ($w) { $w.Name; $w.CommandLine }`;
      const stdout = await runPs(ps, { timeoutMs: 10000 });
      if (stdout == null) return;
      // M33: first line is the process name, the rest is its command
      // line — javaw.exe is only Minecraft when the command line
      // says so (see games.identifyGame).
      const lines = (stdout || '').split(/\r?\n/);
      const rawName = (lines[0] || '').trim();
      if (!rawName) return;
      const procName = rawName.replace(/\.exe$/i, '');
      const cmdLine = lines.slice(1).join(' ').trim();
      const game = games.identifyGame(procName + '.exe', cmdLine);
      if (game && game !== lastGameSeen) {
        lastGameSeen = game;
        // Dead-switch wiring (2026-12-02): the boost offer is only
        // sent when the Gaming Boost toggle is on. The detection loop
        // itself is NOT gated — it also drives the Gaming situation
        // profile and per-app power profiles. Manual Boost Mode from
        // the Gaming page still works with the toggle off.
        if (store.data.settings.gamingBoost !== false) sendToRenderer('game:detected', { game, process: procName });
        // Per-game boost profiles (feature build 2026-12-02): a saved
        // profile per game applies its power plan + boost automatically.
        // Per knob, double-gated: perGameProfiles toggle + the master
        // gate (powerPlanSwitching for the plan, gamingBoost for boost).
        if (store.data.settings.perGameProfiles !== false) {
          const prof = gameprofiles.get(store, game);
          if (prof) {
            currentGameProfileGame = game;
            const planOn = store.data.settings.powerPlanSwitching !== false;
            const boostOn = store.data.settings.gamingBoost !== false;
            // Ideas build (F3): battery-aware profiles — the battery
            // plan only applies when the PC is actually on battery
            // (read once, only when the profile carries one; the read
            // is the shared 30 s-cached batteryInfo). The master gate
            // blanks the battery plan too — without this a battery plan
            // would apply with power-plan switching off.
            let batteryDep = null;
            if (prof.batteryPlanGuid) {
              try {
                const batt = await battery.batteryInfo();
                batteryDep = { onBattery: batt.available ? (batt.hasBattery ? !batt.acConnected : false) : null };
              } catch (e) { batteryDep = { onBattery: null }; }
            }
            const toApply = { ...prof, powerPlanGuid: planOn ? prof.powerPlanGuid : null, batteryPlanGuid: planOn ? (prof.batteryPlanGuid || null) : null, boost: boostOn && prof.boost };
            const skipped = [];
            if (prof.powerPlanGuid && !planOn) skipped.push('Power-plan switching is off (master gate) — the profile plan was not applied.');
            if (prof.batteryPlanGuid && !planOn) skipped.push('Power-plan switching is off (master gate) — the profile battery plan was not applied.');
            if (prof.boost && !boostOn) skipped.push('Gaming Boost is off (master gate) — profile boost was not applied.');
            let procs = [];
            if (toApply.boost) procs = (await telemetry.getProcesses()).list || [];
            const res = await gameprofiles.apply(store, toApply, {
              activePlan: () => powerprofiles.activePlan(),
              setPlan: (guid) => powerprofiles.setActive(guid),
              startBoost: (list, fg) => gaming.startBoost(list, fg),
              processList: procs, manualBoostActive: !!(store.data.boost && store.data.boost.active),
              battery: batteryDep,
            });
            res.skipped = [...skipped, ...res.skipped];
            if (res.applied.plan || res.applied.boost) {
              store.addEvent('action', `Game profile applied: ${game}`, `Plan: ${res.applied.plan ? (res.applied.plan.name || res.applied.plan.guid) : 'unchanged'} · Boost: ${res.applied.boost ? res.applied.boost.count + ' processes' : 'off'}${res.skipped.length ? ' · ' + res.skipped.join(' ') : ''}`, 'info');
              sendToRenderer('gameprofile:applied', { game, ...res });
            }
          }
        }
      } else if (!game) {
        if (lastGameSeen && currentGameProfileGame) {
          await gameprofiles.restore(store, {
            setPlan: (guid) => powerprofiles.setActive(guid),
            stopBoost: (paused) => gaming.stopBoost(paused),
          }).catch(() => {});
          currentGameProfileGame = null;
        }
        lastGameSeen = null;
      }
      // Per-app power profiles: switch the Windows power plan when a
      // watched app is in front, restore the previous plan when it leaves.
      // Dead-switch wiring (2026-12-02): gated on the Control Centre
      // toggle AND the master powerPlanSwitching gate (situation
      // profiles honoured the master gate; this loop ignored both).
      // OFF while a per-app plan is active restores the previous plan
      // once via the else-branch below, so the machine is never left
      // on the app's plan with the feature "off".
      const ppEnabled = store.data.settings.perAppPowerProfiles !== false
        && store.data.settings.powerPlanSwitching !== false;
      const profiles = ppEnabled ? (store.data.powerProfiles || []) : [];
      const match = profiles.find((p) => p.exe.toLowerCase() === (procName + '.exe').toLowerCase());
      if (match) {
        if (currentPowerProfileExe !== procName) {
          powerprofiles.activePlan().then((active) => {
            if (active && active.guid !== match.planGuid) {
              previousPowerPlan = active.guid;
              powerprofiles.setActive(match.planGuid).then(() => { currentPowerProfileExe = procName; }).catch(() => {});
            }
          }).catch(() => {});
        }
      } else if (currentPowerProfileExe) {
        if (previousPowerPlan) powerprofiles.setActive(previousPowerPlan).catch(() => {});
        currentPowerProfileExe = null;
        previousPowerPlan = null;
      }
      // Situation profiles (Control Centre): app + fullscreen + time triggers.
      evaluateProfiles({
        foregroundExe: procName ? (procName + '.exe').toLowerCase() : null,
        isFullscreenGame: !!game,
      }).catch(() => {});
    } catch (e) { /* detection is best-effort */ }
  }), 20000);

  // Autopilot weekly digest: regenerate on Sundays (or if none exists).
  // Dead-switch wiring (2026-12-02): the automatic regeneration also
  // requires the weeklyDigest toggle — it used to run on Autopilot
  // alone. The manual refresh (autopilot:digest) stays ungated.
  setInterval(guarded(async () => {
    try {
      if (!store.data.settings.autopilot || store.data.settings.weeklyDigest === false) return;
      const last = store.data.weeklyDigest ? new Date(store.data.weeklyDigest.generatedAt) : null;
      const now = new Date();
      const isSunday = now.getDay() === 0;
      const stale = !last || (now - last) > 7 * 24 * 3600 * 1000;
      if (isSunday || stale) {
        store.data.weeklyDigest = await autopilot.generateDigest(store);
        store.save();
      }
    } catch (e) { /* digest is best-effort */ }
  }), 60 * 60 * 1000);

  // --- Control Centre services: start what the settings say is on. ---
  if (store.data.settings.respGuard !== false) startRespGuard();
  if (store.data.settings.sleepMode) startSleepWatcher();
  if (store.data.settings.remediationCopies !== false) startRemediationWatch();
  // Baseline at launch ONLY if none exists yet. Re-baselining on every
  // launch would bless whatever is on disk — including a file edited
  // while the app was closed — and the tamper check would never see it.
  if (store.data.settings.tamperProtect && !fs.existsSync(tamper.backupPath(app.getPath('userData')))) tamper.writeBackup(store, app.getPath('userData'));
  controlcentre.recordFootprint(store);

  // Perf fix 2026-11-27: start systeminformation's persistent
  // PowerShell (see telemetry.startPersistentShell). Without this,
  // every si query cold-starts its own powershell.exe — the main cause
  // of the spawn storm on Brody's laptop. Recycled every 30 min as
  // cheap insurance against a dead shell silently nulling metrics.
  // Both calls are no-ops off Windows and never throw.
  telemetry.startPersistentShell();
  setInterval(() => { try { telemetry.recyclePersistentShell(); } catch (e) { /* best-effort */ } }, 30 * 60 * 1000);

  // Footprint recorder: every 10 minutes, whole-app RAM/CPU, kept 7 days.
  setInterval(() => { try { controlcentre.recordFootprint(store); } catch (e) { /* best-effort */ } }, 10 * 60 * 1000);

  // Tamper check: every 30 seconds, settings integrity vs the last-known-good backup.
  setInterval(() => {
    try {
      if (!store.data.settings.tamperProtect) return;
      tamper.check(store, app.getPath('userData'));
    } catch (e) { /* best-effort */ }
  }, 30 * 1000);

  // Control Centre 60-second checker: schedules, temporary toggles, and
  // the battery + Wi-Fi profile triggers. Deep tier (hidden AND idle
  // 10+ min): at most every 5 minutes — a temporary toggle expiring or
  // a battery-triggered profile switching can wait 5 minutes while
  // nobody is at the machine. The interval stays at 60 s so returning
  // to the PC resumes full rate at once.
  let lastCcCheckAt = 0;
  setInterval(guarded(async () => {
    if (pollTier() === 'deep' && Date.now() - lastCcCheckAt < 5 * 60 * 1000) return;
    lastCcCheckAt = Date.now();
    try {
      // Temporary toggles ("try it for a day"): restore expired ones.
      const temps = store.data.ccTempToggles || {};
      let changed = false;
      for (const [id, t] of Object.entries(temps)) {
        if (Date.now() > new Date(t.offUntil).getTime()) {
          const row = controlcentre.CATALOGUE.find((r) => r.id === id);
          const restoreBeforeMB = await availableMB();
          // M63: the old code sent the "restored" event even when the
          // catalogue row was gone (no path to restore), so the
          // renderer's toast claimed a restore that never happened.
          const restored = !!(row && row.path);
          if (restored) {
            controlcentre.setPath(store, row.path, t.previous);
            if (row.live) applyToggle(id, t.previous === true);
          }
          delete temps[id];
          changed = true;
          const restoreEntry = controlcentre.logChange(store, `Temporary toggle ended: ${row ? row.name : id}`, false, t.previous, 'temporary toggle expired');
          measureSettingsDelta(id, restoreBeforeMB, restoreEntry);
          sendToRenderer('cc:temp-restored', { id, name: row ? row.name : id, restoredTo: t.previous, restored });
        }
      }
      if (changed) { store.data.ccTempToggles = temps; store.save(); if (store.data.settings.tamperProtect) tamper.writeBackup(store, app.getPath('userData')); }

      // Battery + Wi-Fi profile triggers.
      try {
        const b = await battery.batteryInfo();
        const patch = { battery: b.hasBattery ? { isCharging: b.isCharging, percent: b.percent } : null };
        const ssid = await currentSsid();
        const homeSsid = store.data.ccHomeSsid || null;
        patch.wifiUntrusted = ssid && homeSsid ? ssid !== homeSsid : false;
        await evaluateProfiles(patch);
      } catch (e) { /* triggers are best-effort */ }

      // Smart Hibernation: learn the nightly stop time, then hibernate
      // when the learned pattern + idle + on-battery all agree.
      // Skipped entirely when the toggle is off. Direct trigger (no
      // dialog): the user is by definition 45+ min idle at bedtime, so
      // a confirmation would never be seen. Hibernation preserves RAM,
      // so unsaved work survives it; game/render/fullscreen blocks
      // keep it from interrupting active work.
      if (store.data.settings.smartHibernation !== false) {
        try {
          const idleInfo = await idle.windowsIdleInfo();
          const now = new Date();
          if (idleInfo.available) {
            smarthibernation.recordNightStop(store, idleInfo.idleMs, now);
            const st = smarthibernation.status(store);
            const batt = await battery.batteryInfo();
            const battIn = batt.available
              ? { hasBattery: batt.hasBattery, isCharging: batt.isCharging, acConnected: batt.acConnected }
              : { unknown: true };
            // Cheap checks first; the process list + powercfg only run when
            // everything cheap already agrees (at most once a minute).
            const cheap = smarthibernation.evaluate({
              nightHour: st.nightHour, now, idleMs: idleInfo.idleMs, battery: battIn,
              gameRunning: !!lastGameSeen, fullscreen: !!idleInfo.fullscreen, renderNames: [],
              hibernate: { supported: undefined, spaceOk: undefined },
              alreadyFiredToday: smarthibernation.firedToday(store, now),
            });
            if (cheap.fire) {
              const procs = await telemetry.getProcesses();
              const renders = smarthibernation.checkRenders(procs.list || []);
              const avail = await hibernate.availability();
              // Ideas build (F3): OBS-aware block — only an actual
              // recording blocks hibernation now; idle OBS no longer
              // does. The websocket has no password configured yet
              // (no store key on purpose — plaintext store), so a
              // password-protected OBS falls back to the old presence
              // block, honestly: obsRecording stays null.
              let obsRecording = null;
              if ((procs.list || []).some((p) => (p.name || '').toLowerCase() === 'obs64.exe')) {
                try {
                  const obs = await smarthibernation.getObsRecordingState({ timeoutMs: 3000 });
                  obsRecording = obs.available ? obs.recording : null;
                } catch (e) { obsRecording = null; }
              }
              const full = smarthibernation.evaluate({
                nightHour: st.nightHour, now, idleMs: idleInfo.idleMs, battery: battIn,
                gameRunning: !!lastGameSeen, fullscreen: !!idleInfo.fullscreen, renderNames: renders,
                hibernate: { supported: avail.hibernateSupported, reason: avail.reason, spaceOk: avail.spaceOk },
                alreadyFiredToday: smarthibernation.firedToday(store, now),
                obsRecording,
              });
              if (full.fire) {
                smarthibernation.markFired(store, st.nightHour, now);
                store.addEvent('action', 'Smart Hibernation: hibernating', `Idle ${Math.round(idleInfo.idleMs / 60000)} min, usual stop about ${st.nightHour}:00, on battery.`, 'info');
                sendToRenderer('smart-hibernate:firing', { nightHour: st.nightHour });
                await hibernate.hibernateNow();
              }
            }
          }
        } catch (e) { /* smart hibernation is best-effort */ }
      }

      // Schedules: run what is due, only behind the idle/fullscreen/battery gate.
      const schedules = store.data.ccSchedules || controlcentre.defaultSchedules();
      const now = new Date();
      for (const sched of schedules) {
        if (!sched.enabled) continue;
        const next = controlcentre.nextRun(sched, sched.lastRun ? new Date(sched.lastRun) : new Date(now.getTime() - 24 * 3600 * 1000));
        if (next > now) continue;
        // Ideas build (F3): heavy work waits until after the learned
        // nightly stop (default +30 min). While still learning, or when
        // tonight's post-stop time already passed, the existing schedule
        // is kept — nothing is deferred. Only the heavy full scan is
        // deferred; reminders and the digest keep their own times.
        if (sched.id === 'sched-engine-full') {
          const hw = smarthibernation.heavyWorkRunAt(store, now);
          if (hw.runAt && new Date(hw.runAt) > now) continue;
        }
        // Due. Mark lastRun first so a slow action can't double-fire.
        sched.lastRun = now.toISOString();
        store.data.ccSchedules = schedules;
        store.save();
        runSchedule(sched).catch(() => {});
      }

      // Idle cleanup prompts (feature build 2026-12-02): only when
      // already idle, at most once per 30 min. Suggests only — nothing
      // is ever deleted without the user's say-so.
      if (store.data.settings.idleCleanupPrompts !== false && pollTier() !== 'fast'
          && idlecleanup.dueForCheck(store.data.idleCleanupLastCheck, Date.now())) {
        try {
          // Ideas build (F4): the prompt now carries a disk forecast
          // line when ≥7 days of real declining history exist.
          const decision = await idlecleanup.checkNow({ lastPromptAt: store.data.idleCleanupLastPrompt ? store.data.idleCleanupLastPrompt.at : null, diskHistory: store.data.diskHistory || [] });
          store.data.idleCleanupLastCheck = new Date().toISOString();
          if (decision.prompt) {
            // Ideas build (F3): quiet hours — after the learned
            // nightly stop, the toast is held until morning. The
            // timeline event still records the fact, and lastPromptAt
            // is NOT stamped, so the prompt can fire after quiet
            // hours end instead of being silently eaten.
            const quiet = smarthibernation.isQuietHours(store, new Date());
            if (!quiet.quiet) {
              store.data.idleCleanupLastPrompt = { at: decision.checkedAt, drive: decision.drive, freeBytes: decision.freeBytes, freePct: decision.freePct, reclaimableBytes: decision.reclaimableBytes };
              store.addEvent('action', `Disk space is low on ${decision.drive || 'the main drive'} — cleanup can free about ${(decision.reclaimableBytes / 1024 / 1024).toFixed(0)} MB`, decision.reason + ' Open Performance → Honest disk cleanup to choose what goes — nothing is deleted without your say-so.', 'warning');
              sendToRenderer('cc:schedule-due', { id: 'idle-cleanup-prompt', label: 'Disk space is low — cleanup suggested', message: decision.reason + ' Open Performance → Honest disk cleanup.' });
            } else {
              store.addEvent('action', `Disk space is low on ${decision.drive || 'the main drive'} (prompt held until morning)`, decision.reason, 'warning');
            }
          }
          store.save();
        } catch (e) { /* prompt evaluation is best-effort */ }
      }

      // Background repair queue (feature build 2026-12-02): only when
      // already idle and NOT on battery — a driver fix must never yank
      // a USB hub or Bluetooth radio out from under active use.
      if (store.data.settings.repairBackground !== false && !powerOnBattery && pollTier() !== 'fast'
          && (store.data.repairQueue || []).some((e) => e.status === 'queued')) {
        try {
          const out = await repairqueue.processQueue(store.data.repairQueue, { capsuleSnapshot: repairCapsuleSnapshot, logRepair: repairLogEntry }, {});
          store.data.repairQueue = out.queue; store.save();
          if (out.attempted) {
            store.addEvent('action', `Background repair queue: ${out.applied} applied, ${out.failed} failed, ${out.waitingForRestart} waiting for a restart`, out.results.map((r) => `${r.kind}: ${r.status}`).join('; '), out.failed ? 'warning' : 'success');
            // Ideas build (F3): quiet hours hold the toast, not the
            // fact — the timeline event above is already recorded.
            if (!smarthibernation.isQuietHours(store, new Date()).quiet) {
              sendToRenderer('cc:schedule-due', { id: 'repair-queue', label: 'Background repairs finished', message: `${out.applied} fix(es) applied in the background${out.waitingForRestart ? `, ${out.waitingForRestart} waiting for a restart` : ''}${out.failed ? `, ${out.failed} failed` : ''}. See Repair Centre for details.` });
            }
          }
        } catch (e) { /* background queue is best-effort */ }
      }

      // Ideas build (F4): re-diagnose ~5 min after a queue fix was
      // applied, and report whether the error actually cleared.
      // Same idle + not-on-battery gate as the runner above.
      if (store.data.settings.repairBackground !== false && !powerOnBattery && pollTier() !== 'fast'
          && repairqueue.dueRechecks(store.data.repairQueue || [], Date.now()).length) {
        try {
          const rc = await repairqueue.runRechecks(store.data.repairQueue, undefined, {});
          store.data.repairQueue = rc.queue; store.save();
          if (rc.checked) {
            store.addEvent('action', `Repair re-check: ${rc.checked} fix(es) re-diagnosed`, (rc.results || []).map((r) => `${r.label || r.kind}: ${r.cleared === true ? 'error cleared' : r.cleared === false ? 'still broken' : 'could not confirm'}`).join('; '), (rc.results || []).some((r) => r.cleared === false) ? 'warning' : 'success');
          }
        } catch (e) { /* re-diagnosis is best-effort */ }
      }

      // Ideas build (F1): live mic/cam tray indicator — refresh the
      // tray label only when it changes; this is the existing 60 s
      // checker, no new loop. "Live" means in use at the last check.
      if (store.data.settings.miccamGuard !== false && tray) {
        try {
          const live = await miccam.liveStatus();
          const label = miccam.trayLabel(live);
          if (label !== lastMiccamTrayLabel) {
            lastMiccamTrayLabel = label;
            tray.setToolTip('BamBoost — ' + label);
            rebuildTrayMenu(label);
          }
        } catch (e) { /* tray label is best-effort */ }
      }
    } catch (e) { /* checker is best-effort */ }
  }), 60 * 1000);

  // Control Centre Advanced rules: per-process priorities, disallowed
  // apps, keep-running — enforced every 20 seconds. One process-list
  // read per tick, shared by all three rule groups (perf sprint,
  // 2026-12-02): the old code asked telemetry.getProcesses() three
  // times per tick — once per group. The 3 s cache made the 2nd/3rd
  // calls cheap, but there is no reason to ask three times. The read
  // is still lazy: with no rules configured at all, no list is read.
  setInterval(guarded(async () => {
    try {
      const s = store.data.settings;
      let procsCache = null;
      const getList = async () => {
        if (!procsCache) procsCache = await telemetry.getProcesses();
        return procsCache.list || [];
      };
      // Per-process rules: "always run X at High".
      if (s.procRulesEnabled !== false && store.data.ccProcRules && store.data.ccProcRules.length) {
        const list = await getList();
        for (const rule of store.data.ccProcRules) {
          const p = list.find((x) => (x.name || '').toLowerCase() === rule.exe);
          if (!p) continue;
          const prio = rule.priority === 'high' ? '128' : rule.priority === 'above' ? '32768' : rule.priority === 'below' ? '16384' : '32';
          if (process.platform === 'win32') {
            execFile('wmic', ['process', 'where', `processid=${p.pid}`, 'call', 'setpriority', prio], { windowsHide: true }, () => {});
          }
        }
      }
      // Disallowed processes: terminate on sight (never protected ones).
      if (s.disallowedEnabled !== false && store.data.ccDisallowed && store.data.ccDisallowed.length) {
        const list = await getList();
        for (const exe of store.data.ccDisallowed) {
          if (procInfo.PROTECTED.has(exe)) continue;
          const p = list.find((x) => (x.name || '').toLowerCase() === exe);
          if (!p) continue;
          if (process.platform === 'win32') {
            execFile('taskkill', ['/F', '/PID', String(p.pid)], { windowsHide: true }, () => {});
          } else { try { process.kill(p.pid, 'SIGKILL'); } catch (e) { /* gone */ } }
          // M71: one timeline entry per exe per 10 minutes, not one per
          // 20-second tick while the process keeps respawning.
          const lastAt = lastDisallowedEventAt.get(exe) || 0;
          if (Date.now() - lastAt >= DISALLOWED_EVENT_COOLDOWN_MS) {
            lastDisallowedEventAt.set(exe, Date.now());
            store.addEvent('action', `Disallowed process ended: ${p.name}`, 'It was on your disallowed list, so BamBoost ended it on sight.', 'info');
          }
        }
      }
      // Keep-running: relaunch if they exited.
      if (s.keepRunningEnabled !== false && store.data.ccKeepRunning && store.data.ccKeepRunning.length) {
        const list = await getList();
        for (const rule of store.data.ccKeepRunning) {
          const running = list.some((x) => (x.name || '').toLowerCase() === rule.exe);
          if (!running && rule.path && fs.existsSync(rule.path)) {
            const { spawn } = require('child_process');
            spawn(rule.path, [], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
            store.addEvent('action', `Keep-running relaunched: ${rule.exe}`, 'It had exited, so BamBoost started it again.', 'info');
          }
        }
      }
    } catch (e) { /* rule enforcement is best-effort */ }
  }), 20 * 1000);

  // Track "full charge while plugged in" time for Battery Brain guidance.
  // Dead-switch wiring (2026-12-02): gated on the Control Centre toggle.
  setInterval(guarded(async () => {
    try {
      if (store.data.settings.batteryBrain === false) return;
      const info = await battery.batteryInfo();
      if (info.hasBattery && info.isCharging && info.percent >= 99) {
        if (!store.data.batteryFullSince) { store.data.batteryFullSince = Date.now(); store.save(); }
      } else if (store.data.batteryFullSince) {
        store.data.batteryFullSince = null;
        store.save();
      }
    } catch (e) { /* best-effort */ }
  }), 5 * 60 * 1000);
});

app.on('window-all-closed', () => {
  // If Boost Mode is on, restore processes before quitting.
  if (store && store.data.boost.active) {
    gaming.stopBoost(store.data.boost.pausedPids).catch(() => {});
  }
  if (process.platform !== 'darwin') app.quit();
});

/* ------------------------------------------------------------------ */
/* IPC — the only bridge between UI and the system                    */
/* ------------------------------------------------------------------ */

/** Full score computation (shared by the Dashboard and daily recording). */
async function computeScoreNow() {
  const [overview, cpuDetail, disks, network, def] = await Promise.all([
    telemetry.getOverview(), telemetry.getCpuDetail(), telemetry.getDisks(),
    telemetry.getNetwork(), security.defenderStatus(),
  ]);
  const st = await startup.list();
  // Ideas build (F3): hibernation readiness as a real sub-score —
  // one powercfg /a per compute, system drive's free space (same
  // drive hibernate.availability() uses). A failed check contributes
  // nothing; the headline score is untouched by hibernation.
  const sysDisk = (disks.filesystems || []).find((f) => f.mount === 'C:' || f.mount === 'C:\\') || (disks.filesystems || [])[0] || null;
  const hibernate = await hibernationcheck.check(runPs, {
    ramGB: overview.memTotal ? overview.memTotal / 1024 ** 3 : null,
    freeGB: sysDisk && sysDisk.available != null ? sysDisk.available / 1024 ** 3 : null,
  }).catch(() => ({ available: false, reason: 'Hibernation check failed.' }));
  const ctx = { overview, cpuDetail, disks, network, defender: def, startup: st, hibernate };
  const sc = computeScore(ctx);
  // M20: pass the score through as-is — a null score (nothing measured)
  // is "Unknown", never coerced to 0 (which used to read as "Protected").
  return { ...sc, mood: computeMood(ctx, sc.score) };
}

// --- Telemetry ------------------------------------------------------
ipcMain.handle('telemetry:overview', () => telemetry.getOverview());
ipcMain.handle('telemetry:sample', () => telemetry.getSample());
ipcMain.handle('telemetry:cpu', () => telemetry.getCpuDetail());
ipcMain.handle('telemetry:memory', () => telemetry.getMemDetail());
ipcMain.handle('telemetry:disks', () => telemetry.getDisks());
ipcMain.handle('telemetry:battery', () => telemetry.getBattery());
ipcMain.handle('telemetry:graphics', () => telemetry.getGraphics());
ipcMain.handle('telemetry:network', () => telemetry.getNetwork());
ipcMain.handle('telemetry:system', () => telemetry.getSystem());
ipcMain.handle('telemetry:processes', () => telemetry.getProcesses());

ipcMain.handle('score:compute', async () => {
  const [overview, cpuDetail, disks, network, def] = await Promise.all([
    telemetry.getOverview(), telemetry.getCpuDetail(), telemetry.getDisks(),
    telemetry.getNetwork(), security.defenderStatus(),
  ]);
  const st = await startup.list();
  const sysDisk = (disks.filesystems || []).find((f) => f.mount === 'C:' || f.mount === 'C:\\') || (disks.filesystems || [])[0] || null;
  const hibernate = await hibernationcheck.check(runPs, {
    ramGB: overview.memTotal ? overview.memTotal / 1024 ** 3 : null,
    freeGB: sysDisk && sysDisk.available != null ? sysDisk.available / 1024 ** 3 : null,
  }).catch(() => ({ available: false, reason: 'Hibernation check failed.' }));
  const ctx = { overview, cpuDetail, disks, network, defender: def, startup: st, hibernate };
  // M69: compute the score once and reuse it — the old code called
  // computeScore(ctx) twice (once for the spread, once for the mood).
  const sc = computeScore(ctx);
  return { ...sc, mood: computeMood(ctx, sc.score) };
});

// Ideas build (F4): low-disk badge state for the Dashboard — the
// same real free-space numbers as the prompt, non-interruptive. It
// only returns state; it never prompts.
ipcMain.handle('dashboard:low-disk-badge', async () => {
  const disks = await telemetry.getDisks().catch(() => ({ filesystems: [] }));
  return idlecleanup.lowDiskBadge((disks && disks.filesystems) || []);
});

// --- Processes: Why is this running? + End process ------------------
ipcMain.handle('process:explain', async (event, proc) => {
  const known = procInfo.lookup(proc.name);
  const loc = procInfo.genuineLocationCheck(proc.name, proc.path);
  const isProtected = procInfo.isProtected(proc.name);
  const result = unlock('first-why');
  return {
    name: proc.name, pid: proc.pid, ppid: proc.ppid, path: proc.path,
    cpu: proc.cpu, memMB: Math.round((proc.memRss || 0) / 1024 / 1024),
    // N11: priority comes straight from telemetry (systeminformation);
    // null when the OS did not report one — never invented.
    priority: proc.priority ?? null,
    known: known || null,
    genuine: loc,
    protected: isProtected,
    safeToClose: isProtected ? false : (known ? known.safeToClose : null),
    note: known ? known.note : null,
    newlyUnlocked: result.newly ? result.discovery : null,
  };
});

ipcMain.handle('process:end', async (event, { pid, name, memMB }) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (!pid || typeof pid !== 'number') return { ok: false, error: 'No process selected.' };
  if (procInfo.isProtected(name)) {
    return { ok: false, error: `${name} is a protected Windows component. BamBoost will never end it — doing so can crash your PC.` };
  }
  if (pid <= 4) return { ok: false, error: 'That process ID belongs to the system and cannot be ended.' };
  // N11 (Brody's decision #5, 2026-11-25): ONE warning popup before ending.
  // The dialog sits AFTER the guards (no popup for a process that would be
  // refused anyway) and BEFORE the kill — Cancel kills nothing and records
  // no Impact/event.
  const freed = memMB ? Math.round(memMB) : null;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: [`End ${name}`, 'Cancel'], defaultId: 1,
    title: `End ${name}?`,
    message: `End ${name} (PID ${pid})?`,
    detail: freed != null
      ? `Ending it frees roughly ${freed} MB of memory.\n\nSave any unsaved work in it first — ending a process cannot be undone.`
      : 'Save any unsaved work in it first — ending a process cannot be undone.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  try {
    if (process.platform === 'win32') {
      await new Promise((resolve, reject) => {
        execFile('taskkill', ['/PID', String(pid), '/F'], { windowsHide: true }, (err) => (err ? reject(err) : resolve()));
      });
    } else {
      process.kill(pid, 'SIGTERM');
    }
    store.addImpact('processesClosed', 1);
    store.addImpact('actionsTaken', 1);
    if (memMB) store.addImpact('ramFreedMB', Math.round(memMB));
    store.addEvent('action', `Ended process: ${name}`, `PID ${pid}${memMB ? ` · freed ~${Math.round(memMB)} MB` : ''}`, 'success');
    return { ok: true };
  } catch (e) {
    return { ok: false, error: `Could not end ${name}: ${e.message}` };
  }
});

// N11: end several processes at once — exactly ONE warning popup for the
// whole batch, shown BEFORE anything is killed. Same guards as process:end,
// applied per process; refused entries are reported, never killed, and never
// appear in the dialog.
ipcMain.handle('process:end-many', async (event, procs) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (!Array.isArray(procs) || !procs.length) return { ok: false, error: 'No processes selected.' };
  const killable = [];
  const refused = [];
  for (const p of procs) {
    if (!p || typeof p.pid !== 'number' || !p.pid) { refused.push({ name: (p && p.name) || 'Unknown', reason: 'No process selected.' }); continue; }
    if (procInfo.isProtected(p.name)) { refused.push({ name: p.name, pid: p.pid, reason: 'Protected Windows component — BamBoost will never end it.' }); continue; }
    if (p.pid <= 4) { refused.push({ name: p.name, pid: p.pid, reason: 'System process ID — cannot be ended.' }); continue; }
    killable.push({ pid: p.pid, name: p.name, memMB: p.memMB ? Math.round(p.memMB) : 0 });
  }
  if (!killable.length) {
    return { ok: false, error: `None of the selected processes can be ended: ${refused.map((r) => `${r.name} — ${r.reason}`).join('; ')}` };
  }
  const totalMB = killable.reduce((s, p) => s + (p.memMB || 0), 0);
  const lines = killable.map((p) => `${p.name} (PID ${p.pid}) — ~${p.memMB} MB`).join('\n');
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: [`End ${killable.length} process${killable.length > 1 ? 'es' : ''}`, 'Cancel'], defaultId: 1,
    title: `End ${killable.length} process${killable.length > 1 ? 'es' : ''}?`,
    message: `End ${killable.length} selected process${killable.length > 1 ? 'es' : ''}?`,
    detail: `${lines}\n\nEnding them frees roughly ${totalMB} MB of memory in total.\n\nSave any unsaved work in them first — ending a process cannot be undone.${refused.length ? `\n\nNot ended: ${refused.map((r) => `${r.name} (${r.reason})`).join('; ')}` : ''}`,
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const ended = [];
  const failed = [];
  for (const p of killable) {
    try {
      if (process.platform === 'win32') {
        await new Promise((resolve, reject) => {
          execFile('taskkill', ['/PID', String(p.pid), '/F'], { windowsHide: true }, (err) => (err ? reject(err) : resolve()));
        });
      } else {
        process.kill(p.pid, 'SIGTERM');
      }
      ended.push(p);
    } catch (e) {
      failed.push({ ...p, error: e.message });
    }
  }
  if (ended.length) {
    store.addImpact('processesClosed', ended.length);
    store.addImpact('actionsTaken', ended.length);
    const freedMB = ended.reduce((s, p) => s + (p.memMB || 0), 0);
    if (freedMB) store.addImpact('ramFreedMB', freedMB);
    store.addEvent('action', `Ended ${ended.length} process${ended.length > 1 ? 'es' : ''}: ${ended.map((p) => p.name).join(', ')}`,
      `PIDs ${ended.map((p) => p.pid).join(', ')}${freedMB ? ` · freed ~${freedMB} MB` : ''}${failed.length ? ` · ${failed.length} could not be ended` : ''}`, 'success');
  }
  if (!ended.length) return { ok: false, error: `Could not end any of the selected processes: ${failed.map((f) => `${f.name} — ${f.error}`).join('; ')}` };
  return { ok: true, ended: ended.length, freedMB: ended.reduce((s, p) => s + (p.memMB || 0), 0), failed };
});

// --- Startup --------------------------------------------------------
ipcMain.handle('startup:list', () => startup.list());
ipcMain.handle('startup:set', async (event, { entry, enable }) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const res = await startup.setEnabled(entry, enable);
  if (res.ok) {
    if (!enable) {
      store.addImpact('startupDisabled', 1);
      store.addImpact('actionsTaken', 1);
    }
    store.addEvent('startup', `${enable ? 'Enabled' : 'Disabled'} startup item: ${entry.name}`,
      `Source: ${entry.location}. ${enable ? 'It will run at sign-in again.' : 'A backup of the original setting was recorded, so this can be undone.'}`,
      enable ? 'info' : 'success');
    if (!enable) unlock('startup-investigator');
  }
  return res;
});

// --- BamCoach -------------------------------------------------------
ipcMain.handle('coach:evaluate', async () => {
  const [overview, cpuDetail, memDetail, disks, battery, procs, st, net] = await Promise.all([
    telemetry.getOverview(), telemetry.getCpuDetail(), telemetry.getMemDetail(),
    telemetry.getDisks(), telemetry.getBattery(), telemetry.getProcesses(),
    startup.list(), telemetry.getNetwork(),
  ]);
  return coach.evaluate({
    overview, cpuDetail, memDetail, disks, battery, processes: procs,
    startup: st, network: net,
  });
});

ipcMain.handle('coach:action', async (event, action) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  // Actions a recommendation can trigger. Each one is a real operation.
  if (action.type === 'restart-pc') {
    const choice = await dialog.showMessageBox(mainWindow, {
      type: 'question', buttons: ['Restart now', 'Cancel'], defaultId: 1,
      title: 'Restart your PC',
      message: 'Restart your PC now?',
      detail: 'Save any open work first. BamBoost will record the restart in Time Machine.',
    });
    if (choice.response === 0) {
      // M65: off Windows the shutdown call was skipped but the old code
      // still returned ok: true with "Restarting in 5 seconds." — and
      // recorded a Time Machine event for a restart that never
      // happened. Now the restart (and the record) only happen on
      // Windows; elsewhere it is an honest unavailable error.
      if (process.platform !== 'win32') {
        return { ok: false, error: 'Restarting from BamBoost is a Windows feature — this system is not Windows, so nothing was restarted.' };
      }
      store.addEvent('system', 'PC restarted from BamCoach', 'User restarted after a long uptime recommendation.', 'info');
      store.save();
      execFile('shutdown', ['/r', '/t', '5'], { windowsHide: true }, () => {});
      return { ok: true, note: 'Restarting in 5 seconds.' };
    }
    return { ok: false, note: 'Cancelled.' };
  }
  if (action.type === 'kill-process') {
    // Handled by the renderer calling process:end directly (it needs the
    // process row's mem figure for the Impact counter).
    return { ok: false, error: 'Use the Performance page to end a process.' };
  }
  return { ok: false, error: 'Unknown action.' };
});

// --- Health / Network / Programs ------------------------------------
ipcMain.handle('programs:list', () => programs.listPrograms());

// --- Security -------------------------------------------------------
ipcMain.handle('security:status', async () => {
  const [def, fw] = await Promise.all([security.defenderStatus(), security.firewallStatus()]);
  return { defender: def, firewall: fw };
});
ipcMain.handle('security:scan', async () => {
  const procs = await telemetry.getProcesses();
  const res = security.threatScan(procs.list);
  if (res.findings.length) {
    store.addImpact('threatsFlagged', res.findings.length);
    for (const f of res.findings) {
      store.addEvent('threat', f.title, f.detail, f.severity === 'danger' ? 'danger' : 'warning');
    }
  } else {
    store.addEvent('threat', 'ThreatDNA scan: clean', `Scanned ${res.scanned} processes. No impersonation or suspicious-location findings.`, 'success');
  }
  unlock('security-analyst');
  return res;
});

// --- BamShield real-time + quarantine ------------------------------
/** Vault access for files that did not come through the live watcher
 * (engine quarantines, restores after a restart): the running watcher
 * when it exists, else a throwaway instance that never starts watching
 * — quarantine()/restoreByVaultPath() only need the vault directory
 * and its key. */
function vaultWatcher() {
  return downloadsWatcher || new DownloadsWatcher(app.getPath('userData'), () => {});
}
ipcMain.handle('shield:findings', () => (downloadsWatcher ? downloadsWatcher.findings : []));
ipcMain.handle('shield:quarantine-list', () => {
  const list = downloadsWatcher ? downloadsWatcher.listQuarantine() : [];
  const reviewed = (store.data.quarantineReviewed || {});
  return list.map((e) => ({ ...e, reviewed: reviewed[e.name] || null }));
});
ipcMain.handle('shield:quarantine', async (event, findingId) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (!downloadsWatcher) return { ok: false, error: 'Downloads watcher is not running.' };
  // I59 (Brody's decision, 2026-11-25 ~06:53 MST): a REAL confirmation
  // pop-up before EVERY quarantine, while "Ask before quarantining" is
  // on (the store default). With the setting off, it quarantines at once.
  if (store.data.settings.quarantineAsk !== false) {
    const finding = downloadsWatcher.findings.find((x) => x.id === findingId);
    const choice = await dialog.showMessageBox(mainWindow, {
      type: 'warning', buttons: ['Move to quarantine vault', 'Cancel'], defaultId: 1,
      title: 'Quarantine this file?',
      message: `Move ${finding ? finding.file : 'this file'} to the quarantine vault?`,
      detail: (finding ? `Full path: ${finding.path}\n\n` : '') + 'The file is moved (never deleted) into BamBoost\'s encrypted vault, renamed so it cannot run. You can restore it any time.',
    });
    if (choice.response !== 0) return { ok: false, cancelled: true };
  }
  const res = downloadsWatcher.quarantine(findingId);
  if (res.ok) {
    // I11: the finding id and vault path live on the event, so Time
    // Machine undo finds exactly this file instead of guessing from
    // the title.
    const ev = store.addEvent('threat', 'File quarantined', `Moved to the BamBoost quarantine folder. Nothing was deleted — restore any time.`, 'success');
    ev.findingId = findingId; ev.quarantinePath = res.dest; store.save();
  }
  return res;
});
ipcMain.handle('shield:restore', async (event, findingId) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (!downloadsWatcher) return { ok: false, error: 'Downloads watcher is not running.' };
  const res = downloadsWatcher.restore(findingId);
  if (res.ok) store.addEvent('threat', 'File restored from quarantine', `Moved back to ${res.path}.`, 'info');
  return res;
});
// I56: restore straight from the vault by name — no in-memory finding
// needed, so it works after an app restart. The review UI calls this
// one file at a time (keep / restore / delete per file).
ipcMain.handle('shield:restore-vault', (event, vaultName) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const name = String(vaultName || '');
  if (!name || name.includes('/') || name.includes('\\') || name === '.' || name === '..') return { ok: false, error: 'Not a valid vault entry name.' };
  const full = path.join(app.getPath('userData'), 'quarantine', name);
  const res = vaultWatcher().restoreByVaultPath(full);
  if (res.ok) store.addEvent('threat', 'File restored from quarantine', `Moved back to ${res.path}.`, 'info');
  return res;
});
// I56: "get rid of it" — delete one vault entry (file + sidecar) for good.
ipcMain.handle('shield:delete-vault', (event, vaultName) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const name = String(vaultName || '');
  if (!name || name.includes('/') || name.includes('\\') || name === '.' || name === '..') return { ok: false, error: 'Not a valid vault entry name.' };
  const vaultDir = path.join(app.getPath('userData'), 'quarantine');
  const full = path.join(vaultDir, name);
  if (!full.startsWith(vaultDir + path.sep)) return { ok: false, error: 'That file is not inside the quarantine vault.' };
  try {
    fs.unlinkSync(full);
    try { fs.unlinkSync(full + '.json'); } catch (e) { /* no sidecar */ }
  } catch (e) {
    return { ok: false, error: 'Could not delete the vault file: ' + e.message };
  }
  store.addEvent('action', `Quarantine vault: deleted ${name}`, 'The vault copy was deleted for good. The live file (if any) was not touched.', 'info');
  return { ok: true, vaultName: name };
});
// I56: "keep it in quarantine" — records the review decision so the
// review screen shows the file as already reviewed instead of asking
// again. The file itself stays exactly where it is.
ipcMain.handle('shield:keep-vault', (event, vaultName) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const name = String(vaultName || '');
  if (!name || name.includes('/') || name.includes('\\') || name === '.' || name === '..') return { ok: false, error: 'Not a valid vault entry name.' };
  const reviewed = store.data.quarantineReviewed || {};
  reviewed[name] = { decision: 'keep', at: new Date().toISOString() };
  store.data.quarantineReviewed = reviewed;
  store.save();
  return { ok: true, vaultName: name, decision: 'keep' };
});

// --- Ransomware folder guard / Controlled Folder Access -------------
ipcMain.handle('guard:cfa-status', () => updates.controlledFolderAccess());
// Ideas build (F1): how many times CFA actually blocked something,
// counted from Defender's own event log (1123 blocked, 1124
// audit-mode near-miss). On-demand only — never on a loop.
ipcMain.handle('cfa:blocked', async () => {
  if (store.data.settings.cfaPrompt === false) return { available: false, reason: 'Controlled Folder Access prompt is off in Control Centre.' };
  return cfaprompt.readBlockedAttempts();
});
ipcMain.handle('guard:cfa-set', async (event, enable) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question',
    buttons: [enable ? 'Enable protection' : 'Disable protection', 'Cancel'],
    defaultId: 1,
    title: 'Controlled Folder Access',
    message: enable
      ? 'Enable Windows Controlled Folder Access?'
      : 'Disable Windows Controlled Folder Access?',
    detail: enable
      ? 'Windows will block untrusted apps from changing files in Documents, Pictures, Desktop and other protected folders. Some apps may ask for permission the first time.'
      : 'Your folders will no longer be guarded by Windows against ransomware-style changes.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await updates.setControlledFolderAccess(enable);
  if (res.ok) {
    store.addEvent('action', `Controlled Folder Access ${enable ? 'enabled' : 'disabled'}`,
      'Changed via Windows Defender settings at your request.', 'info');
  }
  return res;
});
ipcMain.handle('guard:bursts', () => store.data.guardBursts || []);

// --- Honest disk cleanup --------------------------------------------
ipcMain.handle('cleanup:scan', () => cleanup.scan());
ipcMain.handle('cleanup:delete', async (event, ids) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const items = cleanup.scan();
  const chosen = items.filter((i) => ids.includes(i.id));
  const totalMB = chosen.reduce((a, i) => a + i.bytes, 0);
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning',
    buttons: ['Delete these files', 'Cancel'],
    defaultId: 1,
    title: 'Delete selected cleanup items?',
    message: `Delete ${chosen.length} item(s), about ${(totalMB / 1024 / 1024).toFixed(1)} MB?`,
    // M66: the dialog used to show only names + sizes — the folder each
    // item is deleted from is now listed too, so you can check what is
    // about to go (a name alone does not say where it lives).
    detail: chosen.map((c) => `• ${c.name} — ${(c.bytes / 1024 / 1024).toFixed(1)} MB${c.dir ? ` (${c.dir})` : ''}`).join('\n') + '\n\nThis cannot be undone. Only the items you ticked will be removed.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = cleanup.deleteItems(ids);
  store.addImpact('storageFreedMB', Math.round(res.freed / 1024 / 1024));
  store.addImpact('actionsTaken', 1);
  store.addProof('Disk cleanup', +(totalMB / 1024 / 1024).toFixed(1), 0, 'MB junk', `${res.deletedFiles} files removed from: ${chosen.map((c) => c.name).join(', ')}.`);
  store.addEvent('action', `Disk cleanup freed ${(res.freed / 1024 / 1024).toFixed(1)} MB`,
    `${res.deletedFiles} files removed from: ${chosen.map((c) => c.name).join(', ')}.`, 'success');
  return { ok: true, ...res };
});

// --- Big-file & duplicate finder ------------------------------------
ipcMain.handle('filescan:pick-folder', async () => {
  const res = await dialog.showOpenDialog(mainWindow, { properties: ['openDirectory'] });
  if (res.canceled || !res.filePaths.length) return { ok: false, cancelled: true };
  return { ok: true, path: res.filePaths[0] };
});
ipcMain.handle('filescan:scan', async (event, root) => {
  const result = await filescan.scan(root, (p) => sendToRenderer('filescan:progress', p));
  return result;
});
ipcMain.handle('filescan:delete', async (event, paths) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning',
    buttons: ['Delete these files', 'Cancel'],
    defaultId: 1,
    title: `Delete ${paths.length} file(s)?`,
    message: 'These files will be permanently deleted. This cannot be undone.',
    // M66: the dialog used to list only the first 10 paths — every path
    // is listed now, so you can check exactly what is about to be deleted.
    detail: paths.join('\n'),
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  // filescan.deleteFiles refuses without { confirmed: true } (M15) —
  // the flag is only passed here, after the dialog above.
  const res = filescan.deleteFiles(paths, { confirmed: true });
  store.addImpact('storageFreedMB', Math.round(res.freed / 1024 / 1024));
  store.addImpact('actionsTaken', 1);
  store.addProof('Large / duplicate files removed', +(res.freed / 1024 / 1024).toFixed(1), 0, 'MB freed', `${res.deleted} file(s) deleted at your request.`);
  store.addEvent('action', `Deleted ${res.deleted} large/duplicate file(s)`, `Freed ${(res.freed / 1024 / 1024).toFixed(1)} MB.`, 'success');
  return { ok: true, ...res };
});

// --- Drivers / Windows Update / Boot time ---------------------------
ipcMain.handle('updates:drivers', () => updates.drivers());
ipcMain.handle('updates:pending', () => updates.pendingUpdates());
ipcMain.handle('updates:boot', () => updates.bootTime());
ipcMain.handle('updates:boot-history', () => updates.bootHistory());
ipcMain.handle('updates:boot-trend', () => store.data.baselines.bootTrend || []);

// --- Idle-only scan status ------------------------------------------
ipcMain.handle('idle:check', () => idle.scanAllowed());

// --- First-run Health Report ----------------------------------------
ipcMain.handle('health-report:first-run', () => !store.data.firstRunReportSeen);
// I17: pass the verified watcher protections in, so the report only
// lists protections actually running — never a fixed list of words.
ipcMain.handle('health-report:run', () => healthReport.run(store, { downloadsMonitoring: !!downloadsWatcher, folderGuard: !!folderGuard }));
ipcMain.handle('health-report:seen', () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.firstRunReportSeen = true;
  store.save();
  return { ok: true };
});

// --- App window / tray ----------------------------------------------
ipcMain.handle('app:show', () => { showWindow(); return { ok: true }; });
ipcMain.handle('app:quit', () => { isQuitting = true; app.quit(); return { ok: true }; });
// Read-only tray health check (v1.2.2 tray-menu fix): lets the app — and
// the headless harness — confirm the tray exists and the context menu is
// actually attached, with its labels. No mutation, no quit.
ipcMain.handle('tray:status', () => ({
  present: !!tray,
  menuLabels: trayMenu ? trayMenu.items.map((i) => (i.type === 'separator' ? '---' : (i.label || i.type))) : [],
}));

// --- Time Machine undo -----------------------------------------------
ipcMain.handle('timemachine:undo-info', (event, eventId) => {
  const ev = store.data.events.find((e) => e.id === eventId);
  if (!ev) return { possible: false, reason: 'That timeline event could not be found.' };
  return undo.undoInfo(ev);
});
ipcMain.handle('timemachine:undo', async (event, eventId) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const ev = store.data.events.find((e) => e.id === eventId);
  if (!ev) return { ok: false, error: 'That timeline event could not be found.' };
  const info = undo.undoInfo(ev);
  if (!info.possible) return { ok: false, error: info.reason };
  const res = await undo.performUndo(ev, {
    downloadsWatcher,
    setCFA: async (enable) => updates.setControlledFolderAccess(enable),
  });
  if (res.ok) {
    store.addEvent('action', `Undid: ${ev.title}`, `Reversed via Time Machine one-click undo.`, 'success');
    store.addImpact('actionsTaken', 1);
  }
  return res;
});

// --- Autopilot --------------------------------------------------------
ipcMain.handle('autopilot:digest', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (!store.data.weeklyDigest) store.data.weeklyDigest = await autopilot.generateDigest(store);
  return store.data.weeklyDigest;
});
ipcMain.handle('autopilot:refresh-digest', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.weeklyDigest = await autopilot.generateDigest(store);
  store.save();
  return store.data.weeklyDigest;
});

// --- Family Shield ----------------------------------------------------
ipcMain.handle('family:list', async () => {
  if (!store.data.familyPCs) {
    store.data.familyPCs = family.defaultFamily();
    store.save();
  }
  const pcs = store.data.familyPCs.map((pc) => ({
    ...pc,
    statusText: family.plainStatus(pc),
    live: pc.id === 'this-pc',
  }));
  // Attach this PC's live numbers.
  const ov = await telemetry.getOverview();
  const { computeScore } = require('./lib/score');
  const st = await startup.list();
  const def = await security.defenderStatus();
  const thisPc = pcs.find((p) => p.id === 'this-pc');
  if (thisPc) {
    const ctx = { overview: ov, cpuDetail: await telemetry.getCpuDetail(), disks: await telemetry.getDisks(), network: await telemetry.getNetwork(), defender: def, startup: st };
    thisPc.liveScore = computeScore(ctx).score;
    thisPc.liveProtection = def.available ? (def.realTimeProtection ? 'Protected — Defender real-time is on' : 'At risk — Defender real-time is off') : 'Protection status unknown';
  }
  return pcs;
});
ipcMain.handle('family:add', (event, pc) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (!store.data.familyPCs) store.data.familyPCs = family.defaultFamily();
  const entry = {
    id: Date.now().toString(36), name: pc.name || 'Unnamed PC', owner: pc.owner || '',
    kind: 'manual', notes: pc.notes || '', lastKnown: null,
  };
  store.data.familyPCs.push(entry);
  store.save();
  return { ok: true, pc: entry };
});
ipcMain.handle('family:update-status', (event, id, lastKnown) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const pc = (store.data.familyPCs || []).find((p) => p.id === id);
  if (!pc) return { ok: false, error: 'PC not found.' };
  pc.lastKnown = { ...lastKnown, at: new Date().toISOString() };
  store.save();
  store.addEvent('info', `Updated ${pc.name} status`, 'Manual last-known status entry.', 'info');
  return { ok: true };
});
ipcMain.handle('family:remove', (event, id) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (id === 'this-pc') return { ok: false, error: 'This PC cannot be removed from Family Shield.' };
  store.data.familyPCs = (store.data.familyPCs || []).filter((p) => p.id !== id);
  store.save();
  return { ok: true };
});

// --- Per-game intelligence -------------------------------------------
ipcMain.handle('games:libraries', async () => {
  const [steam, epic] = await Promise.all([games.steamGames(), games.epicGames()]);
  return { steam, epic };
});
ipcMain.handle('games:records', () => store.data.gameRecords || []);
ipcMain.handle('games:boost', async (event, gameName) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  // Apply Boost Mode with the game's exe excluded, record before/after.
  const before = await telemetry.getOverview();
  // I61: startBoost(processList, foregroundNames) — the game's exe is
  // the foreground name to EXCLUDE (never suspend the game itself).
  // The exe is looked up from the known-games table by display name.
  const procs = await telemetry.getProcesses();
  const gameExe = Object.keys(games.KNOWN_GAMES).find((exe) => games.KNOWN_GAMES[exe].toLowerCase() === String(gameName || '').toLowerCase());
  const res = await gaming.startBoost(procs.list, gameExe ? [gameExe.toLowerCase()] : []);
  // startBoost returns { targets, count } — each target carries its own
  // method ('suspended' | 'priority-lowered' | 'none'); there are no
  // .suspended/.lowered arrays and no .ok field.
  const suspended = res.targets.filter((t) => t.method === 'suspended').length;
  const lowered = res.targets.filter((t) => t.method === 'priority-lowered').length;
  setTimeout(async () => {
    const after = await telemetry.getOverview();
    const rec = {
      game: gameName, at: new Date().toISOString(),
      cpuBefore: before.cpuLoad != null ? Math.round(before.cpuLoad) : null,
      cpuAfter: after.cpuLoad != null ? Math.round(after.cpuLoad) : null,
      memBefore: before.memTotal ? Math.round((before.memUsed / before.memTotal) * 100) : null,
      memAfter: after.memTotal ? Math.round((after.memUsed / after.memTotal) * 100) : null,
      suspended, lowered,
    };
    store.data.gameRecords.unshift(rec);
    store.data.gameRecords = store.data.gameRecords.slice(0, 100);
    store.save();
    sendToRenderer('games:record', rec);
    // Ideas build (F3): after 2+ manual boosts of the same game,
    // suggest saving it as a profile. Never auto-creates one; the
    // renderer shows it with Save / Dismiss buttons.
    try {
      if (store.data.settings.perGameProfiles !== false) {
        const suggestions = gameprofiles.suggestProfiles(store);
        if (suggestions.length) {
          for (const s of suggestions) gameprofiles.markSuggested(store, s.game);
          store.save();
          sendToRenderer('gameprofile:suggest', { suggestions });
        }
      }
    } catch (e) { /* suggestions are best-effort */ }
  }, 8000);
  return { ok: true, ...res, note: 'Game boost applied. Before/after numbers are recorded after a few seconds of real telemetry.' };
});
let overlayWindow = null;
ipcMain.handle('games:overlay', (event, show) => {
  if (show) {
    if (overlayWindow && !overlayWindow.isDestroyed()) { overlayWindow.show(); return { ok: true }; }
    overlayWindow = new BrowserWindow({
      width: 220, height: 92, x: 20, y: 20,
      frame: false, transparent: true, alwaysOnTop: true, skipTaskbar: true,
      resizable: false, focusable: false,
      webPreferences: { nodeIntegration: false, contextIsolation: true },
    });
    overlayWindow.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(`
      <html><body style="margin:0;background:rgba(12,16,24,0.85);color:#E8F1FF;font:12px system-ui;border:1px solid #00D9FF55;border-radius:10px;padding:8px 10px;">
      <div style="font-weight:700;color:#00D9FF">BamBoost · live</div>
      <div id="t">CPU … · RAM … · Ping …</div>
      <div style="color:#8A94A8;font-size:10px">FPS is not measured — BamBoost does not hook the game.</div>
      <script>
        // M72: the old code fetched 'about:blank' here every 2 s for no
        // reason — the numbers below are fed by the main process (the
        // feed interval under this), so the fetch is gone.
        setInterval(() => {
          document.getElementById('t').textContent = 'CPU ' + (window._cpu ?? '…') + '% · RAM ' + (window._ram ?? '…') + '% · Ping ' + (window._ping ?? '…') + ' ms';
        }, 2000);
      </script></body></html>`));
    // Feed the overlay real numbers from the main process. Guarded
    // (perf sprint, 2026-12-02): this was the one bare async interval
    // left by the v1.2.4 fix. A slow tick could previously start a
    // second one on top of it; now a tick still in flight is skipped.
    // (The v1.2.4 verify script asserts exactly 1 bare / 12 guarded —
    // that expectation is now stale: 0 bare / 13 guarded. See report.)
    const feed = setInterval(guarded(async () => {
      if (!overlayWindow || overlayWindow.isDestroyed()) { clearInterval(feed); return; }
      try {
        const ov = await telemetry.getOverview();
        const net = await telemetry.getNetwork();
        overlayWindow.webContents.executeJavaScript(
          `window._cpu=${ov.cpuLoad != null ? Math.round(ov.cpuLoad) : 'null'};window._ram=${ov.memTotal ? Math.round(ov.memUsed / ov.memTotal * 100) : 'null'};window._ping=${net.pingMs != null ? net.pingMs : 'null'};`
        ).catch(() => {});
      } catch (e) { /* overlay closed */ }
    }), 2000);
    overlayWindow.on('closed', () => { overlayWindow = null; clearInterval(feed); });
    return { ok: true };
  }
  if (overlayWindow && !overlayWindow.isDestroyed()) overlayWindow.close();
  return { ok: true };
});

// --- Battery Brain ----------------------------------------------------
ipcMain.handle('battery:info', async () => {
  const info = await battery.batteryInfo();
  const fullMins = store.data.batteryFullSince
    ? Math.round((Date.now() - store.data.batteryFullSince) / 60000) : 0;
  return { ...info, guidance: battery.guidance(info, fullMins), fullChargeMinutes: fullMins };
});
ipcMain.handle('battery:plans', () => battery.powerPlans());
ipcMain.handle('battery:set-plan', async (event, guid, name) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Switch plan', 'Cancel'], defaultId: 1,
    title: 'Switch power plan?', message: `Switch to the "${name}" power plan?`,
    detail: 'This changes a Windows setting. You can switch back any time from the Health page.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await battery.setPowerPlan(guid, name);
  if (res.ok) store.addEvent('action', `Power plan switched to ${name}`, 'Changed at your request.', 'info');
  return res;
});

// --- Privacy dashboard ------------------------------------------------
ipcMain.handle('privacy:consent', () => privacy.allConsent());
ipcMain.handle('privacy:set-consent', async (event, capability, value) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: [value === 'Deny' ? 'Turn access off' : 'Turn access on', 'Cancel'], defaultId: 1,
    title: `${capability} access`,
    message: `${value === 'Deny' ? 'Turn off' : 'Turn on'} ${capability} access for all apps?`,
    detail: value === 'Deny'
      ? 'Apps will no longer be able to use your ' + capability + '. You can turn it back on any time.'
      : 'Apps will be able to request your ' + capability + ' again.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await privacy.setConsent(capability, value);
  if (res.ok) store.addEvent('action', `${capability} access ${value === 'Deny' ? 'turned off' : 'turned on'}`, 'Privacy setting changed at your request.', 'info');
  return res;
});
ipcMain.handle('privacy:telemetry-notes', async () => {
  const list = await programs.list();
  if (!list.available) return { available: false, reason: list.reason };
  return {
    available: true,
    notes: list.programs
      .map((p) => ({ name: p.name, note: privacy.telemetryNoteFor(p.name) }))
      .filter((x) => x.note)
      .map((x) => ({ name: x.name, note: x.note.note })),
  };
});

// --- Update everything in one place -----------------------------------
ipcMain.handle('updates:winget', () => winget.upgradeList());
ipcMain.handle('updates:winget-upgrade', async (event, id, name) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: [`Update ${name}`, 'Cancel'], defaultId: 1,
    title: `Update ${name}?`,
    message: `Install the available update for ${name} via winget?`,
    detail: 'This downloads and installs the update from the app\'s official source. BamBoost never updates anything without you picking it first.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await winget.upgrade(id, name);
  if (res.ok) {
    store.addEvent('action', `Updated ${name} via winget`, 'Installed at your request.', 'success');
    store.addImpact('actionsTaken', 1);
  }
  return res;
});
ipcMain.handle('updates:all', async () => {
  // Dead-switch wiring (2026-12-02): each check runs only when its
  // Control Centre toggle is on. An off check returns the same
  // unavailable shape the renderer already renders honestly — never
  // a fake "up to date". Each gates independently.
  const s = store.data.settings;
  const [drivers, wu, wg] = await Promise.all([
    s.updateChecksDrivers !== false ? updates.drivers() : Promise.resolve({ available: false, reason: 'Driver checks are off in Control Centre.' }),
    s.updateChecksWin !== false ? updates.pendingUpdates() : Promise.resolve({ available: false, reason: 'Windows Update checks are off in Control Centre.' }),
    s.updateChecksWinget !== false ? winget.upgradeList() : Promise.resolve({ available: false, reason: 'App update checks are off in Control Centre.' }),
  ]);
  return { drivers, windowsUpdates: wu, winget: wg };
});

// --- Rescue Mode ------------------------------------------------------
ipcMain.handle('rescue:errors', (event, days) => rescue.recentErrors(days || 7));
ipcMain.handle('rescue:reliability', (event, days) => rescue.reliability(days || 7));
ipcMain.handle('rescue:sfc', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Run System File Checker', 'Cancel'], defaultId: 1,
    title: 'Run System File Checker?',
    message: 'Run sfc /scannow to check Windows system files for damage?',
    detail: 'This is a built-in Windows repair tool. It scans protected system files and repairs what it can. It takes several minutes and needs administrator rights — if BamBoost is not running as admin, it will fail and say so.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await rescue.runSfc();
  if (res.ok) store.addEvent('action', 'System File Checker ran', (res.output || '').slice(0, 200), 'info');
  return res;
});

// --- Honest debloat ---------------------------------------------------
ipcMain.handle('debloat:list', () => debloat.list());
ipcMain.handle('debloat:remove', async (event, packageFullName, name) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: [`Remove ${name}`, 'Cancel'], defaultId: 1,
    title: `Remove ${name}?`,
    message: `Uninstall ${name} from this PC?`,
    detail: 'This removes the app only. Your files and account data stay where they are. You can reinstall it from the Microsoft Store any time.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await debloat.remove(packageFullName, name);
  if (res.ok) {
    store.addEvent('uninstall', `Removed app: ${name}`, 'Removed via the real Windows uninstall path, at your request.', 'info');
    store.addImpact('actionsTaken', 1);
  }
  return res;
});

// --- Browser guardian -------------------------------------------------
ipcMain.handle('browser-guardian:audit', () => extensions.audit());
ipcMain.handle('browser-guardian:disable', async (event, dir, name) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: [`Disable ${name}`, 'Cancel'], defaultId: 1,
    title: `Disable extension "${name}"?`,
    message: `Disable the "${name}" browser extension?`,
    detail: 'BamBoost renames its folder so the browser stops loading it. This is reversible — re-enable it from the same page.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = extensions.disableChromium(dir);
  if (res.ok) {
    store.addEvent('action', `Disabled browser extension: ${name}`, 'Reversible — the folder was renamed, not deleted.', 'success');
  }
  return res;
});
ipcMain.handle('browser-guardian:enable', (event, dir) => { const gate = requireAuth(); if (!gate.ok) return gate; return extensions.enableChromium(dir); });

// --- App usage insights ----------------------------------------------
ipcMain.handle('usage:userassist', () => usage.userAssist());
ipcMain.handle('usage:prefetch', () => usage.prefetch());

// --- Password & breach check (opt-in) ---------------------------------
ipcMain.handle('breach:check-password', (event, password) => breach.checkPassword(password));

// --- Network guardian -------------------------------------------------
ipcMain.handle('lan:sweep', async () => {
  const res = await lan.sweep((p) => sendToRenderer('lan:progress', p));
  if (res.available) {
    const known = new Set((store.data.knownDevices || []).map((d) => d.mac));
    res.devices = res.devices.map((d) => ({ ...d, known: d.mac ? known.has(d.mac) : false }));
  }
  return res;
});
ipcMain.handle('lan:wifi', () => lan.wifiSecurity());
ipcMain.handle('lan:mark-known', (event, mac, label) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (!store.data.knownDevices) store.data.knownDevices = [];
  const existing = store.data.knownDevices.find((d) => d.mac === mac);
  if (existing) existing.label = label;
  else store.data.knownDevices.push({ mac, label: label || 'My device' });
  store.save();
  return { ok: true };
});
ipcMain.handle('lan:known', () => store.data.knownDevices || []);
ipcMain.handle('lan:guardian', async () => {
  if (store.data.settings.networkGuardian === false) return { available: false, reason: 'Network guardian is off in Control Centre.' };
  const res = await languard.runGuardian(store.data.knownDevices || [], store.data.lanUnknownSeen || []);
  if (res.available) {
    store.data.lanUnknownSeen = languard.recordUnknownSeen(store.data.lanUnknownSeen || [], res.unknown);
    store.data.networkGuardianLast = res;
    store.save();
  }
  return res;
});
ipcMain.handle('lan:guardian-last', () => store.data.networkGuardianLast || null);

// --- Backup guardian --------------------------------------------------
ipcMain.handle('backup:status', () => backup.status());

// --- Startup staging --------------------------------------------------
ipcMain.handle('staging:list', () => store.data.stagedApps || []);
ipcMain.handle('staging:autostart-status', () => staging.bamboostAutoStart());
ipcMain.handle('staging:autostart-set', async (event, enable) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: [enable ? 'Let BamBoost start with Windows' : 'Stop BamBoost starting with Windows', 'Cancel'], defaultId: 1,
    title: 'BamBoost at startup',
    message: enable
      ? 'Let BamBoost start automatically when you sign in?'
      : 'Stop BamBoost starting automatically?',
    detail: enable
      ? 'Needed for startup staging to work: staged apps only launch if BamBoost itself starts at login. BamBoost idles tiny in the tray.'
      : 'Staged apps will stop launching until you turn this back on.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await staging.setBamboostAutoStart(enable);
  if (res.ok) store.addEvent('action', `BamBoost at startup ${enable ? 'enabled' : 'disabled'}`, 'Changed at your request.', 'info');
  return res;
});
ipcMain.handle('staging:add', async (event, entry) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  // Dead-switch wiring (2026-12-02): staging an app disables its normal
  // startup entry, so staging while the toggle is off would strand it —
  // refuse honestly instead. staging:remove still works while off.
  if (store.data.settings.startupStaging === false) return { ok: false, error: 'Startup staging is off in Control Centre — turn it on to stage apps.' };
  // entry: { name, command, args, delaySec } — disable its normal startup entry too.
  // startup.js exports setEnabled(entry, enable) — it needs the full
  // entry (source + current state), not just a name, and there is no
  // startup.set() (same bug workstream C just fixed in undo.js).
  // Look the entry up fresh; a missing entry is reported honestly
  // instead of throwing.
  const st = await startup.list();
  if (!st.available) return { ok: false, error: 'Could not read the startup list: ' + (st.reason || 'unknown error') };
  const target = (st.entries || []).find((e) => e.name === entry.name);
  if (!target) return { ok: false, error: `Startup entry "${entry.name}" was not found — it may have been removed already.` };
  const res = await startup.setEnabled(target, false);
  if (!res.ok) return { ok: false, error: 'Could not disable the normal startup entry: ' + (res.error || 'unknown error') };
  const staged = { ...entry, delaySec: entry.delaySec || 45, stagedAt: new Date().toISOString() };
  store.data.stagedApps.push(staged);
  store.save();
  store.addEvent('action', `Staged startup: ${entry.name}`, `Will launch ${staged.delaySec}s after sign-in instead of immediately.`, 'info');
  return { ok: true, staged };
});
ipcMain.handle('staging:remove', async (event, name) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.stagedApps = (store.data.stagedApps || []).filter((a) => a.name !== name);
  store.save();
  // Re-enable the normal entry (same setEnabled lookup as staging:add
  // — there is no startup.set()). A missing entry or unreadable list
  // still leaves the staged entry removed; the event says so honestly.
  let res = { ok: false, error: `Startup entry "${name}" was not found.` };
  try {
    const st = await startup.list();
    if (st.available) {
      const target = (st.entries || []).find((e) => e.name === name);
      if (target) res = await startup.setEnabled(target, true);
    } else {
      res = { ok: false, error: 'Could not read the startup list: ' + (st.reason || 'unknown error') };
    }
  } catch (e) { res = { ok: false, error: e && e.message ? e.message : String(e) }; }
  store.addEvent('action', `Unstaged startup: ${name}`, res.ok ? 'Normal startup entry re-enabled.' : 'Staged entry removed; re-enabling the normal entry failed — check the Startup page.', 'info');
  return { ok: true, reenabled: res.ok };
});

// --- Tab Intelligence ------------------------------------------------
ipcMain.handle('tabs:group', async () => {
  const procs = await telemetry.getProcesses();
  const groups = tabs.groupBrowsers(procs.list);
  const suspended = new Set((store.data.suspendedRenderers || []).map((r) => r.pid));
  for (const g of groups) for (const p of g.processes) p.suspended = suspended.has(p.pid);
  return groups;
});
ipcMain.handle('tabs:cdp', async (event, port) => { const gate = requireAuth(); if (!gate.ok) return gate; return tabs.cdpTabs(port || 9222); });
ipcMain.handle('tabs:cdp-available', async (event, port) => ({ available: await tabs.cdpAvailable(port || 9222) }));
ipcMain.handle('tabs:relaunch', async (event, browserExe, browserName) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: [`Relaunch ${browserName} with debugging`, 'Cancel'], defaultId: 1,
    title: 'Enable tab view?',
    message: `Relaunch ${browserName} with the remote-debugging port so BamBoost can see tab titles?`,
    detail: 'Why: without the debugging port, BamBoost can only show per-process costs — it cannot know which tab is which, and it will not guess.\n\nWhat happens: the browser closes (its session restore brings your tabs back) and reopens with --remote-debugging-port=9222. The port only listens on your own PC (localhost).',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await tabs.relaunchWithDebugging(browserExe, '--remote-debugging-port=9222');
  if (res.ok) store.addEvent('action', `Relaunched ${browserName} with debugging port`, res.oldBrowserExited === false ? 'The old browser was still running after 15 s when the new one started — check that no second copy opened with a locked profile.' : 'Tab titles are now visible to BamBoost on localhost only.', 'info');
  return res;
});
ipcMain.handle('tabs:sleep', async (event, pid, name) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (procInfo.PROTECTED.has((name || '').toLowerCase())) {
    return { ok: false, error: `${name} is a protected system process and can never be suspended.` };
  }
  const browser = tabs.browserOf(name || '');
  if (!browser) return { ok: false, error: 'Only browser renderer processes can be slept.' };
  const res = await tabs.sleepRenderer(pid);
  if (res.ok) {
    store.data.suspendedRenderers.push({ pid, name, browser, suspendedAt: new Date().toISOString() });
    store.save();
    store.addEvent('action', `Slept a ${browser} tab (PID ${pid})`, 'Renderer suspended — the tab stays open and can be woken any time.', 'info');
  }
  return res;
});
ipcMain.handle('tabs:wake', async (event, pid) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const res = await tabs.wakeRenderer(pid);
  if (res.ok) {
    store.data.suspendedRenderers = (store.data.suspendedRenderers || []).filter((r) => r.pid !== pid);
    store.save();
    store.addEvent('action', `Woke a sleeping tab (PID ${pid})`, 'Renderer resumed.', 'info');
  }
  return res;
});
ipcMain.handle('tabs:close', async (event, port, targetId) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  // Explicit CLOSE via CDP — labelled close, never sleep.
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Close this tab', 'Cancel'], defaultId: 1,
    title: 'Close this tab?',
    message: 'Close this browser tab? Unsaved work in the tab will be lost.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return tabs.cdpCloseTab(port || 9222, targetId);
});
ipcMain.handle('tabs:sleep-rules', () => store.data.tabSleepRules || { enabled: false, idleMinutes: 30 });
ipcMain.handle('tabs:sleep-rules-set', (event, rules) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.tabSleepRules = { enabled: !!rules.enabled, idleMinutes: Math.max(5, Math.min(240, rules.idleMinutes || 30)) };
  store.save();
  store.addEvent('action', `Auto-sleep tabs ${store.data.tabSleepRules.enabled ? 'enabled' : 'disabled'}`,
    store.data.tabSleepRules.enabled ? `Idle renderer processes (near 0% CPU for ${store.data.tabSleepRules.idleMinutes} min) will be suspended automatically. Audio/video tabs can look idle while playing — check before relying on it.` : 'Automatic tab sleeping is off.',
    'info');
  return { ok: true, rules: store.data.tabSleepRules };
});
ipcMain.handle('tabs:suspended', () => store.data.suspendedRenderers || []);

// --- Self-healing performance -----------------------------------------
ipcMain.handle('selfheal:rules', () => store.data.selfHealRules || {});
ipcMain.handle('selfheal:rules-set', (event, patch) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.selfHealRules = { ...(store.data.selfHealRules || {}), ...patch };
  store.save();
  const enabled = Object.entries(store.data.selfHealRules).filter(([, v]) => v).map(([k]) => k);
  store.addEvent('action', 'Self-heal rules updated', enabled.length ? `Approved rules: ${enabled.join(', ')}. BamBoost will only act under these rules.` : 'All self-heal rules are off — BamBoost will only recommend, never act.', 'info');
  return { ok: true, rules: store.data.selfHealRules };
});
ipcMain.handle('selfheal:status', () => {
  const evald = selfheal.evaluate(store);
  return {
    ...evald,
    samples: {
      memProcesses: Object.keys(store.data.selfHealHistory.mem || {}).length,
      diskSamples: (store.data.selfHealHistory.disk || []).length,
    },
    rules: store.data.selfHealRules || {},
  };
});
ipcMain.handle('selfheal:log', () => store.data.selfHealLog || []);

// --- Behavioral shield -------------------------------------------------
ipcMain.handle('behavioral:incidents', () => store.data.shieldIncidents || []);
ipcMain.handle('behavioral:identify', () => behavioral.identifySuspect());
ipcMain.handle('behavioral:kill', async (event, incidentId, pid, name) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const incident = (store.data.shieldIncidents || []).find((i) => i.id === incidentId);
  if (!incident) return { ok: false, error: 'Incident not found.' };
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: [`Kill ${name} now`, 'Cancel'], defaultId: 1,
    title: 'Kill this process?',
    message: `Kill ${name} (PID ${pid}) right now?`,
    detail: 'This is the process BamBoost measured writing the most data during the burst. The evidence is its write volume — not proof beyond doubt. Killing it stops whatever it was doing immediately.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return killSuspect(incident, { pid, name }, 'Killed at your request after a ransomware-style burst.');
});
ipcMain.handle('behavioral:restore', async (event, incidentId) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const incident = (store.data.shieldIncidents || []).find((i) => i.id === incidentId);
  if (!incident) return { ok: false, error: 'Incident not found.' };
  const files = (incident.touchedFiles || []).map((f) => {
    // touchedFiles entries may be bare filenames; resolve against the incident dir.
    return path.isAbsolute(f) ? f : path.join(incident.dir || '', f);
  });
  const res = await behavioral.restoreFromShadow(files, incident.ts);
  if (res.ok) {
    incident.restored = res.restored;
    incident.actions.push({ at: new Date().toISOString(), action: 'restored', count: res.restored.length, shadowAt: res.shadowAt });
    store.save();
    store.addEvent('action', `Restored ${res.restored.length} file(s) from shadow copy`, `Recovered from the Windows shadow copy taken ${res.shadowAt}. ${res.failed.length ? res.failed.length + ' file(s) could not be restored.' : ''}`, 'success');
  }
  return res;
});
ipcMain.handle('behavioral:shadows', () => behavioral.listShadowCopies());

// --- Canary files -------------------------------------------------------
ipcMain.handle('canary:status', () => ({ ...canary.status(), armed: !!store.data.canaryArmed, autoKill: !!store.data.canaryAutoKill }));
ipcMain.handle('canary:arm', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Plant canary files', 'Cancel'], defaultId: 1,
    title: 'Plant canary files?',
    message: 'Plant tripwire files in Documents, Pictures and Desktop?',
    detail: 'BamBoost creates a small file named "BamBoost-Canary-DO-NOT-DELETE.txt" in each folder. The file says inside it that it is a tripwire. No legitimate program ever touches these files — if anything does, BamBoost treats it as ransomware by definition. You will be told about every trip; nothing is killed unless you also enable auto-kill.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = canary.plant();
  store.data.canaryArmed = true;
  canaryMtimes = new Map();
  for (const c of canary.status().canaries) if (c.exists) canaryMtimes.set(c.file, c.mtime);
  store.save();
  store.addEvent('action', 'Canary files planted', `${res.planted.length} tripwire file(s) placed in Documents, Pictures and Desktop.`, 'success');
  return { ok: true, ...res };
});
ipcMain.handle('canary:disarm', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Remove canary files', 'Cancel'], defaultId: 1,
    title: 'Remove canary files?',
    message: 'Remove all canary tripwire files?',
    detail: 'The decoy files will be deleted from Documents, Pictures and Desktop. Ransomware will no longer trip them.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = canary.disarm();
  store.data.canaryArmed = false;
  store.save();
  store.addEvent('action', 'Canary files removed', 'Tripwires disarmed.', 'info');
  return { ok: true, ...res };
});
ipcMain.handle('canary:set-autokill', (event, enable) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.canaryAutoKill = !!enable;
  store.save();
  store.addEvent('action', `Canary auto-kill ${enable ? 'enabled' : 'disabled'}`,
    enable ? 'On a canary trip, BamBoost will kill the suspected process immediately, without asking first. You enabled this in advance.' : 'On a canary trip, BamBoost will alert you and ask before killing anything.',
    'info');
  return { ok: true, autoKill: store.data.canaryAutoKill };
});

// --- Proof (before/after measurements) --------------------------------
/* ---------------- The 25 ideas: P0 ------------------------------ */
// Crash Translator
ipcMain.handle('crash:recent', async (event, days) => crash.recentCrashes(days || 7));
ipcMain.handle('crash:translate', (event, code) => crash.translateStopCode(code));

// SSD Health Forecaster
ipcMain.handle('ssd:forecast', () => ssd.forecast());

// Driver Time Capsule
ipcMain.handle('capsule:snapshot', async (event, label) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const res = await capsule.snapshot(app.getPath('userData'), label || 'Manual snapshot');
  if (res.ok) {
    store.data.capsuleRecords.unshift(res.record);
    store.data.capsuleRecords = store.data.capsuleRecords.slice(0, 20);
    store.save();
    store.addEvent('action', `Driver capsule created (${res.record.drivers} drivers)`, `Snapshot saved to ${res.record.dir}. Restore it any time from the Updates page.`, 'success');
  }
  return res;
});
ipcMain.handle('capsule:list', () => store.data.capsuleRecords || []);
ipcMain.handle('capsule:restore', async (event, id) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Restore these drivers', 'Cancel'], defaultId: 1,
    title: 'Restore driver capsule?',
    message: 'Reinstall the drivers from this capsule?',
    detail: 'This reinstalls the snapshotted drivers over the current ones. Some changes only take effect after a restart.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await capsule.restore(app.getPath('userData'), id);
  if (res.ok) store.addEvent('action', 'Driver capsule restored', `Restored capsule ${id}. ${res.note}`, 'success');
  return res;
});

// RAM Upgrade Advisor
ipcMain.handle('ram:verdict', () => ram.verdict(store.data.ramSamples || []));

// Download Reputation Check
ipcMain.handle('reputation:check', async (event, filePath) => {
  const known = new Set(store.data.knownGoodHashes || []);
  const res = await reputation.check(filePath, known);
  if (res.ok) {
    store.data.reputationHistory.unshift({ ts: new Date().toISOString(), file: require('path').basename(filePath), hash: res.hash, verdict: res.verdict, reason: res.reason });
    store.data.reputationHistory = store.data.reputationHistory.slice(0, 100);
    store.save();
  }
  return res;
});
ipcMain.handle('reputation:history', () => store.data.reputationHistory || []);

/* ---------------- The 25 ideas: P1 ------------------------------ */
ipcMain.handle('gamedoctor:diagnose', () => {
  // Dead-switch wiring (2026-12-02): when off, return the full shape
  // with an info finding — the renderer reads findings/steam/epic
  // directly and cannot handle a bare {available:false}.
  if (store.data.settings.gameDoctor === false) return { steam: [], epic: [], steamAvailable: false, epicAvailable: false, steamReason: '', epicReason: '', findings: [{ level: 'info', title: 'Game Library Doctor is off', detail: 'Turn it on in Control Centre → Performance to run the check.' }] };
  return gamedoctor.diagnose();
});
ipcMain.handle('miccam:history', () => miccam.allHistory());
ipcMain.handle('miccam:log', () => ({
  enabled: store.data.settings.miccamGuard !== false,
  log: store.data.miccamLog || [],
}));
// Ideas build (F1): live mic/cam status + one-click block. Live means
// "in use at the last check" — a start with no recorded stop. Block
// writes the real ConsentStore value and verifies it stuck; the
// confirm dialog names the app, because a block can break a call
// already in progress.
ipcMain.handle('miccam:live', async () => {
  if (store.data.settings.miccamGuard === false) return { available: false, reason: 'Mic/Camera Guard is off in Control Centre.' };
  return miccam.liveStatus();
});
ipcMain.handle('miccam:set-access', async (event, capability, appKey, allow) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (store.data.settings.miccamGuard === false) return { ok: false, error: 'Mic/Camera Guard is off in Control Centre.' };
  const cap = capability === 'webcam' ? 'Camera' : 'Microphone';
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: [allow ? `Allow ${cap} for this app` : `Block ${cap} for this app`, 'Cancel'], defaultId: 1,
    title: allow ? 'Allow mic/camera access?' : 'Block mic/camera access?',
    message: `${allow ? 'Allow' : 'Block'} ${cap} for ${appKey}?`,
    detail: allow
      ? 'The app will be able to use the device again.'
      : 'The app will no longer be able to use the device. If it is using it right now, it may need to be restarted before the block takes effect.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return miccam.setAppAccess(capability, appKey, allow);
});
ipcMain.handle('miccam:set-master', async (event, capability, allow) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (store.data.settings.miccamGuard === false) return { ok: false, error: 'Mic/Camera Guard is off in Control Centre.' };
  const cap = capability === 'webcam' ? 'Camera' : 'Microphone';
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: [allow ? `Allow ${cap} for all apps` : `Block ${cap} for all apps`, 'Cancel'], defaultId: 1,
    title: allow ? 'Allow the device for all apps?' : 'Block the device for all apps?',
    message: `${allow ? 'Allow' : 'Block'} ${cap} for every app on this PC?`,
    detail: allow
      ? 'Every app will be able to ask for the device again.'
      : 'No app will be able to use the device until you allow it again. Apps using it right now may need a restart before the block takes effect.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return miccam.setMasterAccess(capability, allow);
});
ipcMain.handle('wifi:scan', () => {
  // Dead-switch wiring (2026-12-02): the on-demand scan only runs
  // when its toggle is on. No recurring schedule exists to gate.
  if (store.data.settings.wifiOptimizer === false) return { available: false, reason: 'Wi-Fi Optimizer scans are off in Control Centre.' };
  return wifi.scan();
});
ipcMain.handle('photos:find', async (event, root) => {
  const pictures = root || require('path').join(require('os').homedir(), 'Pictures');
  return photos.findDuplicates(pictures);
});
ipcMain.handle('photos:delete', async (event, paths) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: ['Delete these photos', 'Cancel'], defaultId: 1,
    title: 'Delete photos?',
    message: `Delete ${paths.length} photo(s)?`,
    // M66: the dialog used to show only a count — the paths are listed
    // now, so you can check exactly what is about to be deleted.
    detail: paths.join('\n') + '\n\nThis permanently deletes the selected files. They do not go to the Recycle Bin.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = photos.deleteFiles(paths);
  if (res.deleted) {
    store.addProof('Deleted duplicate photos', +(res.freed / 1024 / 1024).toFixed(1), 0, 'MB freed', `${res.deleted} file(s) deleted at your request.`);
    store.addEvent('action', `Deleted ${res.deleted} duplicate photo(s)`, `${(res.freed / 1024 / 1024).toFixed(1)} MB freed.`, 'success');
    store.addImpact('storageFreedMB', Math.round(res.freed / 1024 / 1024));
  }
  return res;
});
ipcMain.handle('recovery:list', () => recovery.list());
ipcMain.handle('recovery:restore', async (event, item) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const res = recovery.restore(item);
  if (res.ok) store.addEvent('action', `Recovered ${require('path').basename(item.originalPath)}`, `Restored to ${res.restoredTo}.`, 'success');
  return res;
});
// Exportable Health Report (one-page PDF from live telemetry)
ipcMain.handle('report:pdf', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  try {
    const [ov, cpuD, mem, disks, bat, boot, def, fw, procs] = await Promise.all([
      telemetry.getOverview(), telemetry.getCpuDetail(), telemetry.getMemDetail(), telemetry.getDisks(),
      battery.batteryInfo(), updates.bootTime(), security.defenderStatus(), security.firewallStatus(), telemetry.getProcesses(),
    ]);
    const scoreRes = computeScore({ overview: ov, cpuDetail: { temperatureC: cpuD.temperatureC }, defender: def, network: null, startup: { available: false, entries: [] } });
    const html = report.buildHtml({
      score: scoreRes.score, mood: computeMood({ overview: ov, cpuDetail: { temperatureC: cpuD.temperatureC } }, scoreRes.score).label,
      cpu: ov.cpuLoad, memory: mem.total ? { usedGB: (mem.used / 1024 ** 3).toFixed(1), totalGB: (mem.total / 1024 ** 3).toFixed(1) } : null,
      disks, battery: bat, boot, defender: def.available ? (def.realTimeProtection ? 'Real-time protection on' : 'Real-time protection OFF') : 'Not available',
      firewall: fw.available ? Object.entries(fw.profiles || {}).map(([k, v]) => `${k}: ${v}`).join(', ') : 'Not available',
      topProcesses: (procs.list || []).slice(0, 8), recentEvents: (store.data.events || []).slice(0, 8),
      impact: store.data.impact, generatedAt: new Date().toLocaleString(),
    });
    const win = new BrowserWindow({ show: false, webPreferences: { sandbox: true } });
    await win.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(html));
    const pdf = await win.webContents.printToPDF({ printBackground: true, pageSize: 'A4' });
    win.destroy();
    const { filePath } = await dialog.showSaveDialog(mainWindow, { defaultPath: 'BamBoost-Health-Report.pdf', filters: [{ name: 'PDF', extensions: ['pdf'] }] });
    if (!filePath) return { ok: false, cancelled: true };
    require('fs').writeFileSync(filePath, pdf);
    store.addEvent('action', 'Health Report exported', `One-page PDF saved to ${filePath}.`, 'success');
    return { ok: true, path: filePath };
  } catch (e) {
    return { ok: false, error: e.message };
  }
});
// Health Score History
ipcMain.handle('score:history', () => store.data.scoreHistory || []);

/* ---------------- The 25 ideas: P2 ------------------------------ */
ipcMain.handle('clipboard:status', () => ({ enabled: !!store.data.clipboardGuard, log: (store.data.clipboardLog || []).slice(0, 50) }));
ipcMain.handle('clipboard:set', (event, enable) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.clipboardGuard = !!enable;
  store.save();
  return { ok: true, enabled: !!enable };
});
ipcMain.handle('clipboard:clear', () => { const gate = requireAuth(); if (!gate.ok) return gate; return clipboard.clear(); });
ipcMain.handle('hibernate:availability', async () => {
  // Feature build (2026-12-02): when the check toggle is off, return
  // the same shape with no reading, so the Power page says so instead
  // of probing. Otherwise the honest one-line powercfg check.
  if (store.data.settings.hibernationCheck === false) return { available: false, reason: 'Hibernation availability check is off in Control Centre.' };
  let disk = null;
  try {
    const ov = await telemetry.getOverview();
    const disks = await telemetry.getDisks();
    const sysDisk = (disks.filesystems || []).find((d) => d.mount === 'C:' || d.mount === 'C:\\') || (disks.filesystems || [])[0];
    disk = {
      ramGB: ov.memTotal ? ov.memTotal / 1024 ** 3 : null,
      freeGB: sysDisk ? sysDisk.available / 1024 ** 3 : null,
    };
  } catch (e) { /* disk numbers stay unknown — the check still runs */ }
  return hibernationcheck.check(runPs, disk);
});
ipcMain.handle('smarthibernate:status', () => {
  if (store.data.settings.smartHibernation === false) return { available: false, reason: 'Smart Hibernation is off in Control Centre.' };
  return { available: true, ...smarthibernation.status(store) };
});
// Ideas build (F3): "wake for updates" pairing — which devices can
// wake the PC, next to the learned stop time. Read-only; nothing is
// armed or disarmed.
ipcMain.handle('smarthibernate:wake', async () => {
  if (store.data.settings.smartHibernation === false) return { available: false, reason: 'Smart Hibernation is off in Control Centre.' };
  const wake = await smarthibernation.getWakeArmedDevices(powershell.runPs);
  return { ...wake, summary: smarthibernation.wakePairingSummary(store, wake) };
});
ipcMain.handle('hibernate:now', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Hibernate now', 'Cancel'], defaultId: 1,
    title: 'Hibernate now?',
    message: 'Put the PC into hibernation now?',
    detail: 'Everything is saved to disk and the PC powers off. Waking resumes exactly where you left off.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return hibernate.hibernateNow();
});
ipcMain.handle('fan:probe', () => {
  // Dead-switch wiring (2026-12-02): when off, return the same shape
  // with no reading, so the Health page says so instead of probing.
  // recordTempHistory() calls fan.probe() directly and is gated by
  // the tempHistory toggle instead — the daily temperature sample
  // keeps running. A background heat warning is not built; the page
  // warning is the feature this gates.
  if (store.data.settings.fanMonitoring === false) return { cpuTemp: null, cores: [], wmiFanControl: false, vendorTools: [], controllable: false, verdict: 'Fan monitoring is off in Control Centre.', danger: false, hotNow: false, hotForSec: 0 };
  return fan.probe();
});
ipcMain.handle('installers:scan', () => installers.scan());
ipcMain.handle('installers:delete', async (event, paths) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: ['Delete these installers', 'Cancel'], defaultId: 1,
    title: 'Delete old installers?',
    message: `Delete ${paths.length} installer file(s)?`,
    // M66: the dialog used to show only a count — the paths are listed
    // now, so you can check exactly what is about to be deleted.
    detail: paths.join('\n') + '\n\nInstallers are only useful if you plan to reinstall that program. Deleting them does not uninstall anything.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = installers.deleteFiles(paths);
  if (res.deleted) {
    store.addProof('Deleted old installers', +(res.freed / 1024 / 1024).toFixed(1), 0, 'MB freed', `${res.deleted} file(s) deleted at your request.`);
    store.addEvent('action', `Deleted ${res.deleted} old installer(s)`, `${(res.freed / 1024 / 1024).toFixed(1)} MB freed.`, 'success');
    store.addImpact('storageFreedMB', Math.round(res.freed / 1024 / 1024));
  }
  return res;
});
ipcMain.handle('contextmenu:list', () => contextmenu.list());
ipcMain.handle('contextmenu:disable', async (event, key, name) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Disable this handler', 'Cancel'], defaultId: 1,
    title: 'Disable right-click handler?',
    message: `Disable "${name}" from the right-click menu?`,
    detail: 'BamBoost backs up the registry value first, so you can restore it any time from this page.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await contextmenu.disable(key);
  if (res.ok) {
    store.data.contextMenuBackups.push({ ...res.backup, name, disabledAt: new Date().toISOString() });
    store.save();
    store.addEvent('action', `Disabled right-click handler: ${name}`, 'Backup recorded — restore any time.', 'success');
  }
  return res;
});
ipcMain.handle('contextmenu:backups', () => store.data.contextMenuBackups || []);
ipcMain.handle('contextmenu:restore', async (event, key) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const backup = (store.data.contextMenuBackups || []).find((b) => b.key === key);
  if (!backup) return { ok: false, error: 'No backup found for that handler.' };
  const res = await contextmenu.restore(backup);
  if (res.ok) {
    store.data.contextMenuBackups = store.data.contextMenuBackups.filter((b) => b.key !== key);
    store.save();
    store.addEvent('action', `Restored right-click handler: ${backup.name || key}`, '', 'success');
  }
  return res;
});
ipcMain.handle('profiledoctor:summary', () => profiledoctor.profileSummary());
ipcMain.handle('profiledoctor:last-check', () => store.data.profileDoctorLastCheck || null);
ipcMain.handle('profiledoctor:clear-cache', async (event, root, subProfile) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: ['Clear cache', 'Cancel'], defaultId: 1,
    title: 'Clear browser cache?',
    message: 'Clear the browser cache folders?',
    detail: 'This deletes cached files only — logins, history and bookmarks are kept. The browser must be closed first.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = profiledoctor.clearCache(root, subProfile);
  // I52: the refusal reason (errors[0] — e.g. the browser is still
  // running) and the partial flag travel back to the renderer in the
  // result itself, so Brody sees them instead of a bare failure.
  if (res.ok && res.freed) {
    store.addProof('Cleared browser cache', +(res.freed / 1024 / 1024).toFixed(1), 0, 'MB freed', 'Cache folders removed; logins and history kept.' + (res.partial ? ' Size totals stopped at the count limit, so the freed total may be low.' : ''));
    store.addEvent('action', 'Cleared browser cache', `${(res.freed / 1024 / 1024).toFixed(1)} MB freed.${res.partial ? ' Some folders stopped at the size count limit, so the total may be low.' : ''}`, 'success');
    store.addImpact('storageFreedMB', Math.round(res.freed / 1024 / 1024));
  }
  return res;
});
ipcMain.handle('energy:report', () => {
  // Dead-switch wiring (2026-12-02): the on-demand battery ranking
  // only runs when its toggle is on. No weekly generated report
  // exists — the oneLiner no longer claims one.
  if (store.data.settings.energyReport === false) return { available: false, reason: 'Energy Report is off in Control Centre.' };
  return energy.batteryReport();
});
ipcMain.handle('powerprofiles:plans', () => powerprofiles.listPlans());
ipcMain.handle('powerprofiles:list', () => store.data.powerProfiles || []);
ipcMain.handle('powerprofiles:set', (event, exe, guid, name) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.powerProfiles = (store.data.powerProfiles || []).filter((p) => p.exe.toLowerCase() !== exe.toLowerCase());
  store.data.powerProfiles.push({ exe, planGuid: guid, planName: name });
  store.save();
  return { ok: true };
});
ipcMain.handle('powerprofiles:remove', (event, exe) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.powerProfiles = (store.data.powerProfiles || []).filter((p) => p.exe.toLowerCase() !== exe.toLowerCase());
  store.save();
  return { ok: true };
});
ipcMain.handle('rollback:status', () => rollback.restoreStatus());
ipcMain.handle('rollback:stage', async (event, description) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Create safety net', 'Cancel'], defaultId: 1,
    title: 'Stage an update safely?',
    message: 'Create a restore point and a driver capsule before updating?',
    detail: 'A Windows restore point plus a snapshot of your working drivers. If the update goes wrong, one click rolls back. This needs administrator rights and may take a minute.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  // Dead-switch wiring (2026-12-02): the driver capsule snapshot
  // before an update only runs when its Control Centre toggle is on.
  // The restore point is always created. The manual snapshot and the
  // Repair Centre pre-fix snapshot are separate safety nets and are
  // never gated by this toggle.
  const capsuleOn = store.data.settings.driverCapsuleAuto !== false;
  const [rp, cap] = await Promise.all([
    rollback.createRestorePoint(description || 'BamBoost update staging'),
    capsuleOn ? capsule.snapshot(app.getPath('userData'), 'Pre-update capsule') : Promise.resolve({ ok: false, skipped: true }),
  ]);
  if (cap.ok) {
    store.data.capsuleRecords.unshift(cap.record);
    store.data.capsuleRecords = store.data.capsuleRecords.slice(0, 20);
    store.save();
  }
  store.addEvent('action', 'Update staged with rollback point', `Restore point: ${rp.ok ? 'created' : 'failed — ' + (rp.error || '')}. Driver capsule: ${cap.ok ? cap.record.drivers + ' drivers' : cap.skipped ? 'skipped — auto-snapshot is off in Control Centre' : 'failed'}.`, rp.ok && (cap.ok || cap.skipped) ? 'success' : 'warning');
  return { restorePoint: rp, capsule: cap };
});
ipcMain.handle('rollback:enable-restore', (event, drive) => { const gate = requireAuth(); if (!gate.ok) return gate; return rollback.enableRestore(drive || 'C:'); });
/** I35: Focus Mode ends on its own. Called once a minute and once at
 * startup — when the recorded end time has passed, notifications are
 * switched back on and the state is cleared, so they are never left
 * muted because the timer was never checked (including across a
 * restart, where the startup call catches an already-expired timer). */
async function checkFocusExpiry() {
  const fs = store && store.data.focusState;
  if (!fs || !fs.until) return;
  if (Date.now() <= fs.until) return;
  try { await focus.focusAssist(false); } catch (e) { /* best-effort: still clear the state */ }
  store.data.focusState = null;
  store.save();
  store.addEvent('action', 'Focus Mode ended automatically', 'The timer ran out, so notifications are back on.', 'info');
}
setInterval(() => { checkFocusExpiry().catch(() => {}); }, 60 * 1000);

ipcMain.handle('focus:start', async (event, minutes) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const mins = Math.max(5, Math.min(240, minutes || 30));
  const res = await focus.focusAssist(true);
  if (!res.ok) return res;
  const until = Date.now() + mins * 60 * 1000;
  store.data.focusState = { until, startedAt: new Date().toISOString(), minutes: mins };
  store.save();
  store.addEvent('action', `Focus Mode started (${mins} min)`, 'Notifications muted. It ends automatically.', 'info');
  return { ok: true, until };
});
ipcMain.handle('focus:end', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const res = await focus.focusAssist(false);
  store.data.focusState = null;
  store.save();
  return res;
});
ipcMain.handle('focus:status', () => store.data.focusState);

/** How many files are in the quarantine vault right now (the real count — the vault directory is the quarantine).
 * N4: sidecars (.json) and the vault key files (.vault-key*) are not
 * quarantined files — counting them inflated the Threat Digest
 * quarantine count ~2x. */
function quarantineVaultCount() {
  try {
    return fs.readdirSync(path.join(app.getPath('userData'), 'quarantine'))
      .filter((n) => !n.endsWith('.json') && !n.startsWith('.')).length;
  } catch (e) { return 0; }
}
ipcMain.handle('threatdigest:get', async () => {
  const d = threatdigest.digest(store, quarantineVaultCount());
  await appendDigestExtraLines(d);
  return d;
});
ipcMain.handle('ports:list', async () => {
  const res = await ports.listeningPorts();
  if (res.available) {
    const procs = await telemetry.getProcesses();
    const byPid = new Map(procs.list.map((p) => [p.pid, p]));
    res.ports = res.ports.map((p) => ({ ...p, process: p.process || (byPid.get(p.pid) || {}).name || null, path: (byPid.get(p.pid) || {}).path || null }));
  }
  return res;
});
ipcMain.handle('ports:firewall', () => ports.firewallStatus());
ipcMain.handle('ports:audit', async () => {
  if (store.data.settings.portsAuditor === false) return { available: false, reason: 'Port & Firewall Auditor is off in Control Centre.' };
  // Ideas build (F1): the audit is diffed against the last-seen
  // listening set, so a brand-new listener is flagged; the snapshot
  // is persisted for the next run.
  const res = await ports.runAudit(store.data.portsLastSeen || []);
  if (res.available) {
    store.data.portsAudit = res;
    store.data.portsLastSeen = ports.recordListeners(store.data.portsLastSeen || [], res.ports);
    store.save();
  }
  return res;
});
ipcMain.handle('ports:audit-last', () => store.data.portsAudit || null);
ipcMain.handle('usb:list', async () => {
  const res = await usb.listDevices();
  if (res.available) {
    res.devices = usbguard.annotate(res.devices, store.data.usbKnown || [], store.data.usbSeen || []);
  }
  return res;
});
ipcMain.handle('usb:check', async () => {
  if (store.data.settings.usbGuardian === false) return { available: false, reason: 'USB Device Guardian is off in Control Centre.' };
  const res = await usbguard.listDevices();
  if (!res.available) return res;
  const known = store.data.usbKnown || [];
  const diff = usbguard.diffDevices(store.data.usbSeen || [], res.devices);
  store.data.usbSeen = usbguard.recordSeen(store.data.usbSeen || [], res.devices);
  store.save();
  return { ...res, devices: usbguard.annotate(res.devices, known, store.data.usbSeen), brandNew: diff.brandNew, unidentifiable: diff.unidentifiable };
});
ipcMain.handle('usb:forget', (event, deviceId) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const out = usbguard.forgetDevice(store.data.usbKnown || [], store.data.usbSeen || [], deviceId);
  store.data.usbKnown = out.known;
  store.data.usbSeen = out.seen;
  store.save();
  return { ok: true };
});
ipcMain.handle('usb:mark-known', (event, deviceId, name) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const known = store.data.usbKnown || [];
  if (!known.some((d) => d.deviceId === deviceId)) {
    known.push({ deviceId, name, firstSeen: new Date().toISOString() });
    store.data.usbKnown = known;
    store.save();
  }
  return { ok: true };
});
ipcMain.handle('usb:storage-blocked', () => usb.storageBlocked());
// Ideas build (F1): safe eject for USB storage — a real eject,
// verified by re-listing. A failed eject says the drive is still
// there (usually a file in use), never claims success.
ipcMain.handle('usb:removable', async () => {
  if (store.data.settings.usbGuardian === false) return { available: false, reason: 'USB Device Guardian is off in Control Centre.' };
  return usbguard.listRemovableDrives();
});
ipcMain.handle('usb:eject', async (event, letter) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (store.data.settings.usbGuardian === false) return { ok: false, error: 'USB Device Guardian is off in Control Centre.' };
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: [`Eject drive ${letter}`, 'Cancel'], defaultId: 1,
    title: 'Safely eject this drive?',
    message: `Safely eject drive ${letter}?`,
    detail: 'Windows will flush any pending writes first. If a program still has a file open on the drive, the eject will fail and say so — nothing is forced.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return usbguard.ejectDrive(letter);
});
ipcMain.handle('usb:set-storage-blocked', async (event, block) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: [block ? 'Block USB storage' : 'Allow USB storage', 'Cancel'], defaultId: 1,
    title: block ? 'Block new USB storage devices?' : 'Allow USB storage devices?',
    message: block ? 'Block USB storage devices from working on this PC?' : 'Allow USB storage devices again?',
    detail: block
      ? 'No USB stick or external drive will work until you turn this off. Keyboards and mice are unaffected. Needs administrator rights.'
      : 'USB storage devices will work again. Needs administrator rights.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return usb.setStorageBlocked(block);
});

/* ---------------- Part 2: AI optimization ------------------------- */
ipcMain.handle('aimode:status', () => store.data.aiMode || { active: false, session: null });
ipcMain.handle('aimode:start', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (store.data.aiMode && store.data.aiMode.active) return { ok: false, error: 'AI Mode is already on.' };
  // I39: the confirm dialog lists ONLY the steps that will actually
  // run — a step switched off in Control Centre is not promised.
  const aiSettings = controlcentre.aiModeSettings(store);
  const willDo = [];
  if (aiSettings.aiStandbyPurge) willDo.push('free standby memory');
  if (aiSettings.aiTabSleep) willDo.push('sleep browser tabs except the AI web UI (Fooocus on localhost:7865)');
  if (aiSettings.aiPriorityBoost) willDo.push('lower the priority of background updaters and the search indexer, and set the AI backend process to High priority');
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Start AI Mode', 'Cancel'], defaultId: 1,
    title: 'Start AI Mode?',
    message: 'Prepare this PC for a local AI session?',
    detail: willDo.length
      ? 'BamBoost will: ' + willDo.join('; ') + '. Everything restores when you end AI Mode. Nothing is closed or deleted.'
      : 'All three AI Mode steps are switched off in Control Centre, so starting AI Mode will change nothing. Turn a step back on first — or start it anyway and nothing will be changed.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  // I39: pass the Control Centre switches in — each step runs only if
  // its switch is on.
  const session = await aimode.start(aiSettings);
  store.data.aiMode = { active: true, session };
  store.save();
  store.addEvent('action', 'AI Mode started', `Freed about ${session.ramFreedMB != null ? session.ramFreedMB + ' MB RAM' : 'RAM'} (${session.slept} tabs slept).`, 'success');
  if (session.ramFreedMB) store.addImpact('ramFreedMB', session.ramFreedMB);
  return { ok: true, session };
});
ipcMain.handle('aimode:stop', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const ai = store.data.aiMode || {};
  if (!ai.active || !ai.session) return { ok: false, error: 'AI Mode is not on.' };
  const res = await aimode.stop(ai.session);
  // Wake the tabs AI Mode slept.
  let woken = 0;
  for (const t of ai.session.sleptPids || []) {
    const r = await tabs.wakeRenderer(t.pid);
    if (r.ok) woken += 1;
  }
  store.data.aiMode = { active: false, session: null };
  store.save();
  store.addEvent('action', 'AI Mode ended', `Priorities restored (${(res.restored || []).join(', ') || 'none needed restoring'}). ${woken} tab(s) woken.`, 'success');
  return { ok: true, restored: res.restored, woken };
});
ipcMain.handle('vram:status', () => vram.status());
ipcMain.handle('models:scan', async (event, roots) => models.scan(roots || null));
ipcMain.handle('models:move', async (event, src, destDir) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: ['Move this model', 'Cancel'], defaultId: 1,
    title: 'Move model to another drive?',
    message: `Move ${require('path').basename(src)} to ${destDir}?`,
    detail: 'BamBoost copies the file, verifies it byte-for-byte, and only then deletes the original. After the move it shows the exact steps to point Fooocus at the new location.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await models.move(src, destDir);
  if (res.ok) {
    store.addProof('Moved AI model to another drive', '0', `${(res.size / 1024 / 1024 / 1024).toFixed(2)} GB freed on C:`, 'GB');
    store.addEvent('action', `Moved model ${require('path').basename(src)}`, `Freed ${(res.size / 1024 / 1024 / 1024).toFixed(2)} GB on the source drive. Verify the copy matched byte-for-byte before the original was deleted.`, 'success');
    store.addImpact('storageFreedMB', Math.round(res.size / 1024 / 1024));
  }
  return res;
});

/* ------------------------------------------------------------------ */
/* Batch 3 IPC — AI Threat Shield, next wave, Repair Centre, updater   */
/* ------------------------------------------------------------------ */

/** Cloud reputation options for the intake scanner (only when configured). */
function intakeCloudOpts() {
  if (!store.data.settings.cloudReputation) return {};
  return { cloudrep, cloudCfg: store.data.cloudRep || {} };
}

// --- Model Intake Scanner ---
ipcMain.handle('intake:scan-file', async (event, file) => modelintake.scanModel(file, intakeCloudOpts()));
ipcMain.handle('models:scan-intake', async (event, roots) => models.scanWithIntake(roots || null, intakeCloudOpts()));

// --- Agent Guard ---
ipcMain.handle('agentguard:inventory', async () => {
  let extAudit = null;
  try { extAudit = await extensions.audit(); } catch (e) { extAudit = null; }
  const inv = await agentguard.inventory(extAudit);
  const overrides = {};
  for (const r of (store.data.agentRules || [])) overrides[r.agent] = r.mode;
  const defaultMode = store.data.settings.agentGuardMode || 'ask';
  // Per-agent rules: one row per installed tool and per listening server.
  const agents = [];
  for (const t of (inv.tools || [])) {
    agents.push({ id: 'tool:' + t.name, name: t.name, kind: 'tool', detail: t.note + ' Found at ' + t.foundAt + '.', mode: overrides['tool:' + t.name] || defaultMode });
  }
  for (const s of (inv.servers || [])) {
    agents.push({ id: 'server:' + s.port, name: s.name + ' (port ' + s.port + ')', kind: 'server', detail: s.note, mode: overrides['server:' + s.port] || defaultMode });
  }
  return { ...inv, agents, rules: agentguard.RULES, defaultMode };
});
ipcMain.handle('agentguard:set-agent-mode', (event, agentId, mode) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (!['allow', 'ask', 'deny'].includes(mode)) return { ok: false, error: 'Mode must be allow, ask or deny.' };
  const rules = store.data.agentRules || [];
  const existing = rules.find((r) => r.agent === agentId);
  if (existing) existing.mode = mode;
  else rules.push({ agent: agentId, mode, createdAt: new Date().toISOString() });
  store.data.agentRules = rules;
  store.save();
  store.addEvent('action', `Agent Guard: ${agentId} set to ${mode}`, 'Per-agent rule saved.', 'info');
  return { ok: true };
});
ipcMain.handle('agentguard:set-default-mode', (event, mode) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (!['allow', 'ask', 'deny'].includes(mode)) return { ok: false, error: 'Mode must be allow, ask or deny.' };
  store.data.settings.agentGuardMode = mode;
  store.save();
  if (store.data.settings.tamperProtect) tamper.writeBackup(store, app.getPath('userData'));
  return { ok: true, mode };
});
ipcMain.handle('agentguard:decide', (event, cmd) => agentguard.decideCommand(cmd));
ipcMain.handle('agentguard:scan-text', (event, text) => agentguard.scanText(text));

// --- Scam & Deepfake Check (text/link only) ---
ipcMain.handle('scam:check-text', async (event, text) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (store.data.settings.scamCheck === false) return { ok: false, error: 'Scam & Deepfake Check is off in Control Centre.' };
  const lookupUrl = (url) => cloudrep.checkUrl(url, store.data.cloudRep || {});
  const res = await scamcheck.checkTextWithReputation(text, lookupUrl);
  store.data.scamHistory = store.data.scamHistory || [];
  store.data.scamHistory.unshift({ at: new Date().toISOString(), kind: 'text', text: (text || '').slice(0, 200), level: res.level, likelihood: res.likelihood, signs: res.signs });
  store.data.scamHistory = store.data.scamHistory.slice(0, 50);
  store.save();
  return res;
});
ipcMain.handle('scam:check-url', async (event, url) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (store.data.settings.scamCheck === false) return { ok: false, error: 'Scam & Deepfake Check is off in Control Centre.' };
  const lookupUrl = (u) => cloudrep.checkUrl(u, store.data.cloudRep || {});
  const res = await scamcheck.checkUrlFull(url, lookupUrl);
  store.data.scamHistory = store.data.scamHistory || [];
  store.data.scamHistory.unshift({ at: new Date().toISOString(), kind: 'url', text: (url || '').slice(0, 200), level: res.level, likelihood: res.likelihood, signs: res.signs });
  store.data.scamHistory = store.data.scamHistory.slice(0, 50);
  store.save();
  return res;
});
ipcMain.handle('scam:history', () => store.data.scamHistory || []);
// Ideas build (F2): follow a short link before scoring it — OPT-IN
// ONLY, manual button only. It fetches the URL (headers only, max 5
// hops, 5 s each), so it has NO scheduled caller and is never invoked
// automatically anywhere in the app.
ipcMain.handle('scam:resolve-short-link', async (event, url) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (store.data.settings.scamCheck === false) return { ok: false, error: 'Scam & Deepfake Check is off in Control Centre.' };
  return scamcheck.resolveShortLink(url);
});

// --- Recall & AI-privacy audit ---
ipcMain.handle('recall:audit', () => {
  if (store.data.settings.recallAudit === false) return { available: false, reason: 'Recall & AI-privacy audit is off in Control Centre.' };
  return recall.audit();
});
// Ideas build (F2): standalone Click to Do audit refresh — the full
// recall:audit already includes clickToDo.
ipcMain.handle('recall:click-to-do', async () => {
  if (store.data.settings.recallAudit === false) return { available: false, reason: 'Recall & AI-privacy audit is off in Control Centre.' };
  return recall.clickToDoAudit();
});
ipcMain.handle('recall:delete', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (store.data.settings.recallAudit === false) return { ok: false, error: 'Recall & AI-privacy audit is off in Control Centre.' };
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: ['Delete Recall snapshots', 'Cancel'], defaultId: 1,
    title: 'Delete Windows Recall snapshots?',
    message: 'Delete all stored Recall snapshots?',
    detail: 'This deletes the snapshot store on this PC. It cannot be undone — the screenshots Recall took are gone for good. BamBoost will also switch Recall off.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await recall.deleteStore();
  if (res.ok) store.addEvent('action', 'Recall snapshots deleted', res.detail || '', 'success');
  return res;
});
ipcMain.handle('recall:disable', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (store.data.settings.recallAudit === false) return { ok: false, error: 'Recall & AI-privacy audit is off in Control Centre.' };
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Switch Recall off', 'Cancel'], defaultId: 1,
    title: 'Switch Windows Recall off?',
    message: 'Switch Windows Recall off?',
    detail: 'Sets the Recall policy to disabled. Needs administrator rights. Existing snapshots stay until you delete them.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await recall.disableRecall();
  if (res.ok) store.addEvent('action', 'Recall switched off', res.detail || '', 'success');
  return res;
});

// --- Hardware trust check ---
ipcMain.handle('hardware:check', () => {
  if (store.data.settings.hardwareTrust === false) return { available: false, reason: 'Hardware trust check is off in Control Centre.' };
  return hardware.check();
});
// Ideas build (F2): firmware update check — asks Windows Update
// itself, so a hit is literally the vendor saying an update exists.
// Manual button only: the search can take up to ~2 minutes, and it
// is never scheduled. Changes nothing, only reads.
ipcMain.handle('hardware:firmware-update', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (store.data.settings.hardwareTrust === false) return { available: false, reason: 'Hardware trust check is off in Control Centre.' };
  const res = await hardware.firmwareUpdateCheck();
  if (res.available) {
    store.data.lastFirmwareUpdateCheck = { at: new Date().toISOString(), ...res };
    store.save();
  }
  return res;
});

// --- Predictive health timeline ---
ipcMain.handle('predictive:timeline', () => {
  // Dead-switch wiring (2026-12-02): the timeline view only builds
  // when its toggle is on. The data collectors (diskHistory,
  // tempHistory, SSD/battery reads) are separate toggles/features
  // and keep running.
  if (store.data.settings.predictiveHealth === false) return { available: false, reason: 'Predictive health timeline is off in Control Centre.' };
  return predictive.timeline(store);
});

// --- Unified game launcher ---
ipcMain.handle('gamelauncher:list', () => {
  // Dead-switch wiring (2026-12-02): the unified list only builds
  // when its toggle is on; games stay in Steam/Epic meanwhile.
  if (store.data.settings.gameLauncher === false) return { available: false, games: [], sources: [], reason: 'Unified game launcher is off in Control Centre.' };
  return gamelauncher.list(store);
});
ipcMain.handle('gamelauncher:launch', async (event, game, boosted) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const startBoost = async () => {
    const procs = await telemetry.getProcesses();
    const before = await telemetry.getOverview();
    const res = await gaming.startBoost(procs.list, []);
    store.data.boost = { active: true, pausedPids: res.targets, startedAt: new Date().toISOString(), before };
    store.save();
    return res;
  };
  const res = await gamelauncher.launch(store, game, !!boosted, boosted ? startBoost : null);
  if (res.ok) store.addEvent('action', `Launched ${game.name}`, res.detail, 'success');
  return res;
});

// --- Parental controls ---
ipcMain.handle('parental:list', () => {
  const kids = parental.children(store).map((c) => ({ ...c, usage: parental.usageToday(store, c.id) }));
  return { children: kids, filterSteps: parental.CONTENT_FILTER_STEPS };
});
ipcMain.handle('parental:add', (event, child) => { const gate = requireAuth(); if (!gate.ok) return gate; return parental.addChild(store, child); });
ipcMain.handle('parental:update', (event, id, patch) => { const gate = requireAuth(); if (!gate.ok) return gate; return parental.updateChild(store, id, patch); });
ipcMain.handle('parental:remove', async (event, id) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const child = parental.children(store).find((c) => c.id === id);
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: ['Remove profile', 'Cancel'], defaultId: 1,
    title: 'Remove child profile?',
    message: `Remove the parental-controls profile for ${child ? child.name : 'this child'}?`,
    detail: 'Their screen-time limits and app blocking stop immediately. Their usage history is deleted.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return parental.removeChild(store, id);
});

// --- Router vulnerability scan ---
ipcMain.handle('routerscan:scan', () => {
  if (store.data.settings.routerScan === false) return { available: false, reason: 'Router vulnerability scan is off in Control Centre.' };
  return routerscan.scan();
});

// --- One-click updates (v1.2.2) — electron-updater + GitHub Releases + NSIS ---
// The old custom updates.json updater is gone; there is exactly one
// updater now (see src/lib/app-updater.js). Check → Update button →
// download → silent install → restart on the new version.
ipcMain.handle('updater:status', () => appUpdater.status());
ipcMain.handle('updater:check', () => appUpdater.check());
ipcMain.handle('updater:update', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const res = await appUpdater.downloadAndInstall();
  if (res.ok && !res.testMode) {
    store.addEvent('system', `BamBoost updated to ${res.version}`, res.detail, 'success');
  }
  return res;
});

// --- Repair Centre ---
ipcMain.handle('repair:diagnose', () => repair.diagnose());
ipcMain.handle('repair:centre', async () => {
  if (store.data.settings.repairCentre === false) return { available: false, reason: 'Repair Centre is off in Control Centre.' };
  return repaircentre.diagnoseCentre();
});
ipcMain.handle('repair:guide', async (event, problem) => {
  if (store.data.settings.repairCentre === false) return { available: false, reason: 'Repair Centre is off in Control Centre.' };
  let fixes;
  if (problem && [10, 31, 43].includes(problem.errorCode) && problem.deviceId) {
    try { fixes = repair.fixesFor(problem, await repair.preScanRollback(problem.deviceId)); }
    catch (e) { fixes = repair.fixesFor(problem); }
  } else fixes = repair.fixesFor(problem);
  return repaircentre.guideFor(problem, fixes);
});
// I10: for the driver-rollback codes (10/31/43), the driver store is
// pre-scanned BEFORE Brody asks, so the rollback answer (a previous
// driver exists / does not, closest option) is ready on the button.
// If the pre-scan itself fails, the button still works — the store is
// then checked at run time, as before.
ipcMain.handle('repair:fixes-for', async (event, problem) => {
  if (problem && [10, 31, 43].includes(problem.errorCode) && problem.deviceId) {
    try {
      const rollbackInfo = await repair.preScanRollback(problem.deviceId);
      return repair.fixesFor(problem, rollbackInfo);
    } catch (e) { /* pre-scan failed — fall through to the run-time check */ }
  }
  return repair.fixesFor(problem);
});
ipcMain.handle('repair:run-fix', async (event, fix) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const needsRestart = !!fix.needsRestart;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Run this fix', 'Cancel'], defaultId: 1,
    title: 'Run Repair Centre fix?',
    message: fix.label || 'Run this fix?',
    detail: (fix.note || '') + '\n\nBefore the fix runs, BamBoost snapshots your drivers with the Driver Time Capsule and records a Time Machine entry, so the fix can be undone.' + (needsRestart ? '\n\nThis fix may need a restart — Windows requires it for some driver installs. BamBoost will do everything else now and restart only when you say so.' : ''),
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return repair.runFix({ capsuleSnapshot: repairCapsuleSnapshot, logRepair: repairLogEntry }, fix);
});
ipcMain.handle('repair:log', () => store.data.repairLog || []);
ipcMain.handle('repair:queue', () => ({ enabled: store.data.settings.repairBackground !== false, queue: store.data.repairQueue || [] }));
ipcMain.handle('repair:queue-add', async (event, fix, opts) => {
  if (store.data.settings.repairBackground === false) return { ok: false, error: 'Background repair queue is off in Control Centre — every fix waits for you to watch it.' };
  const choice = await dialog.showMessageBox(mainWindow, { type: 'question', buttons: ['Queue this fix', 'Cancel'], defaultId: 1, title: 'Queue this fix in the background?',
    message: `Queue "${fix.label || fix.kind}" to run in the background?`,
    detail: 'It will run when the PC is idle. Your drivers are snapshotted first, so it can be undone.' + (fix.needsRestart ? '\n\nThis fix needs a restart to take effect — it will wait for your say-so before running, and BamBoost will never restart the PC itself.' : '') });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = repairqueue.enqueue(store.data.repairQueue || [], fix, { approvedBy: 'user', holdForRestart: opts && opts.holdForRestart });
  if (!res.ok) return res;
  store.data.repairQueue = res.queue; store.save();
  return { ok: true, entry: res.entry };
});
ipcMain.handle('repair:queue-run', async () => {
  const gate = requireAuth(); if (!gate.ok) return gate;
  if (store.data.settings.repairBackground === false) return { ok: false, error: 'Background repair queue is off in Control Centre.' };
  const out = await repairqueue.processQueue(store.data.repairQueue || [], { capsuleSnapshot: repairCapsuleSnapshot, logRepair: repairLogEntry }, {});
  store.data.repairQueue = out.queue; store.save(); return out;
});
ipcMain.handle('repair:queue-undo', async (event, entryId) => {
  const gate = requireAuth(); if (!gate.ok) return gate;
  const entry = (store.data.repairQueue || []).find((e) => e.id === entryId);
  if (!entry) return { ok: false, error: 'That queue entry no longer exists.' };
  const choice = await dialog.showMessageBox(mainWindow, { type: 'question', buttons: ['Restore the snapshot', 'Cancel'], defaultId: 1, title: 'Undo this fix?', message: `Undo "${entry.label || entry.kind}"?`, detail: 'This reinstalls the drivers from the snapshot taken before the fix. Some changes only take effect after a restart.' });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await repairqueue.undoEntry(store.data.repairQueue || [], entryId, (id) => capsule.restore(app.getPath('userData'), id));
  if (!res.ok) return res;
  store.data.repairQueue = res.queue; store.save();
  store.addEvent('action', 'Background repair fix undone', `"${entry.label || entry.kind}" was undone by restoring its driver snapshot.`, 'info');
  return { ok: true, entry: res.entry };
});
ipcMain.handle('repair:queue-release', (event, entryId) => {
  if (store.data.settings.repairBackground === false) return { ok: false, error: 'Background repair queue is off in Control Centre.' };
  const res = repairqueue.releaseEntry(store.data.repairQueue || [], entryId);
  if (!res.ok) return res; store.data.repairQueue = res.queue; store.save(); return { ok: true, entry: res.entry };
});
ipcMain.handle('repair:queue-cancel', (event, entryId) => { const res = repairqueue.cancelEntry(store.data.repairQueue || [], entryId); if (!res.ok) return res; store.data.repairQueue = res.queue; store.save(); return { ok: true, entry: res.entry }; });
ipcMain.handle('repair:queue-remove', (event, entryId) => { const res = repairqueue.removeEntry(store.data.repairQueue || [], entryId); if (!res.ok) return res; store.data.repairQueue = res.queue; store.save(); return { ok: true, entry: res.entry }; });
// Ideas build (F4): lightweight per-kind undo (enable-device is
// undone by disabling again — no heavy snapshot restore) and a
// manual "re-check now" for applied fixes. The light undo still asks
// first, because disabling a device is a real change.
ipcMain.handle('repair:queue-inverse-undo', (event, entryId) => {
  const entry = (store.data.repairQueue || []).find((e) => e.id === entryId);
  if (!entry) return { ok: false, error: 'That queue entry no longer exists.' };
  return repairqueue.inverseUndoFor(entry);
});
ipcMain.handle('repair:queue-undo-light', async (event, entryId) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const entry = (store.data.repairQueue || []).find((e) => e.id === entryId);
  if (!entry) return { ok: false, error: 'That queue entry no longer exists.' };
  const inv = repairqueue.inverseUndoFor(entry);
  if (!inv.ok) return inv;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Undo this fix', 'Cancel'], defaultId: 1,
    title: 'Undo this fix?',
    message: `Undo "${entry.label || entry.kind}"?`,
    detail: inv.detail || 'This reverses the fix without a full snapshot restore.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await repairqueue.undoEntryLight(store.data.repairQueue || [], entryId, undefined, { capsuleSnapshot: repairCapsuleSnapshot, logRepair: repairLogEntry });
  if (!res.ok) return res;
  store.data.repairQueue = res.queue; store.save();
  store.addEvent('action', 'Background repair fix undone (light undo)', `"${entry.label || entry.kind}" was undone by reversing it directly.`, 'info');
  return { ok: true, entry: res.entry };
});
ipcMain.handle('repair:queue-recheck', async () => {
  if (store.data.settings.repairBackground === false) return { ok: false, error: 'Background repair queue is off in Control Centre.' };
  const rc = await repairqueue.runRechecks(store.data.repairQueue || [], undefined, {});
  store.data.repairQueue = rc.queue; store.save();
  return rc;
});

// --- Desktop widget ---
ipcMain.handle('widget:snapshot', () => widget.snapshot(store));
ipcMain.handle('widget:close', () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  destroyWidgetWindow();
  store.data.settings.desktopWidget = false;
  store.save();
  if (store.data.settings.tamperProtect) tamper.writeBackup(store, app.getPath('userData'));
  return { ok: true };
});

ipcMain.handle('standby:purge', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const res = await standby.purge();
  if (res.ok) {
    store.addProof('Freed standby memory', res.beforeAvailMB != null ? `${res.beforeAvailMB} MB available` : '—', res.afterAvailMB != null ? `${res.afterAvailMB} MB available` : '—', 'MB');
    store.addEvent('action', 'Standby memory freed', res.freedMB != null ? `${res.freedMB} MB freed.` : 'Standby cache dropped.', 'success');
    if (res.freedMB) store.addImpact('ramFreedMB', res.freedMB);
  }
  return res;
});
ipcMain.handle('mempressure:snapshot', async () => {
  const snap = await mempressure.snapshot();
  const verdict = ram.verdict(store.data.ramSamples || []);
  return { ...snap, advisor: verdict };
});
ipcMain.handle('governor:apply', async (event, preset) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  // Dead-switch wiring (2026-12-02): presets refuse honestly when
  // the toggle is off. Tab-by-tab sleeping is a separate feature
  // and is unaffected.
  if (store.data.settings.browserGovernor === false) return { ok: false, error: 'Browser memory governor is off in Control Centre.' };
  const names = { ai: 'AI session', focus: 'Focus', max: 'Maximum free' };
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: [`Apply "${names[preset] || preset}"`, 'Cancel'], defaultId: 1,
    title: 'Sleep browser tabs?',
    message: `Apply the "${names[preset] || preset}" preset?`,
    // N16: the old wording said this "frees RAM" — suspending a tab
    // pauses it; its memory stays held, it is not freed (see the
    // measured result text after it runs). Wording now matches.
    detail: 'This pauses browser tab processes — they stop running, but their memory stays held, it is not freed. Tabs stay open and wake from the Performance page. Nothing is closed.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await governor.applyPreset(preset);
  if (res.ok && res.slept) {
    // I19: a slept tab's memory is PAUSED, still held — it is not freed.
    // Only a measured before/after available-memory delta counts as
    // freed, and only that is banked (never the suspended total).
    store.addProof(`Browser governor: ${names[preset] || preset}`, '0', `${res.suspendedMB || 0} MB paused (still held in memory)`, 'MB');
    store.addEvent('action', `Browser governor applied (${names[preset] || preset})`, `${res.slept} tab(s) slept, ${res.suspendedMB || 0} MB paused (still held in memory)${res.freedMB != null && res.freedMB > 0 ? `, ${res.freedMB} MB freed (measured)` : ''}.`, 'success');
    if (res.freedMB != null) store.addImpact('ramFreedMB', res.freedMB);
  }
  return res;
});
ipcMain.handle('storage:system-files', () => storage.systemFiles());
ipcMain.handle('storage:hibernation', async (event, enable) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: [enable ? 'Enable hibernation' : 'Disable hibernation', 'Cancel'], defaultId: 1,
    title: enable ? 'Enable hibernation?' : 'Disable hibernation to free space?',
    message: enable ? 'Enable hibernation?' : 'Disable hibernation and delete hiberfil.sys?',
    detail: enable
      ? 'Hibernation will work again (hiberfil.sys returns, roughly the size of your RAM).'
      : 'This deletes hiberfil.sys and frees its space — but you lose hibernation. Sleep still works. Only do this if you never hibernate.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await storage.setHibernation(enable);
  if (res.ok) store.addEvent('action', enable ? 'Hibernation enabled' : 'Hibernation disabled', enable ? 'hiberfil.sys is back.' : 'hiberfil.sys deleted — its space is free now.', 'success');
  return res;
});
ipcMain.handle('storage:free-up', async (event, folder) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const fullFolder = path.isAbsolute(folder) ? folder : path.join(require('os').homedir(), folder);
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Free up space', 'Cancel'], defaultId: 1,
    title: 'Make OneDrive files cloud-only?',
    message: `Make the files in ${folder} cloud-only?`,
    detail: 'Files already in OneDrive will be unpinned — they stay in the cloud and download on demand when you open them. They stop taking space on C:. Only OneDrive files are affected.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  const res = await storage.freeUpSpace(fullFolder);
  if (res.ok && res.freedBytes) {
    store.addProof('OneDrive free-up-space', '0', `${(res.freedBytes / 1024 / 1024).toFixed(0)} MB freed`, 'MB');
    store.addEvent('action', 'OneDrive files made cloud-only', `${(res.freedBytes / 1024 / 1024).toFixed(0)} MB freed in ${fullFolder}.`, 'success');
    store.addImpact('storageFreedMB', Math.round(res.freedBytes / 1024 / 1024));
  }
  return res;
});
ipcMain.handle('storage:forecast', () => storage.forecast(store.data.diskHistory || []));

/* ---------------- Part 3: BamShield Engine ------------------------ */
function engineSignatures() {
  const db = store.data.engineDb || {};
  return [...engine.bundledSignatures(), ...(db.extraHashes || [])];
}
ipcMain.handle('engine:status', () => {
  const db = store.data.engineDb || {};
  return {
    bundledDate: engine.BUNDLED_DATE,
    feedUrl: db.feedUrl || null,
    lastUpdate: db.lastUpdate || null,
    signatureCount: engineSignatures().length,
    scans: (store.data.engineScans || []).slice(0, 10),
    threatLog: (store.data.engineThreatLog || []).slice(0, 20),
    note: 'Windows Defender stays the real-time primary engine where it works. BamShield Engine is the second opinion + on-demand scanner. A local engine cannot match enterprise AV signature coverage — its value is second-opinion scanning, behavioral detection and zero bloat, not a claim to catch everything.',
  };
});
ipcMain.handle('engine:quick', async () => {
  const t0 = Date.now();
  const [procs, st] = await Promise.all([telemetry.getProcesses(), startup.list()]);
  const procPaths = (procs.list || []).map((p) => p.path).filter(Boolean);
  // Startup entries are commands ("C:\app.exe" --flag); extract the exe path.
  const exeFromCommand = (cmd) => {
    if (!cmd) return null;
    const m = /^"([^"]+\.(?:exe|bat|com|msi))"/i.exec(cmd) || /^(\S+\.(?:exe|bat|com|msi))/i.exec(cmd);
    return m ? m[1] : null;
  };
  const startupPaths = st.available ? st.entries.map((e) => exeFromCommand(e.command)).filter(Boolean) : [];
  const res = await engine.quickScan(engineSignatures(), procPaths, startupPaths);
  const record = { id: Date.now().toString(36), at: new Date().toISOString(), mode: 'quick', scanned: res.scanned, findings: res.findings.length, durationMs: Date.now() - t0 };
  store.data.engineScans.unshift(record);
  store.data.engineScans = store.data.engineScans.slice(0, 50);
  store.save();
  return { ...res, record };
});
ipcMain.handle('engine:full', async () => {
  const t0 = Date.now();
  const res = await engine.fullScan(engineSignatures(), (p) => sendToRenderer('engine:progress', p));
  const record = { id: Date.now().toString(36), at: new Date().toISOString(), mode: 'full', scanned: res.scanned, findings: res.findings.length, durationMs: Date.now() - t0 };
  store.data.engineScans.unshift(record);
  store.data.engineScans = store.data.engineScans.slice(0, 50);
  store.save();
  return { ...res, record };
});
ipcMain.handle('engine:quarantine', async (event, file) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  // I59 (Brody's decision, 2026-11-25 ~06:53 MST): a REAL confirmation
  // pop-up before EVERY quarantine, while "Ask before quarantining" is
  // on (the store default). I63: the pop-up shows the FULL path, not
  // just the file name, so you can see exactly what is being moved.
  if (store.data.settings.quarantineAsk !== false) {
    const choice = await dialog.showMessageBox(mainWindow, {
      type: 'warning', buttons: ['Move to quarantine vault', 'Cancel'], defaultId: 1,
      title: 'Quarantine this file?',
      message: `Move this file to the quarantine vault?\n\n${file}`,
      detail: 'The file is moved (never deleted) into BamBoost\'s encrypted vault, renamed so it cannot run. You can restore it with one click if it turns out to be a false positive.',
    });
    if (choice.response !== 0) return { ok: false, cancelled: true };
  }
  // N6: quarantine goes through the watcher vault (AES-256-GCM,
  // .QUARANTINE ending, sidecar metadata) — never a plain rename of a
  // live .exe into the vault folder, which left it runnable (I5).
  const watcher = vaultWatcher();
  const finding = {
    id: 'engine-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
    ts: new Date().toISOString(),
    file: path.basename(file), path: file, size: null,
    signature: null, mimic: false, reputation: null,
    issues: [{ kind: 'engine', detail: 'Flagged by the BamShield Engine scan.' }],
    status: 'new', severity: 'warning',
  };
  watcher.findings.unshift(finding);
  if (watcher.findings.length > 50) watcher.findings.pop();
  const res = watcher.quarantine(finding.id);
  if (!res.ok) return res;
  const threat = { id: Date.now().toString(36), at: new Date().toISOString(), file, check: 'quarantine', detail: 'Moved to the quarantine vault.', action: 'quarantined' };
  store.data.engineThreatLog.unshift(threat);
  store.data.engineThreatLog = store.data.engineThreatLog.slice(0, 100);
  store.save();
  // I11: the engine threat-log id and the vault path live on the event
  // — engine-quarantined files have no watcher finding, so the vault
  // path is what makes their undo work (restoreByVaultPath).
  const ev = store.addEvent('threat', `Quarantined: ${path.basename(file)}`, 'Moved to the vault. Restore any time from the Security page.', 'warning');
  ev.findingId = threat.id; ev.quarantinePath = res.dest; store.save();
  store.addImpact('threatsFlagged', 1);
  return { ok: true, dest: res.dest, vaultName: res.vaultName };
});
ipcMain.handle('engine:restore', async (event, file, dest) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  // I63: neither path is trusted from the renderer. The source must be
  // inside the vault, and the destination must be the one the vault
  // record names (or, for a legacy entry with no record, a safe place
  // inside the user's home folder — never a system or Startup folder).
  const vaultDir = path.resolve(path.join(app.getPath('userData'), 'quarantine'));
  const src = path.resolve(String(file || ''));
  if (!src.startsWith(vaultDir + path.sep)) {
    return { ok: false, error: 'That file is not inside the quarantine vault.' };
  }
  const target = path.resolve(String(dest || ''));
  let meta = null;
  try { meta = JSON.parse(fs.readFileSync(src + '.json', 'utf8')); } catch (e) { /* legacy entry: no sidecar */ }
  if (meta && meta.original) {
    if (path.resolve(meta.original) !== target) {
      return { ok: false, error: `The vault record says this file came from ${meta.original} — restore only goes back there.` };
    }
  } else {
    const home = path.resolve(require('os').homedir());
    const lower = target.toLowerCase();
    const winDir = (process.env.SystemRoot || 'C:\\Windows').toLowerCase();
    if (!target.startsWith(home + path.sep) || lower.startsWith(winDir) || lower.includes('\\microsoft\\windows\\start menu\\programs\\startup')) {
      return { ok: false, error: 'Restore refused: the destination is not a safe location.' };
    }
  }
  // Restore through the watcher: encrypted entries are decrypted and
  // verified, and it refuses to overwrite a file already at the target.
  let res;
  if (meta && meta.original) {
    res = vaultWatcher().restoreByVaultPath(src);
  } else {
    if (fs.existsSync(target)) {
      return { ok: false, error: `A file already exists at ${target}. Restore refused so it is not overwritten — move or rename that file first.` };
    }
    try {
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.renameSync(src, target);
      res = { ok: true, path: target };
    } catch (e) {
      return { ok: false, error: 'Could not restore the file: ' + e.message };
    }
  }
  if (!res.ok) return res;
  store.data.engineThreatLog.unshift({ id: Date.now().toString(36), at: new Date().toISOString(), file, check: 'restore', detail: 'Restored from the quarantine vault.', action: 'restored' });
  store.save();
  return { ok: true, path: res.path || target };
});
ipcMain.handle('engine:vault', () => {
  const vault = path.join(app.getPath('userData'), 'quarantine');
  try {
    // N4: sidecars (.json) and the vault key files (.vault-key*) are not
    // vault entries — listing them showed metadata/key files as files.
    return fs.readdirSync(vault)
      .filter((name) => !name.endsWith('.json') && !name.startsWith('.'))
      .map((name) => {
        const full = path.join(vault, name);
        const st = fs.statSync(full);
        return { name, path: full, size: st.size, quarantinedAt: st.mtime.toISOString() };
      });
  } catch (e) { return []; }
});
ipcMain.handle('engine:feed-set', (event, url) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.engineDb.feedUrl = url || null;
  store.save();
  return { ok: true, feedUrl: store.data.engineDb.feedUrl };
});
ipcMain.handle('engine:feed-update', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const db = store.data.engineDb || {};
  const res = await engine.updateSignatures(db.feedUrl);
  if (res.ok) {
    store.data.engineDb.extraHashes = res.hashes;
    store.data.engineDb.lastUpdate = new Date().toISOString();
    store.save();
    store.addEvent('action', `Signature database updated (${res.count} hashes)`, `Feed date: ${res.date}.`, 'success');
  }
  return res;
});

/* ---------------- Control Centre ---------------------------------- */
/** System available memory in MB (null when it cannot be read). */
async function availableMB() {
  try {
    const ov = await telemetry.getOverview();
    return ov.memFree != null ? Math.round(ov.memFree / 1024 / 1024) : null;
  } catch (e) { return null; }
}

/**
 * Measure the RAM delta of a settings change (M37): system available
 * memory before the change vs 10 s after it. Positive = more RAM
 * available afterwards. The old code measured the app's own RSS, which
 * is not what a toggle does to the PC — a toggle that sleeps tabs
 * frees system RAM, not BamBoost's own memory. If either reading is
 * unavailable the delta stays null (unmeasured, never invented).
 * `id` is the toggle id for per-toggle records (ccRamDelta); pass null
 * for bulk changes (mode / profile / import / reset), which only get
 * the change-log entry.
 */
function measureSettingsDelta(id, beforeAvailMB, logEntry) {
  setTimeout(async () => {
    try {
      const afterMB = await availableMB();
      if (beforeAvailMB == null || afterMB == null) return;
      const freed = afterMB - beforeAvailMB;
      if (id) {
        const deltas = store.data.ccRamDelta || {};
        deltas[id] = { mb: freed, at: new Date().toISOString() };
        store.data.ccRamDelta = deltas;
      }
      if (logEntry) {
        const log = store.data.ccChangeLog || [];
        const entry = log.find((e) => e.ts === logEntry.ts && e.what === logEntry.what);
        if (entry) entry.deltaMB = freed;
      }
      store.save();
      if (id) sendToRenderer('cc:ram-delta', { id, freedMB: freed });
    } catch (e) { /* measurement is best-effort */ }
  }, 10000);
}

ipcMain.handle('cc:state', async () => {
  const overview = await telemetry.getOverview();
  return {
    catalogue: controlcentre.catalogueState(store),
    cpuStats: controlcentre.cpuStats(),
    ramDelta: store.data.ccRamDelta || {},
    powerMode: store.data.ccPowerMode || 'balanced',
    footprint: controlcentre.footprintNow(),
    footprintHistory: store.data.footprintHistory || [],
    changeLog: store.data.ccChangeLog || [],
    recommended: controlcentre.recommended(store, overview),
    profiles: getProfiles(),
    profileOrder: store.data.ccProfileOrder || getProfiles().map((p) => p.id),
    activeProfile: store.data.ccActiveProfile || null,
    homeSsid: store.data.ccHomeSsid || null,
    schedules: (store.data.ccSchedules || controlcentre.defaultSchedules()).map((s) => ({ ...s, nextRun: controlcentre.nextRun(s).toISOString() })),
    procRules: store.data.ccProcRules || [],
    disallowed: store.data.ccDisallowed || [],
    keepRunning: store.data.ccKeepRunning || [],
  };
});

ipcMain.handle('cc:set-toggle', async (event, id, value, why) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const row = controlcentre.CATALOGUE.find((r) => r.id === id);
  if (!row) return { ok: false, error: 'Unknown setting: ' + id };
  if (row.locked) return { ok: false, error: row.lockReason || 'This setting cannot be switched off.' };
  if (row.notBuilt) return { ok: false, error: 'Not built yet — this switch does nothing until the feature is built.' };
  if (!row.path) return { ok: false, error: 'This row has no switch — it is a manual tool.' };
  const before = controlcentre.getPath(store, row.path);
  const beforeMB = await availableMB();
  controlcentre.setPath(store, row.path, value);
  store.save();
  if (row.live) applyToggle(id, value === true);
  // Any manual edit makes the power mode Custom.
  if (store.data.ccPowerMode !== 'custom') {
    store.data.ccPowerMode = 'custom';
    store.save();
  }
  const entry = controlcentre.logChange(store, id, before, value, why || 'you');
  measureSettingsDelta(id, beforeMB, entry);
  if (store.data.settings.tamperProtect) tamper.writeBackup(store, app.getPath('userData'));
  return { ok: true, id, value, powerMode: store.data.ccPowerMode };
});

ipcMain.handle('cc:temp-toggle', async (event, id, hours) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const row = controlcentre.CATALOGUE.find((r) => r.id === id);
  if (!row || row.locked || row.notBuilt || !row.path) return { ok: false, error: 'That setting cannot be tried temporarily.' };
  const current = controlcentre.getPath(store, row.path);
  if (current === false) return { ok: false, error: 'It is already off.' };
  const h = Math.max(1, Math.min(72, Number(hours) || 24));
  const beforeMB = await availableMB();
  controlcentre.setPath(store, row.path, false);
  if (row.live) applyToggle(id, false);
  const temps = store.data.ccTempToggles || {};
  temps[id] = { offUntil: new Date(Date.now() + h * 3600 * 1000).toISOString(), previous: current, why: 'try it for a day' };
  store.data.ccTempToggles = temps;
  if (store.data.ccPowerMode !== 'custom') store.data.ccPowerMode = 'custom';
  store.save();
  if (store.data.settings.tamperProtect) tamper.writeBackup(store, app.getPath('userData'));
  const tempEntry = controlcentre.logChange(store, id, current, false, `temporary toggle — restores in ${h}h`);
  measureSettingsDelta(id, beforeMB, tempEntry);
  return { ok: true, id, offUntil: temps[id].offUntil };
});

ipcMain.handle('cc:mode-preview', (event, modeId) => controlcentre.modeDiff(store, modeId));
ipcMain.handle('cc:set-mode', async (event, modeId) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const diff = controlcentre.modeDiff(store, modeId);
  if (!diff.ok) return diff;
  const beforeMB = await availableMB();
  for (const c of diff.changes) {
    const row = controlcentre.CATALOGUE.find((r) => r.id === c.id);
    if (!row || !row.path) continue;
    controlcentre.setPath(store, row.path, c.to);
    if (row.live) applyToggle(c.id, c.to === true);
  }
  store.data.ccPowerMode = modeId;
  store.save();
  if (store.data.settings.tamperProtect) tamper.writeBackup(store, app.getPath('userData'));
  const modeEntry = controlcentre.logChange(store, `Power mode → ${diff.label}`, null, null, 'mode: ' + diff.label);
  measureSettingsDelta(null, beforeMB, modeEntry);
  store.addEvent('action', `Power mode changed to ${diff.label}`,
    `${diff.changes.length} setting(s) changed. ${diff.changes.filter((c) => c.to === false).length} feature(s) turned off, ${diff.changes.filter((c) => c.to === true).length} turned on.`, 'info');
  return { ok: true, mode: modeId, changed: diff.changes.length };
});

ipcMain.handle('cc:profile-apply', async (event, id) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const p = getProfiles().find((x) => x.id === id);
  if (!p) return { ok: false, error: 'Unknown profile.' };
  await applyProfile(p);
  return { ok: true, id };
});
ipcMain.handle('cc:profile-clear', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate; await clearProfile(); return { ok: true }; });
ipcMain.handle('cc:profile-order', (event, order) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const ids = getProfiles().map((p) => p.id);
  store.data.ccProfileOrder = (order || []).filter((id) => ids.includes(id));
  store.save();
  return { ok: true, order: store.data.ccProfileOrder };
});
ipcMain.handle('cc:profile-trigger', (event, id, trigger) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const profiles = getProfiles();
  const p = profiles.find((x) => x.id === id);
  if (!p) return { ok: false, error: 'Unknown profile.' };
  p.trigger = { ...(p.trigger || {}), ...trigger };
  store.data.ccProfiles = profiles;
  store.save();
  return { ok: true, profile: p };
});
ipcMain.handle('cc:home-ssid', (event, ssid) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.ccHomeSsid = (ssid || '').trim() || null;
  store.save();
  return { ok: true, homeSsid: store.data.ccHomeSsid };
});
ipcMain.handle('cc:schedule-set', (event, id, patch) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const schedules = store.data.ccSchedules || controlcentre.defaultSchedules();
  const s = schedules.find((x) => x.id === id);
  if (!s) return { ok: false, error: 'Unknown schedule.' };
  Object.assign(s, patch);
  store.data.ccSchedules = schedules;
  store.save();
  return { ok: true, schedule: s };
});
ipcMain.handle('cc:schedule-run', async (event, id) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const schedules = store.data.ccSchedules || controlcentre.defaultSchedules();
  const s = schedules.find((x) => x.id === id);
  if (!s) return { ok: false, error: 'Unknown schedule.' };
  s.lastRun = new Date().toISOString();
  store.data.ccSchedules = schedules;
  store.save();
  await runSchedule(s);
  return { ok: true };
});
ipcMain.handle('cc:change-log', () => store.data.ccChangeLog || []);
ipcMain.handle('cc:revert-change', async (event, ts, what) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const log = store.data.ccChangeLog || [];
  const entry = log.find((e) => e.ts === ts && e.what === what);
  if (!entry) return { ok: false, error: 'Change not found in the log.' };
  const row = controlcentre.CATALOGUE.find((r) => r.id === what);
  if (!row || !row.path) return { ok: false, error: 'That change cannot be reverted from the log (it was a mode or profile change).' };
  const revertBeforeMB = await availableMB();
  controlcentre.setPath(store, row.path, entry.from);
  if (row.live) applyToggle(what, entry.from === true);
  store.save();
  if (store.data.settings.tamperProtect) tamper.writeBackup(store, app.getPath('userData'));
  const revertEntry = controlcentre.logChange(store, what, entry.to, entry.from, 'reverted a change');
  measureSettingsDelta(what, revertBeforeMB, revertEntry);
  return { ok: true, id: what, value: entry.from };
});
ipcMain.handle('cc:export', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const { filePath } = await dialog.showSaveDialog(mainWindow, {
    title: 'Export your BamBoost Control Centre setup',
    defaultPath: 'bamboost-setup.json',
    filters: [{ name: 'JSON', extensions: ['json'] }],
  });
  if (!filePath) return { ok: false, cancelled: true };
  const toggles = {};
  for (const row of controlcentre.CATALOGUE) {
    if (row.path) toggles[row.id] = controlcentre.getPath(store, row.path);
  }
  const data = {
    kind: 'bamboost-control-centre', version: 1, exportedAt: new Date().toISOString(),
    powerMode: store.data.ccPowerMode, toggles,
    profiles: getProfiles(), profileOrder: store.data.ccProfileOrder,
    schedules: store.data.ccSchedules || controlcentre.defaultSchedules(),
    procRules: store.data.ccProcRules || [], disallowed: store.data.ccDisallowed || [],
    keepRunning: store.data.ccKeepRunning || [], homeSsid: store.data.ccHomeSsid || null,
  };
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
  return { ok: true, path: filePath };
});
ipcMain.handle('cc:import', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const { filePaths } = await dialog.showOpenDialog(mainWindow, {
    title: 'Import a BamBoost Control Centre setup',
    filters: [{ name: 'JSON', extensions: ['json'] }], properties: ['openFile'],
  });
  if (!filePaths || !filePaths.length) return { ok: false, cancelled: true };
  let data;
  try { data = JSON.parse(fs.readFileSync(filePaths[0], 'utf8')); } catch (e) { return { ok: false, error: 'That file is not valid JSON: ' + e.message }; }
  if (data.kind !== 'bamboost-control-centre') return { ok: false, error: 'That file is not a BamBoost setup export.' };
  // M70: the import is validated first — entries with the wrong shape,
  // wrong type or disallowed values are skipped and named, never applied
  // (a planted keep-running entry was the sharp end of this).
  const { valid, skipped } = controlcentre.validateImport(data);
  const importBeforeMB = await availableMB();
  let applied = 0;
  for (const [id, val] of Object.entries(valid.toggles)) {
    const row = controlcentre.CATALOGUE.find((r) => r.id === id);
    controlcentre.setPath(store, row.path, val);
    if (row.live) applyToggle(id, val === true);
    applied += 1;
  }
  if (valid.profiles) store.data.ccProfiles = valid.profiles;
  if (valid.profileOrder) store.data.ccProfileOrder = valid.profileOrder;
  if (valid.schedules) store.data.ccSchedules = valid.schedules;
  if (valid.procRules) store.data.ccProcRules = valid.procRules;
  if (valid.disallowed) {
    // A protected system process can never be disallowed, however it got
    // into the file (same bar as the by-hand add dialog).
    const kept = [];
    for (const exe of valid.disallowed) {
      if (procInfo.PROTECTED.has(exe)) { skipped.push(`disallowed entry '${exe}' (protected system process)`); continue; }
      kept.push(exe);
    }
    store.data.ccDisallowed = kept;
  }
  if (valid.keepRunning) store.data.ccKeepRunning = valid.keepRunning;
  if (valid.homeSsid !== undefined) store.data.ccHomeSsid = valid.homeSsid;
  if (valid.powerMode && controlcentre.MODES[valid.powerMode]) store.data.ccPowerMode = valid.powerMode;
  store.save();
  if (store.data.settings.tamperProtect) tamper.writeBackup(store, app.getPath('userData'));
  const importEntry = controlcentre.logChange(store, 'Imported a Control Centre setup', null, null, 'imported setup');
  measureSettingsDelta(null, importBeforeMB, importEntry);
  store.addEvent('action', 'Control Centre setup imported', `${applied} setting(s) applied from ${path.basename(filePaths[0])}${skipped.length ? ` (${skipped.length} skipped: ${skipped.join('; ')})` : ''}.`, 'info');
  return { ok: true, applied, skipped };
});
ipcMain.handle('cc:reset-section', async (event, group) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const defaults = controlcentre.balancedDefaults();
  const resetBeforeMB = await availableMB();
  let reset = 0;
  for (const row of controlcentre.CATALOGUE) {
    if (row.group !== group || !row.path || row.locked) continue;
    const want = defaults[row.id];
    if (want === undefined) continue;
    controlcentre.setPath(store, row.path, want);
    if (row.live) applyToggle(row.id, want === true);
    reset += 1;
  }
  store.save();
  if (store.data.settings.tamperProtect) tamper.writeBackup(store, app.getPath('userData'));
  const resetEntry = controlcentre.logChange(store, `Reset ${group} to recommended`, null, null, 'reset to recommended');
  measureSettingsDelta(null, resetBeforeMB, resetEntry);
  return { ok: true, reset };
});
ipcMain.handle('cc:proc-rules', () => ({ rules: store.data.ccProcRules || [], disallowed: store.data.ccDisallowed || [], keepRunning: store.data.ccKeepRunning || [] }));
ipcMain.handle('cc:proc-rule-add', (event, exe, priority) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const rules = store.data.ccProcRules || [];
  const clean = (exe || '').trim().toLowerCase();
  if (!/^[a-z0-9._-]+\.exe$/i.test(clean)) return { ok: false, error: 'Give an exe name like fooocus.exe.' };
  const prio = ['high', 'above', 'normal', 'below'].includes((priority || '').toLowerCase()) ? priority.toLowerCase() : 'high';
  const i = rules.findIndex((r) => r.exe === clean);
  if (i >= 0) rules[i] = { exe: clean, priority: prio }; else rules.push({ exe: clean, priority: prio });
  store.data.ccProcRules = rules;
  store.save();
  return { ok: true, rules };
});
ipcMain.handle('cc:proc-rule-remove', (event, exe) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.ccProcRules = (store.data.ccProcRules || []).filter((r) => r.exe !== (exe || '').toLowerCase());
  store.save();
  return { ok: true };
});
ipcMain.handle('cc:disallowed-add', (event, exe) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const clean = (exe || '').trim().toLowerCase();
  if (!/^[a-z0-9._-]+\.exe$/i.test(clean)) return { ok: false, error: 'Give an exe name like updater.exe.' };
  if (procInfo.PROTECTED.has(clean)) return { ok: false, error: `${clean} is a protected system process and can never be disallowed.` };
  const list = store.data.ccDisallowed || [];
  if (!list.includes(clean)) list.push(clean);
  store.data.ccDisallowed = list;
  store.save();
  return { ok: true, disallowed: list };
});
ipcMain.handle('cc:disallowed-remove', (event, exe) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.ccDisallowed = (store.data.ccDisallowed || []).filter((e) => e !== (exe || '').toLowerCase());
  store.save();
  return { ok: true };
});
ipcMain.handle('cc:keep-running-add', (event, exe, launchPath) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const clean = (exe || '').trim().toLowerCase();
  if (!/^[a-z0-9._-]+\.exe$/i.test(clean)) return { ok: false, error: 'Give an exe name like myapp.exe.' };
  if (!launchPath || !fs.existsSync(launchPath)) return { ok: false, error: 'Give the full path to the app to launch — it must exist.' };
  const list = store.data.ccKeepRunning || [];
  const i = list.findIndex((r) => r.exe === clean);
  if (i >= 0) list[i] = { exe: clean, path: launchPath }; else list.push({ exe: clean, path: launchPath });
  store.data.ccKeepRunning = list;
  store.save();
  return { ok: true, keepRunning: list };
});
ipcMain.handle('cc:keep-running-remove', (event, exe) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.ccKeepRunning = (store.data.ccKeepRunning || []).filter((r) => r.exe !== (exe || '').toLowerCase());
  store.save();
  return { ok: true };
});

/* ---------------- Top 8 missing features -------------------------- */
// #1 — Opt-in cloud reputation for BamShield Engine
ipcMain.handle('cloudrep:status', () => {
  const cfg = store.data.cloudRep || {};
  return {
    provider: cfg.provider || null, feedUrl: cfg.feedUrl || null, hasKey: !!cfg.apiKey,
    configured: !!(cfg.provider && (cfg.provider === 'generic' ? cfg.feedUrl : cfg.apiKey)),
    lastCheck: cfg.lastCheck || null,
    note: 'Hash only — the file itself is never uploaded. Opt-in, off by default.',
  };
});
ipcMain.handle('cloudrep:set', (event, provider, feedUrl, apiKey) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const cfg = store.data.cloudRep || {};
  cfg.provider = provider || null;
  cfg.feedUrl = feedUrl || null;
  if (apiKey !== undefined) cfg.apiKey = apiKey || null;
  store.data.cloudRep = cfg;
  store.save();
  return { ok: true, configured: !!(cfg.provider && (cfg.provider === 'generic' ? cfg.feedUrl : cfg.apiKey)) };
});
ipcMain.handle('cloudrep:check', async (event, filePath) => {
  const { sha256File } = require('./lib/reputation');
  const res = await cloudrep.checkFile(filePath, store.data.cloudRep || {}, sha256File);
  if (res.ok) {
    const cfg = store.data.cloudRep || {};
    cfg.lastCheck = new Date().toISOString();
    store.data.cloudRep = cfg;
    store.data.reputationHistory.unshift({ ts: new Date().toISOString(), file: filePath, hash: res.hash, verdict: res.verdict, reason: (res.source ? res.source + ': ' : '') + (res.detail || res.reason || '') });
    store.data.reputationHistory = store.data.reputationHistory.slice(0, 100);
    store.save();
  }
  return res;
});

// #2 — Real backup (4th ransomware layer)
ipcMain.handle('realbackup:status', () => realbackup.status(store));
ipcMain.handle('realbackup:set-dest', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const { filePaths } = await dialog.showOpenDialog(mainWindow, { title: 'Choose a backup destination (an external drive is best)', properties: ['openDirectory', 'createDirectory'] });
  if (!filePaths || !filePaths.length) return { ok: false, cancelled: true };
  return { ok: true, ...realbackup.setDest(store, filePaths[0]) };
});
ipcMain.handle('realbackup:run', async () => { const gate = requireAuth(); if (!gate.ok) return gate; return realbackup.runBackup(store); });
ipcMain.handle('realbackup:verify', async () => { const gate = requireAuth(); if (!gate.ok) return gate; return realbackup.verifyRestore(store); });

// #3 — Sleep Mode for background apps
ipcMain.handle('sleep:candidates', async () => {
  const procs = await telemetry.getProcesses();
  return sleepmode.candidates(procs.list || []);
});
ipcMain.handle('sleep:list', () => sleepmode.list(store));
ipcMain.handle('sleep:sleep', async (event, exe) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const procs = await telemetry.getProcesses();
  const res = await sleepmode.sleep(store, exe, procs.list || []);
  if (res.ok) {
    // I19: suspended memory is PAUSED, still held — only a measured
    // before/after delta is freed, and only that is banked.
    store.addEvent('action', `Sleep Mode: ${exe} put to sleep`, `${res.suspendedMB || 0} MB paused (still held in memory)${res.freedMB != null && res.freedMB > 0 ? `, ${res.freedMB} MB freed (measured)` : ''}. It stays asleep until you wake it.`, 'success');
    if (res.freedMB != null) store.addImpact('ramFreedMB', res.freedMB);
  }
  return res;
});
ipcMain.handle('sleep:wake', async (event, exe) => { const gate = requireAuth(); if (!gate.ok) return gate; return sleepmode.wake(store, exe); });
ipcMain.handle('sleep:remove', (event, exe) => { const gate = requireAuth(); if (!gate.ok) return gate; return sleepmode.remove(store, exe); });

// #4 — Responsiveness guard
ipcMain.handle('resp:status', () => ({
  enabled: store.data.settings.respGuard !== false,
  log: respguard.log(store).slice(0, 20),
  note: 'Samples every 1.5s. A background process at 60%+ CPU for 2 samples in a row is lowered to Below Normal; restored when it calms below 20%.',
}));

// #5 — Ransomware auto-remediation copies
ipcMain.handle('remediation:status', () => remediation.status(store, app.getPath('userData')));
ipcMain.handle('remediation:set-cap', (event, capGB) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const cap = remediation.setCap(store, capGB);
  remediation.prune(store, app.getPath('userData'));
  return { ok: true, capGB: cap, ...remediation.status(store, app.getPath('userData')) };
});
ipcMain.handle('remediation:restore', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Restore all copies', 'Cancel'], defaultId: 1,
    title: 'Restore files from BamBoost\u2019s remediation copies?',
    message: 'Restore every file in the remediation vault over its current version?',
    detail: 'This overwrites the current versions with the copies BamBoost kept. Use it after a ransomware attack, or if files were damaged. Files changed before BamBoost ever saw them have no copy to restore.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return remediation.restoreAll(store, app.getPath('userData'));
});
// I6 (Brody's decision): one-by-one review, not restore-all. Each file
// gets its own keep / restore / delete choice, with its full info.
ipcMain.handle('remediation:list', () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  return {
    entries: remediation.listVault(store, app.getPath('userData')),
    reviewed: ((store.data.remediation || {}).reviewed || {}),
  };
});
ipcMain.handle('remediation:restore-one', (event, vaultName, opts) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  return remediation.restoreOne(store, app.getPath('userData'), vaultName, opts || {});
});
ipcMain.handle('remediation:delete-one', (event, vaultName) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  return remediation.deleteOne(store, app.getPath('userData'), vaultName);
});
ipcMain.handle('remediation:keep-one', (event, vaultName) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  return remediation.keepOne(store, app.getPath('userData'), vaultName);
});

// #6 — Safe Banking Mode
ipcMain.handle('banking:status', () => banking.status(store));
ipcMain.handle('banking:start', async (event, url) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Start hardened session', 'Cancel'], defaultId: 1,
    title: 'Start Safe Banking Mode?',
    message: 'Open a hardened browser session for banking?',
    detail: 'A throwaway browser profile, incognito, extensions off. Close screen-sharing apps (Teams, Zoom, OBS) before typing banking details \u2014 BamBoost cannot verify what they capture.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return banking.start(store, url);
});
ipcMain.handle('banking:end', () => { const gate = requireAuth(); if (!gate.ok) return gate; return banking.end(store); });

// #7 — Email breach monitoring
ipcMain.handle('breachmail:status', () => breachmail.status(store));
ipcMain.handle('breachmail:key', (event, key) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const cfg = store.data.breachMail || {};
  cfg.apiKey = key || null;
  store.data.breachMail = cfg;
  store.save();
  return { ok: true, hasKey: !!cfg.apiKey };
});
ipcMain.handle('breachmail:add', (event, email) => { const gate = requireAuth(); if (!gate.ok) return gate; return breachmail.addEmail(store, email); });
ipcMain.handle('breachmail:remove', (event, email) => { const gate = requireAuth(); if (!gate.ok) return gate; return breachmail.removeEmail(store, email); });
ipcMain.handle('breachmail:check', async () => { const gate = requireAuth(); if (!gate.ok) return gate; return breachmail.checkAll(store); });

// #8 — Game settings optimiser
ipcMain.handle('gameopt:list', () => gameopt.supportedGames());
ipcMain.handle('gameopt:records', () => (store.data.gameopt || {}).records || []);
ipcMain.handle('gameopt:apply', async (event, game, targetFps) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  // Dead-switch wiring (2026-12-02): applying settings refuses
  // honestly when the toggle is off. The game list is NOT gated —
  // returning [] would falsely render as "no supported game found".
  if (store.data.settings.gameOptimizer === false) return { ok: false, error: 'Game settings optimiser is off in Control Centre.' };
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'question', buttons: ['Apply settings', 'Cancel'], defaultId: 1,
    title: `Optimise ${game} for ${targetFps} FPS?`,
    message: `Write better graphics settings into ${game}\u2019s config file?`,
    detail: 'The original config is backed up first and recorded in Time Machine. One click reverts it. BamBoost only edits the config file \u2014 it never hooks the game.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return gameopt.apply(store, game, targetFps, app.getPath('userData'));
});
ipcMain.handle('gameopt:revert', (event, backupId) => { const gate = requireAuth(); if (!gate.ok) return gate; return gameopt.revert(store, backupId); });

// Easy win (a) — File shredder
ipcMain.handle('shredder:shred', async (event, paths) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: ['Shred these files', 'Cancel'], defaultId: 1,
    title: 'Shred these files?',
    message: `Securely delete ${(paths || []).length} file(s)?`,
    // M66: the dialog used to show only a count — the paths are listed
    // now, so you can check exactly what is about to be shredded.
    detail: (paths || []).join('\n') + '\n\nEach file is overwritten 3 times with random bytes, then deleted. This cannot be undone. On SSDs, wear-levelling means recovery is far harder, not mathematically impossible.',
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  return shredder.shred(store, paths || []);
});
ipcMain.handle('shredder:log', () => shredder.log(store));
ipcMain.handle('shredder:vault', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const vault = path.join(app.getPath('userData'), 'quarantine');
  let files = [];
  try { files = fs.readdirSync(vault).map((n) => path.join(vault, n)); } catch (e) { return { ok: true, shredded: 0, bytes: 0, results: [] }; }
  if (!files.length) return { ok: true, shredded: 0, bytes: 0, results: [] };
  // N5: the vault key file (.vault-key.dpapi / .vault-key) unlocks every
  // encrypted entry still in the vault. Shredding it while entries
  // remain would make the survivors unrestorable, so it is kept unless
  // the vault holds nothing else (then the key is useless and goes too).
  const KEY_NAMES = new Set(['.vault-key', '.vault-key.dpapi']);
  const entries = files.filter((f) => !KEY_NAMES.has(path.basename(f)));
  const toShred = entries.length ? entries : files;
  const keyKept = entries.length && files.length !== toShred.length;
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: ['Shred the whole vault', 'Cancel'], defaultId: 1,
    title: `Shred ${toShred.length} quarantined file(s)?`,
    message: 'Securely delete everything in the quarantine vault?',
    detail: 'Quarantined files are deleted beyond recovery. Only do this if you are sure none of them are false positives.' + (keyKept ? '\n\nThe vault key file is kept, so any file that survives a failed shred can still be restored.' : ''),
  });
  if (choice.response !== 0) return { ok: false, cancelled: true };
  // N21: the vault files are shredded first, and a sidecar note only
  // goes when its file actually shredded (shredder.shredVault) — the
  // old single-pass shred could take a note before its file, stranding
  // the file with no record if its shred then failed.
  return shredder.shredVault(store, toShred);
});

// Easy win (b) — Tamper Protection
ipcMain.handle('tamper:status', () => tamper.status(store));
ipcMain.handle('tamper:check', () => { const gate = requireAuth(); if (!gate.ok) return gate; return tamper.check(store, app.getPath('userData')); });

ipcMain.handle('proof:list', () => store.data.proofs || []);

// --- Time Machine ---------------------------------------------------
ipcMain.handle('timemachine:events', (event, days) => {
  unlock('system-historian');
  return store.eventsInWindow(days || null);
});
ipcMain.handle('timemachine:snapshot', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const o = await telemetry.getOverview();
  store.addEvent('snapshot', 'Daily performance snapshot',
    `CPU ${o.cpuLoad != null ? Math.round(o.cpuLoad) + '%' : 'n/a'} · RAM ${o.memTotal ? Math.round((o.memUsed / o.memTotal) * 100) + '%' : 'n/a'} · Disk free ${o.diskFree != null ? (o.diskFree / 1024 ** 3).toFixed(1) + ' GB' : 'n/a'} · Uptime ${o.uptimeSec != null ? Math.round(o.uptimeSec / 3600) + 'h' : 'n/a'}`,
    'info');
  return { ok: true };
});

// --- Gaming / Boost Mode --------------------------------------------
ipcMain.handle('gaming:boost-start', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const procs = await telemetry.getProcesses();
  const before = await telemetry.getOverview();
  const res = await gaming.startBoost(procs.list, []);
  store.data.boost = { active: true, pausedPids: res.targets, startedAt: new Date().toISOString(), before };
  store.save();
  store.addEvent('action', 'Boost Mode started', `${res.count} background processes suspended or deprioritised. Protected system processes were not touched.`, 'success');
  unlock('game-booster');
  return res;
});
ipcMain.handle('gaming:boost-stop', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const paused = store.data.boost.pausedPids || [];
  const restored = await gaming.stopBoost(paused);
  const before = store.data.boost.before;
  const after = await telemetry.getOverview();
  if (before && before.cpuLoad != null && after.cpuLoad != null) {
    store.addProof('Boost Mode (CPU load)', Math.round(before.cpuLoad), Math.round(after.cpuLoad), '% CPU', `${restored.filter((r) => r.restored).length} background processes were suspended or deprioritised, then restored.`);
  }
  store.data.boost = { active: false, pausedPids: [], startedAt: null, before: null };
  store.save();
  store.addEvent('action', 'Boost Mode stopped', `${restored.filter((r) => r.restored).length} of ${restored.length} processes restored to normal.`, 'info');
  return { restored, before, after };
});
ipcMain.handle('gaming:boost-state', () => store.data.boost);
ipcMain.handle('gameprofiles:list', () => {
  if (store.data.settings.perGameProfiles === false) return { available: false, reason: 'Per-game boost profiles are off in Control Centre.', profiles: [] };
  return { available: true, profiles: gameprofiles.list(store) };
});
ipcMain.handle('gameprofiles:save', (event, profile) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (store.data.settings.perGameProfiles === false) return { ok: false, error: 'Per-game boost profiles are off in Control Centre.' };
  return gameprofiles.save(store, profile);
});
ipcMain.handle('gameprofiles:remove', (event, game) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  return gameprofiles.remove(store, game);
});
// Ideas build (F3): one-click profile save from a Boost, and profile
// suggestions from game records. Suggestions never create a profile;
// showing one marks it shown (7-day cooldown), dismissing one hides
// it for good.
ipcMain.handle('gameprofiles:save-from-boost', async (event, game) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  if (store.data.settings.perGameProfiles === false) return { ok: false, error: 'Per-game boost profiles are off in Control Centre.' };
  const active = await powerprofiles.activePlan().catch(() => null);
  return gameprofiles.saveFromBoost(store, { game, currentPlanGuid: active ? active.guid : null, currentPlanName: active ? active.name : null });
});
ipcMain.handle('gameprofiles:suggest', () => {
  if (store.data.settings.perGameProfiles === false) return { available: false, reason: 'Per-game boost profiles are off in Control Centre.', suggestions: [] };
  const suggestions = gameprofiles.suggestProfiles(store);
  for (const s of suggestions) gameprofiles.markSuggested(store, s.game);
  store.save();
  return { available: true, suggestions };
});
ipcMain.handle('gameprofiles:suggest-dismiss', (event, game) => {
  gameprofiles.dismissSuggestion(store, game);
  store.save();
  return { ok: true };
});

// --- Impact ---------------------------------------------------------
ipcMain.handle('impact:get', () => {
  unlock('impact-watcher');
  return { impact: store.data.impact, actionsByPeriod: store.actionCountsByPeriod() };
});

// --- Discoveries ----------------------------------------------------
ipcMain.handle('discoveries:get', () => ({
  catalogue: DISCOVERIES,
  unlocked: store.data.discoveries,
}));

// --- Settings / Profile / Data --------------------------------------
ipcMain.handle('settings:get', () => store.data.settings);
ipcMain.handle('settings:set', (event, patch) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.updateSettings(patch);
  if (store.data.settings.tamperProtect) tamper.writeBackup(store, app.getPath('userData'));
  return store.data.settings;
});
ipcMain.handle('profile:get', () => store.data.profile);
ipcMain.handle('profile:set', (event, patch) => {
  const gate = requireAuth();
  if (!gate.ok) return gate; store.updateProfile(patch); return store.data.profile; });

// --- Batch 5: mandatory sign-in (local auth + cloud-ready server mode) ---
// No page of the app opens until the user is signed in — the renderer
// shows a full-screen auth overlay until auth:status says authed.
// Background protection (Downloads watcher, folder guard, etc.) keeps
// running while locked — that is the point of protection — but no UI
// page is reachable. Passwords are NEVER stored in plain text, never
// logged, and never sent to the renderer: only the public profile
// (name, dob, email, plan, created date, linked providers) crosses IPC.
// Honest limit: with a public repo, LOCAL auth can be bypassed by
// editing the source. The gate becomes truly enforceable only once the
// BamBoost server is live and entitlement is checked there.
function serverUrl() { return String((store.data.settings && store.data.settings.authServerUrl) || '').trim(); }
function isAuthed() { return authStore.isAuthedLocal(store); }
function requireAuth() {
  if (!isAuthed()) return { ok: false, error: 'Sign in to BamBoost first.' };
  return { ok: true };
}
async function serverVerifySession() {
  // Server mode: the session is verified against the server, and the
  // plan comes from the server — never from a local file.
  const url = serverUrl();
  if (!url) return { mode: 'local' };
  const s = store.data.session;
  if (!s || !s.token) return { mode: 'server', authed: false };
  const res = await authClient.verify(url, s.token);
  if (!res.ok || !res.valid) return { mode: 'server', authed: false, error: res.error || 'Session not valid on the server.' };
  if (res.account) {
    const acc = store.data.account || {};
    acc.id = res.account.id || acc.id;
    acc.name = res.account.name || acc.name;
    acc.dob = res.account.dob || acc.dob;
    acc.email = res.account.email || acc.email;
    acc.plan = res.account.plan || acc.plan;
    acc.createdAt = res.account.createdAt || acc.createdAt;
    acc.linked = Array.isArray(res.account.linked) ? res.account.linked : (acc.linked || []);
    acc.source = 'server';
    store.data.account = acc;
    store.save();
  }
  return { mode: 'server', authed: true };
}

ipcMain.handle('auth:status', async () => {
  const url = serverUrl();
  const acc = store.data.account;
  const legacy = auth.isLegacyAccount(acc) ? { name: acc.name || '', email: acc.email || '' } : null;
  if (url) {
    const v = await serverVerifySession();
    if (!v.authed) {
      store.data.session = null;
      store.save();
      return { ok: true, authed: false, mode: 'server', serverUrl: url, serverConfigured: true, legacy, account: null };
    }
    return { ok: true, authed: true, mode: 'server', serverUrl: url, serverConfigured: true, legacy: null, account: auth.publicProfile(store.data.account) };
  }
  if (!isAuthed()) {
    return { ok: true, authed: false, mode: 'local', serverUrl: '', serverConfigured: false, legacy, account: null };
  }
  return { ok: true, authed: true, mode: 'local', serverUrl: '', serverConfigured: false, legacy: null, account: auth.publicProfile(acc) };
});

ipcMain.handle('auth:signup', async (event, input) => {
  const url = serverUrl();
  if (url) {
    const name = String((input && input.name) || '').trim().slice(0, 100);
    const dob = String((input && input.dob) || '').trim();
    const email = auth.normalizeEmail((input && input.email) || '');
    const password = String((input && input.password) || '');
    const confirm = String((input && input.confirmPassword) || '');
    if (!name) return { ok: false, error: 'Enter your full name.' };
    if (!auth.validDob(dob)) return { ok: false, error: 'Enter a valid date of birth (YYYY-MM-DD, in the past).' };
    if (!auth.validEmail(email)) return { ok: false, error: 'That email address does not look valid — check it and try again.' };
    if (!auth.validPassword(password)) return { ok: false, error: 'Choose a password of at least 8 characters. Longer, with mixed case, numbers and symbols, is stronger — but no password is uncrackable, so do not reuse one from anywhere else.' };
    if (password !== confirm) return { ok: false, error: 'The two passwords do not match.' };
    const res = await authClient.register(url, { name, dob, email, password });
    if (!res.ok) return { ok: false, error: res.error || 'Could not create the account on the server.' };
    // Server mode has no local recovery key: password reset is by email
    // once the server has an email provider — the auth screen says so.
    const acc = auth.newAccountRecord({ name, dob, email, passwordHash: null, salt: null, recoveryKeyHash: null, recoverySalt: null });
    acc.id = (res.account && res.account.id) || acc.id;
    acc.plan = (res.account && res.account.plan) || 'free';
    acc.source = 'server';
    store.data.account = acc;
    store.data.session = { token: res.token, accountId: acc.id, createdAt: new Date().toISOString(), expiresAt: res.expiresAt || new Date(Date.now() + auth.SESSION_TTL_MS).toISOString() };
    store.save();
    store.addEvent('action', 'Signed up (BamBoost server)', `Account created for ${email} on the BamBoost server.`, 'success');
    return { ok: true, account: auth.publicProfile(acc), recoveryKey: null, serverMode: true };
  }
  // Local path — the real flow lives in src/lib/authStore.js (also
  // what scripts/test-auth.js drives). The recovery key is returned
  // ONCE, to be shown on screen. It is never stored in plain text.
  const r = authStore.signupLocal(store, input);
  return { ...r, serverMode: false };
});

ipcMain.handle('auth:signin', async (event, input) => {
  const email = auth.normalizeEmail((input && input.email) || '');
  const password = String((input && input.password) || '');
  if (!auth.validEmail(email) || !password) return { ok: false, error: 'Enter your email and password.' };
  const url = serverUrl();
  if (url) {
    const limit = loginLimiter.check('server:' + email);
    if (!limit.allowed) return { ok: false, error: 'Too many sign-in attempts. Wait a minute and try again.' };
    const res = await authClient.login(url, { email, password });
    loginLimiter.record('server:' + email, !!res.ok);
    if (!res.ok) return { ok: false, error: res.error || 'Email or password did not match.' };
    const acc = auth.newAccountRecord({ name: (res.account && res.account.name) || '', dob: (res.account && res.account.dob) || null, email, passwordHash: null, salt: null, recoveryKeyHash: null, recoverySalt: null });
    acc.id = (res.account && res.account.id) || acc.id;
    acc.plan = (res.account && res.account.plan) || 'free';
    acc.createdAt = (res.account && res.account.createdAt) || acc.createdAt;
    acc.source = 'server';
    store.data.account = acc;
    store.data.session = { token: res.token, accountId: acc.id, createdAt: new Date().toISOString(), expiresAt: res.expiresAt || new Date(Date.now() + auth.SESSION_TTL_MS).toISOString() };
    store.save();
    return { ok: true, account: auth.publicProfile(acc) };
  }
  return authStore.signinLocal(store, input, loginLimiter);
});

ipcMain.handle('auth:signout', () => authStore.signoutLocal(store));

ipcMain.handle('auth:recover', async (event, input) => {
  // Local-only: reset the password with the recovery key shown once at
  // sign-up. Server mode has no local recovery key — reset-by-email
  // comes once the server is live (the auth screen says so plainly).
  if (serverUrl()) {
    return { ok: false, error: 'This account lives on the BamBoost server. Password reset by email is coming once the server is live — there is no email provider yet, so no reset email can be sent.' };
  }
  return authStore.recoverLocal(store, input);
});

ipcMain.handle('auth:delete-account', () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.account = { id: null, name: '', dob: null, email: '', passwordHash: null, salt: null, recoveryKeyHash: null, recoverySalt: null, linked: [], plan: 'free', createdAt: null, source: 'local' };
  store.data.session = null;
  store.save();
  return { ok: true };
});

// --- Batch 4: local-first accounts ---
// Batch 5 supersedes this: an account is now REQUIRED (see auth:*
// above) and account:get returns the PUBLIC profile only — never a
// hash, salt, or recovery material. account:save only renames the
// signed-in user; the email cannot be changed here (it is the login).
// account:clear deletes the signed-in account.
ipcMain.handle('account:get', () => {
  if (!isAuthed()) return null;
  return auth.publicProfile(store.data.account);
});
ipcMain.handle('account:save', (event, patch) => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const name = String((patch && patch.name) || '').trim().slice(0, 100);
  if (!name) return { ok: false, error: 'Enter a name.' };
  const acc = store.data.account;
  acc.name = name;
  store.data.account = acc;
  store.save();
  return { ok: true, account: auth.publicProfile(acc) };
});
ipcMain.handle('account:clear', () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  store.data.account = { id: null, name: '', dob: null, email: '', passwordHash: null, salt: null, recoveryKeyHash: null, recoverySalt: null, linked: [], plan: 'free', createdAt: null, source: 'local' };
  store.data.session = null;
  store.save();
  return { ok: true };
});
ipcMain.handle('data:export', async () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  const { filePath } = await dialog.showSaveDialog(mainWindow, {
    title: 'Export your BamBoost data',
    defaultPath: 'bamboost-data-export.json',
    filters: [{ name: 'JSON', extensions: ['json'] }],
  });
  if (!filePath) return { ok: false, cancelled: true };
  const fs = require('fs');
  // Batch 5: never export secrets — password/recovery hashes and the
  // session token stay on this PC. The export keeps the public profile.
  const copy = JSON.parse(JSON.stringify(store.data));
  if (copy.account) {
    delete copy.account.passwordHash; delete copy.account.salt;
    delete copy.account.recoveryKeyHash; delete copy.account.recoverySalt;
  }
  copy.session = null;
  // N1: the cloud API keys are credentials too — strip them the same
  // way. (They are encrypted at rest since C2; the export must not put
  // them back in plain text.)
  if (copy.breachMail) delete copy.breachMail.apiKey;
  if (copy.cloudRep) delete copy.cloudRep.apiKey;
  fs.writeFileSync(filePath, JSON.stringify(copy, null, 2), 'utf8');
  return { ok: true, path: filePath };
});
ipcMain.handle('data:clear', () => {
  const gate = requireAuth();
  if (!gate.ok) return gate;
  // Clears history + impact + discoveries, keeps settings.
  const settings = store.data.settings;
  const profile = store.data.profile;
  store.data.events = [];
  store.data.impact = { ramFreedMB: 0, storageFreedMB: 0, processesClosed: 0, startupDisabled: 0, threatsFlagged: 0, problemsDiagnosed: 0, actionsTaken: 0 };
  store.data.discoveries = {};
  store.data.baselines = { programs: [], graphics: [], startup: [] };
  store.data.settings = settings;
  store.data.profile = profile;
  store.save();
  return { ok: true };
});

// --- Misc -----------------------------------------------------------
ipcMain.handle('app:version', () => app.getVersion());
ipcMain.handle('app:open-path', (event, p) => { const gate = requireAuth(); if (!gate.ok) return gate; return shell.openPath(p); });
// M68: the old 'app:open-external' handler is gone — it was registered
// but never exposed in preload (only openPath is), so no caller could
// ever reach it. Nothing in the renderer calls it (verified by search).
