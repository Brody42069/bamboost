'use strict';
/**
 * store.js — BamBoost's local data store.
 *
 * Everything BamBoost remembers lives in ONE JSON file inside the app's
 * userData directory (on Windows: %APPDATA%/BamBoost/bamboost-data.json).
 * Nothing is ever sent anywhere. No cloud, no analytics, no trackers.
 *
 * Contents:
 *  - events:      Time Machine timeline events (installs, removals, startup
 *                 changes, driver changes, snapshots, threats, actions).
 *  - impact:      Counters that only grow from REAL actions taken in the app
 *                 (RAM freed, processes closed, startup items disabled...).
 *  - discoveries: unlocked discoveries + when they were earned.
 *  - settings:    user preferences (theme, notifications, expert mode...).
 *  - profile:     local profile (display name, device nickname).
 *  - baselines:   last-seen installed-program list + driver list, used to
 *                 diff what changed between launches (Time Machine).
 */

const fs = require('fs');
const path = require('path');
const secrets = require('./secrets');

// Fields that must never sit in plaintext on disk. They are decrypted
// into memory on load and encrypted again on every save (Electron
// safeStorage = Windows DPAPI). Legacy plaintext values load as-is and
// are migrated to encrypted form on the next save.
const SECRET_PATHS = [
  ['breachMail', 'apiKey'],
  ['cloudRep', 'apiKey'],
  ['account', 'passwordHash'],
  ['account', 'salt'],
  ['account', 'recoveryKeyHash'],
  ['account', 'recoverySalt'],
  ['session', 'token'],
];

function decryptSecrets(data) {
  for (const [obj, key] of SECRET_PATHS) {
    const parent = data[obj];
    if (parent && typeof parent[key] === 'string') parent[key] = secrets.decryptSecret(parent[key]);
  }
}

function encryptSecrets(data) {
  for (const [obj, key] of SECRET_PATHS) {
    const parent = data[obj];
    if (parent && typeof parent[key] === 'string') parent[key] = secrets.encryptSecret(parent[key]);
  }
}

const DEFAULTS = {
  version: 1,
  createdAt: null,
  firstRunReportSeen: false,
  guardBursts: [],        // recent folder-guard burst alerts
  familyPCs: null,        // null = use defaultFamily() (this PC + Grandma's PC)
  gameRecords: [],        // per-game boost records { game, at, cpuBefore, cpuAfter, memBefore, memAfter }
  stagedApps: [],         // startup staging { name, command, args, delaySec, stagedAt }
  knownDevices: [],       // network devices the user labelled "mine" { mac, label }
  proofs: [],             // before/after measurements { id, ts, action, before, after, unit, detail }
  weeklyDigest: null,     // last Autopilot weekly digest
  selfHealHistory: { mem: {}, cpu: {}, disk: [] }, // 5-min telemetry samples
  selfHealRules: { restartLeakingBrowser: false, clearTempBelow5Pct: false, restartHighCpuProcess: false }, // all OFF until the user approves
  selfHealLog: [],        // quiet log of self-heal actions { ts, what, why, before, after }
  tabSleepRules: { enabled: false, idleMinutes: 30 }, // auto-sleep idle renderers — off by default
  suspendedRenderers: [], // sleeping tabs { pid, name, browser, suspendedAt }
  shieldIncidents: [],    // behavioral-shield incidents { id, ts, reasons, touchedFiles, suspect, actions }
  canaryArmed: false,     // canary tripwires planted + watched
  canaryAutoKill: false,  // kill the suspect automatically on a canary trip (off by default)
  ramSamples: [],        // RAM advisor: 5-min samples { ts, hardFaultsPerSec, memPct, swapUsedMB, totalGB } (7 days)
  scoreHistory: [],      // daily PC score { date, score, mood } — one entry per day
  knownGoodHashes: [],   // SHA-256 hashes seen-and-fine by BamShield (reputation "known")
  reputationHistory: [], // reputation verdicts { ts, file, hash, verdict, reason }
  usbKnown: [],          // USB devices seen before { deviceId, name, firstSeen }
  usbSeen: [],           // USB devices ever seen { deviceId, name, firstSeen, lastSeen } (USB Guardian)
  miccamLog: [],         // mic/camera uses { app, displayName, device, at, stopped, attributed, source, loggedAt } (Mic/Camera Guard)
  portsAudit: null,      // last Port & Firewall audit { at, ports, firewall, findings }
  portsLastSeen: [],     // last-seen listening set { key, protocol, port, exposure, localAddress, pid, process, firstSeen, lastSeen } — new-listener diff
  lastFirmwareUpdateCheck: null, // last vendor firmware update check { at, available, status, updates, vendor } — manual button only
  lanUnknownSeen: [],    // unknown network devices seen before { mac, ip, firstSeen, lastSeen } (Network guardian)
  networkGuardianLast: null, // last guardian sweep result (summary + findings)
  cfaLastPromptAt: null, // last time the CFA prompt was offered (at most once a day)
  clipboardLog: [],      // clipboard changes { ts, kind } — the kind only (e.g. 'swapped'); NO address or text is ever stored (Brody's decision: no clipboard wallet-address history at all)
  clipboardGuard: false, // clipboard watcher — opt-in (clipboard is sensitive)
  powerProfiles: [],     // per-app power plans { exe, planGuid, planName }
  gameProfiles: [],     // per-game boost profiles { game, exe, powerPlanGuid, powerPlanName, batteryPlanGuid, batteryPlanName, boost, applies, lastAppliedAt }
  gameProfileSuggestions: { dismissed: {}, lastShown: {} }, // profile suggestions from game records { game-lowercase: ISO } — dismissed = never again, lastShown = 7-day cooldown
  gameBoost: { active: false, game: null, pausedPids: [], startedAt: null }, // boost started by a game profile (separate from hand-started store.data.boost)
  gameProfilePreviousPlan: null, // power-plan GUID to restore when a game profile ends
  lastSmartHibernate: null, // { at, nightHour } — Smart Hibernation fires at most once per night
  focusState: null,      // focus mode { until, startedAt }
  capsuleRecords: [],    // driver capsules { id, at, label, dir, drivers, bytes }
  contextMenuBackups: [],// disabled right-click handlers { key, defaultValue, disabledAt }
  idleNightHours: [],    // hours the PC went idle for the night (hibernation learning)
  canaryTrips: [],       // canary trip records { ts, file }
  aiMode: { active: false, session: null }, // AI Mode session state
  diskHistory: [],       // daily disk-free { date, freeGB, totalGB } — storage forecast
  engineDb: { bundledDate: '2026-11-24', feedUrl: null, lastUpdate: null, extraHashes: [] }, // BamShield Engine signatures
  engineScans: [],       // engine scan history { id, at, mode, scanned, findings, durationMs }
  engineThreatLog: [],   // engine threat log { id, at, file, check, detail, action }
  // --- Control Centre (BamBoost Control Centre, 2026-11-24) ---
  ccPowerMode: 'balanced', // featherweight | balanced | fullpower | custom
  ccProfiles: null,      // null = default profiles (AI Session, Gaming, Work, Battery Saver, Night, Public Wi-Fi)
  ccProfileOrder: ['battery', 'gaming', 'ai', 'work', 'night', 'wifi'],
  ccActiveProfile: null, // id of the profile currently applied, or null
  ccProfileSnapshot: null, // toggle snapshot to restore when a profile stops applying
  ccSchedules: null,     // null = default schedules
  ccChangeLog: [],       // settings changes { ts, what, from, to, why, deltaMB }
  ccTempToggles: {},     // toggleId -> { offUntil, previous, why }
  ccRamDelta: {},        // toggleId -> { mb, at } measured RAM delta from flipping it
  ccProcRules: [],       // per-process rules { exe, priority } — always applied
  ccDisallowed: [],      // exe names terminated on sight (user-listed only)
  ccKeepRunning: [],     // { exe, path } — relaunched if they exit
  footprintHistory: [],  // { ts, rssMB, cpuPct } 10-min samples, 7 days
  // --- Batch: Control Centre + top 8 missing features ---
  sleepList: [],         // Sleep Mode { exe, name, state, pid, freedMB, addedAt }
  respLog: [],           // responsiveness guard actions { ts, pid, name, action, cpu }
  remediation: { capGB: 2, copies: 0, vaultMB: 0, lastCopy: null }, // auto-remediation copies vault
  realBackup: { dest: null, folders: ['Documents', 'Pictures', 'Desktop'], schedule: 'daily', hour: 2, lastRun: null, lastGood: null, lastVerified: null, lastError: null },
  banking: { active: false, url: null, startedAt: null, pid: null, profileDir: null },
  breachMail: { apiKey: null, emails: [], lastCheck: null }, // emails: [{ email, breaches, lastChecked, isNew }]
  gameopt: { records: [] }, // { game, appliedAt, targetFps, changes, backupId }
  shredderLog: [],       // { ts, files, bytes, passes }
  tamper: { baselineHash: null, lastCheck: null, incidents: [] },
  cloudRep: { provider: null, feedUrl: null, apiKey: null, lastCheck: null }, // provider: malwarebazaar | virustotal | generic
  // --- Batch 3: AI Threat Shield + next wave + Repair Centre ---
  parental: { children: [], usage: {}, log: [] }, // parental controls (off by default)
  repairLog: [],            // Repair Centre fixes { at, kind, device, snapshot, ok, detail, needsRestart }
  profileDoctorLastCheck: null, // weekly Browser Profile Doctor result { at, available, browsers, bloatFound, issues, summary, trend } — null until the first weekly run
  profileDoctorHistory: [], // weekly Browser Profile Doctor records (appendWeeklyRecord, capped at 26) — the size trend compares the latest two
  idleCleanupLastPrompt: null, // last idle cleanup suggestion { at, drive, freeBytes, freePct, reclaimableBytes }
  idleCleanupLastCheck: null,  // ISO time of the last idle-cleanup evaluation (30-min throttle)
  repairQueue: [],             // Repair Centre background queue { id, at, kind, deviceId, deviceName, label, note, needsRestart, heldForRestart, status, approvedBy, snapshot, result, recheckDueAt, recheck, recheckAttempts, undoneVia }
  tempHistory: [],          // daily temperature samples { date, cpuTemp } — predictive fan timeline
  gameLaunches: {},         // 'Steam:appid' -> count
  gameLaunchesAt: {},       // 'Steam:appid' -> last launched ISO
  agentRules: [],           // Agent Guard rules { id, agent, action, createdAt }
  scamHistory: [],          // scam checks { at, kind, text, level, signs }
  widgetPosition: null,     // { x, y } last widget position
  account: { id: null, name: '', dob: null, email: '', passwordHash: null, salt: null, recoveryKeyHash: null, recoverySalt: null, linked: [], plan: 'free', createdAt: null, source: 'local' }, // Batch 5 real local auth: scrypt password hash + salt, recovery-key hash + salt. Passwords are NEVER stored in plain text and NEVER leave the main process — account:get returns the public profile only. A batch-4 account (id set, no passwordHash) is legacy: it does NOT auto-login; the auth screen offers to complete sign-up with the old name/email prefilled.
  session: null, // { token, accountId, createdAt, expiresAt } — 30 days; expired/invalid = lock screen. In server mode the token is the server's token.
  lastShadowCount: null,    // shadow-copy tripwire baseline
  lastShadowCountAt: null,
  events: [],            // { id, ts, kind, title, detail, severity }
  impact: {
    ramFreedMB: 0,
    storageFreedMB: 0,
    processesClosed: 0,
    startupDisabled: 0,
    threatsFlagged: 0,
    problemsDiagnosed: 0,
    actionsTaken: 0,
  },
  discoveries: {},       // id -> { unlockedAt }
  settings: {
    theme: 'nebula',            // nebula | nebula-light | midnight
    animations: true,
    notifications: true,
    expertMode: false,
    autoRefreshMs: 2000,
    coachEnabled: true,
    boostRestoreOnExit: true,
    idleScans: true,            // scheduled scans only when idle, not fullscreen, not on battery
    shieldWatch: true,          // Downloads watcher on
    folderGuard: true,          // Documents/Pictures/Desktop burst monitor on
    autopilot: false,           // master quiet mode — off until the user turns it on
    // --- Control Centre toggles (every one maps to a catalogue row) ---
    engineScans: true,          // BamShield Engine idle scheduled scans
    behavioralShield: true,     // behavioural shield (ransomware burst scoring)
    reputationCheck: true,      // Download Reputation Check verdicts
    usbGuardian: true,          // USB device watcher
    miccamGuard: true,          // mic/camera access log
    portsAuditor: true,         // scheduled port + firewall audit
    threatDigest: true,         // weekly Threat Intel Digest
    networkGuardian: true,      // scheduled ARP sweep + wifi check
    tamperProtect: false,       // Tamper Protection for BamBoost itself (off until set up)
    cloudReputation: false,     // opt-in cloud hash verdicts — off until a feed is configured
    remediationCopies: true,    // ransomware auto-remediation copies
    breachMail: false,          // email breach monitoring — off until an API key is provided
    respGuard: true,            // ProBalance-style responsiveness guard — on by default
    sleepMode: false,           // Sleep Mode for background apps
    startupStaging: true,       // startup staging launcher
    standbyReclaimer: 'ai',     // 'manual' | 'ai' (in AI Mode only) | 'auto'
    mempressureSampling: true,  // 5-min memory-pressure samples (RAM Advisor data)
    diskHistory: true,          // daily disk-free recording (storage forecast)
    scoreHistory: true,         // daily PC score recording
    driverCapsuleAuto: true,    // driver capsule snapshot before updates
    updateChecksWin: true,      // Windows Update checks
    updateChecksWinget: true,   // winget app update checks
    updateChecksDrivers: true,  // driver update checks
    aiTabSleep: true,           // AI Mode: sleep other tabs
    aiStandbyPurge: true,       // AI Mode: free standby memory
    aiPriorityBoost: true,      // AI Mode: AI process to High priority
    gamingBoost: true,          // offer Boost Mode when a game is detected
    perGameProfiles: true,      // per-game boost profiles
    smartHibernation: false,    // Smart Hibernation learning
    fanMonitoring: true,        // fan speed monitoring
    wifiOptimizer: true,        // Wi-Fi Optimizer scheduled scans
    energyReport: true,         // weekly Energy Report
    gameDoctor: true,           // Game Library Doctor scheduled scans
    browserGovernor: true,      // browser memory governor presets
    gameOptimizer: true,        // game settings optimiser suggestions
    profileDoctor: true,        // Browser Profile Doctor scheduled checks
    perAppPowerProfiles: true,  // per-app power plan switching
    batteryBrain: true,         // Battery Brain guidance
    powerPlanSwitching: true,   // allow BamBoost to change power plans at all
    hibernationCheck: true,     // hibernation availability check
    weeklyDigest: true,         // Autopilot weekly digest
    idleCleanupPrompts: true,   // cleanup prompts only when idle + disk low
    quarantineAsk: true,        // always ask before quarantining (auto-quarantine stays off)
    cfaPrompt: true,            // offer to enable Controlled Folder Access when off
    procRulesEnabled: true,     // per-process rules active
    disallowedEnabled: true,    // disallowed-process termination active
    keepRunningEnabled: true,   // keep-running relaunch active
    // --- Batch 3: AI Threat Shield + next wave + Repair Centre ---
    modelIntake: true,          // Model Intake Scanner verdicts (library scan + Downloads watcher)
    agentGuard: true,           // Agent Guard inventory + rules
    agentGuardMode: 'ask',      // 'allow' | 'ask' | 'deny' — default Ask
    scamCheck: true,            // Scam & Deepfake Check (text/link only)
    recallAudit: true,          // Recall & AI-privacy audit
    hardwareTrust: true,        // hardware trust check (TPM/Secure Boot/HVCI/VBS/firmware)
    predictiveHealth: true,     // predictive health timeline
    gameLauncher: true,         // unified game launcher
    parentalControls: false,    // parental controls — OFF until a parent sets up a child
    desktopWidget: false,       // always-on desktop widget — off by default
    widgetAlwaysOnTop: true,    // widget stays on top
    routerScan: true,           // router vulnerability scan
    updateCheckAuto: false,     // automatic update check on launch — opt-in, off by default (v1.2.2: electron-updater + GitHub Releases; no feed URL to configure any more)
    authServerUrl: '',          // Batch 5: BamBoost account server URL — EMPTY by default (no server exists yet). When set, sign-in is verified against that server and the plan comes from it; when empty, accounts are stored on this PC only and the auth screen says so in plain words. Never invent a URL here.
    repairCentre: true,         // Repair Centre diagnostics + guided fixes
    repairBackground: true,     // background repair queue (safe fixes apply live)
    tempHistory: true,          // daily temperature samples (predictive fan timeline)
    lolbinWatch: true,          // behavioural intent scoring (LOLBin + shadow-copy tripwire)
    ccTextSize: 'normal',       // 'normal' | 'large'
    ccContrast: false,          // high-contrast UI
  },
  profile: { displayName: '', deviceName: '' },
  baselines: { programs: [], graphics: [], startup: [], bootTrend: [] },
  boost: { active: false, pausedPids: [], startedAt: null, before: null },
};

class Store {
  constructor(userDataDir) {
    this.file = path.join(userDataDir, 'bamboost-data.json');
    this.data = this._load();
    // Whether secrets are DPAPI-encrypted at rest in this process.
    // False under plain node / without DPAPI — the file then keeps the
    // old plaintext format, honestly, and migrates when protection exists.
    this.secretsProtected = secrets.isProtected();
  }

  _load() {
    try {
      const raw = fs.readFileSync(this.file, 'utf8');
      const parsed = JSON.parse(raw);
      // Merge over defaults so new fields appear on old files.
      const data = {
        ...DEFAULTS,
        ...parsed,
        impact: { ...DEFAULTS.impact, ...(parsed.impact || {}) },
        settings: { ...DEFAULTS.settings, ...(parsed.settings || {}) },
        profile: { ...DEFAULTS.profile, ...(parsed.profile || {}) },
        account: { ...DEFAULTS.account, ...(parsed.account || {}) },
        baselines: { ...DEFAULTS.baselines, ...(parsed.baselines || {}) },
        boost: { ...DEFAULTS.boost, ...(parsed.boost || {}) },
      };
      decryptSecrets(data);
      return data;
    } catch (e) {
      const fresh = JSON.parse(JSON.stringify(DEFAULTS));
      fresh.createdAt = new Date().toISOString();
      return fresh;
    }
  }

  save() {
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      // Encrypt secrets into a copy — memory keeps plaintext (the app
      // needs it), the disk never sees it when protection is available.
      const out = JSON.parse(JSON.stringify(this.data));
      encryptSecrets(out);
      // Write atomically: temp file + rename, so a crash can't corrupt it.
      const tmp = this.file + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(out, null, 2), 'utf8');
      fs.renameSync(tmp, this.file);
      secrets.protectDataDir(path.dirname(this.file));
    } catch (e) {
      console.error('[store] save failed:', e.message);
    }
  }

  /** Add a Time Machine event. Keeps at most 5000 events. */
  addEvent(kind, title, detail, severity) {
    const ev = {
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 8),
      ts: new Date().toISOString(),
      kind,           // install | uninstall | startup | driver | snapshot | threat | action | system
      title,
      detail: detail || '',
      severity: severity || 'info', // info | warning | danger | success
    };
    this.data.events.push(ev);
    if (this.data.events.length > 5000) {
      this.data.events.splice(0, this.data.events.length - 5000);
    }
    this.save();
    return ev;
  }

  /** Events in a time window (ms). `days` null = all time. */
  eventsInWindow(days) {
    if (!days) return [...this.data.events].reverse();
    const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;
    return this.data.events.filter((e) => new Date(e.ts).getTime() >= cutoff).reverse();
  }

  addImpact(key, amount) {
    if (typeof this.data.impact[key] === 'number') {
      this.data.impact[key] += amount;
      this.save();
    }
  }

  /** Record a measured before/after proof for a fix. */
  addProof(action, before, after, unit, detail) {
    this.data.proofs.unshift({
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
      ts: new Date().toISOString(), action, before, after, unit, detail: detail || '',
    });
    if (this.data.proofs.length > 200) this.data.proofs.pop();
    this.save();
  }

  unlockDiscovery(id) {
    if (!this.data.discoveries[id]) {
      this.data.discoveries[id] = { unlockedAt: new Date().toISOString() };
      this.save();
      return true; // newly unlocked
    }
    return false;
  }

  updateSettings(patch) {
    Object.assign(this.data.settings, patch);
    this.save();
  }

  updateProfile(patch) {
    Object.assign(this.data.profile, patch);
    this.save();
  }

  setBaseline(key, value) {
    this.data.baselines[key] = value;
    this.save();
  }

  /**
   * M56: this used to be called by a name that promised impact sums,
   * but it returns COUNTS of action events for week/month/year — not
   * the MB/actions the lifetime impact counters hold (events carry no
   * amounts, so real per-period impact sums cannot be computed from
   * them). The name now says what it is: action-event counts per
   * period, with the lifetime actionsTaken counter alongside. The
   * screen's "Actions taken" card is the only consumer, and its hint
   * already says "from recorded actions". Note the 5,000-event cap in
   * addEvent(): on a very active install the oldest events fall off,
   * so old periods can undercount — the counts are "recorded actions",
   * never a complete history.
   */
  actionCountsByPeriod() {
    const now = Date.now();
    const inDays = (d) => this.data.events.filter(
      (e) => e.kind === 'action' && new Date(e.ts).getTime() >= now - d * 86400000
    ).length;
    return {
      week: inDays(7),
      month: inDays(30),
      year: inDays(365),
      lifetime: this.data.impact.actionsTaken,
    };
  }
}

module.exports = { Store, DEFAULTS };
