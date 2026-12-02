'use strict';
/**
 * controlcentre.js — BamBoost Control Centre.
 *
 * One place where EVERY feature in the app can be turned on or off, with
 * live measured costs, power modes, situation profiles and schedules.
 *
 * Honesty rules (the same as the whole app):
 *  - Every toggle maps to a real setting that gates real behaviour. A dead
 *    switch is worse than no switch.
 *  - CPU cost per feature is MEASURED (process.cpuUsage deltas around the
 *    feature's own work), never estimated.
 *  - RAM cost per feature is shown as a MEASURED DELTA when the user flips
 *    the toggle (whole-app RSS before → after, 10s apart). No measurement
 *    yet = the chip says "not measured yet", never an invented number.
 *  - Power/battery cost is shown only where measurable (disk wakes/hour,
 *    polling frequency). Never a fake "saves 30% battery" claim.
 *  - Nothing protective is ever off by default. Core read-only monitoring
 *    (Defender status watch) is locked on and says why.
 */

const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
// M37: balancedDefaults is derived from the store's own DEFAULTS, so
// the two can never drift apart (store.js is the single source of
// truth for what "recommended" means).
const { DEFAULTS } = require('./store');

/* ------------------------------------------------------------------ */
/* Toggle catalogue — every row: [toggle] Name — one-liner — cost chip */
/* oneLiner: what it does. offCost: what turning it OFF costs you.    */
/* whoOff: who should consider turning it off (1 line).               */
/* path: where the value lives in the store ('settings.x' or top-level).*/
/* type: 'toggle' | 'select' | 'info' (info = manual-only, no switch). */
/* locked: cannot be switched off, with lockReason.                    */
/* live: the main process must start/stop a real service on flip.     */
/* notBuilt: the automatic behaviour behind this toggle is not built   */
/* yet — the switch is shown disabled with a "Not built yet" badge so  */
/* it can never pretend to work. The stored value is the setting the   */
/* future feature will read.                                           */
/* ------------------------------------------------------------------ */
const CATALOGUE = [
  // --- Protection ---
  { id: 'downloadsWatcher', group: 'Protection', name: 'BamShield Downloads watch', oneLiner: 'Checks every file you download for known malware.', offCost: 'Downloads aren\u2019t checked until you scan them yourself.', whoOff: 'Only turn off if another antivirus watches your downloads.', path: 'settings.shieldWatch', live: true },
  { id: 'engineScans', group: 'Protection', name: 'BamShield Engine scheduled scans', oneLiner: 'Runs a quick scan when your PC is idle, so threats are caught without interrupting you.', offCost: 'Threats are only found when you scan by hand.', whoOff: 'Leave on \u2014 scans only run when you\u2019re away.', path: 'settings.engineScans' },
  { id: 'behavioralShield', group: 'Protection', name: 'Behavioural shield', oneLiner: 'Watches for mass file changes \u2014 the calling card of ransomware.', offCost: 'BamBoost won\u2019t spot an attack while it\u2019s happening.', whoOff: 'Never turn off unless you run another behavioural shield.', path: 'settings.behavioralShield' },
  { id: 'canaryFiles', group: 'Protection', name: 'Canary files', oneLiner: 'Tripwire files that scream if anything touches them.', offCost: 'No early warning if ransomware starts encrypting.', whoOff: 'Leave on \u2014 they cost nothing and can\u2019t false-positive.', path: 'canaryArmed', live: true },
  { id: 'canaryAutoKill', group: 'Protection', name: 'Canary auto-kill', oneLiner: 'Kills the suspect process the instant a canary trips, without asking.', offCost: 'BamBoost alerts you and asks before acting.', whoOff: 'Only turn on if you want instant action without a prompt.', path: 'canaryAutoKill' },
  { id: 'folderGuard', group: 'Protection', name: 'Ransomware folder guard', oneLiner: 'Watches Documents, Pictures and Desktop for sudden bursts of file changes.', offCost: 'Bursts of encryption go unnoticed.', whoOff: 'Leave on \u2014 it only watches, it never blocks your files.', path: 'settings.folderGuard', live: true },
  { id: 'cfaPrompt', group: 'Protection', name: 'Controlled Folder Access prompt', oneLiner: 'Offers to switch on Windows\u2019 own protected-folders shield when it\u2019s off.', offCost: 'BamBoost won\u2019t remind you that Windows\u2019 shield is off.', whoOff: 'Turn off if you\u2019ve already decided not to use it.', path: 'settings.cfaPrompt' },
  { id: 'reputationCheck', group: 'Protection', name: 'Download Reputation Check', oneLiner: 'Checks a download\u2019s hash against known-bad lists before you run it.', offCost: 'Unknown files get no verdict at all.', whoOff: 'Leave on \u2014 it sends only a hash, never the file.', path: 'settings.reputationCheck', live: true },
  { id: 'cloudReputation', group: 'Protection', name: 'Cloud reputation (opt-in)', oneLiner: 'Asks a cloud feed for a verdict on files nobody has seen before. Hash only, nothing uploaded.', offCost: 'Unknown files stay unknown.', whoOff: 'Turn on if you want cloud verdicts; needs a feed set up first.', path: 'settings.cloudReputation' },
  { id: 'remediationCopies', group: 'Protection', name: 'Ransomware auto-remediation copies', oneLiner: 'Keeps BamBoost\u2019s own backup copies of protected files, so rollback works even without shadow copies.', offCost: 'Rollback only works if Windows shadow copies exist.', whoOff: 'Leave on \u2014 copies are capped at 2 GB and roll over.', path: 'settings.remediationCopies', live: true },
  { id: 'tamperProtect', group: 'Protection', name: 'Tamper Protection for BamBoost', oneLiner: 'Watches BamBoost\u2019s own files and settings, and restores them if something changes them.', offCost: 'Malware could quietly switch BamBoost off.', whoOff: 'Leave on once it\u2019s set up.', path: 'settings.tamperProtect', live: true },
  { id: 'clipboardGuard', group: 'Protection', name: 'Clipboard Guardian', oneLiner: 'Warns you if a crypto wallet address on your clipboard looks swapped.', offCost: 'A swapped address goes unnoticed until the money is gone.', whoOff: 'Turn on if you ever copy wallet addresses.', path: 'clipboardGuard', live: true },
  { id: 'usbGuardian', group: 'Protection', name: 'USB Device Guardian', oneLiner: 'Records USB devices you trust and flags brand-new ones.', offCost: 'Unknown USB sticks plug in without a word.', whoOff: 'Leave on \u2014 it only records, it never blocks unless you ask.', path: 'settings.usbGuardian' },
  { id: 'miccamGuard', group: 'Protection', name: 'Mic / Camera Guard', oneLiner: 'Logs which apps used your mic or camera, and when.', offCost: 'No record of who accessed them.', whoOff: 'Leave on \u2014 the log costs nothing.', path: 'settings.miccamGuard' },
  { id: 'portsAuditor', group: 'Protection', name: 'Port & Firewall Auditor', oneLiner: 'Lists what\u2019s listening on your network and whether the firewall is on.', offCost: 'Open ports go unchecked.', whoOff: 'Leave on \u2014 it runs a quick scheduled check.', path: 'settings.portsAuditor' },
  { id: 'threatDigest', group: 'Protection', name: 'Threat Intel Digest', oneLiner: 'A weekly plain-English summary of the threats that matter to a home PC.', offCost: 'No weekly summary \u2014 you\u2019ll only hear about threats you find yourself.', whoOff: 'Turn off if you don\u2019t want the weekly note.', path: 'settings.threatDigest' },
  { id: 'networkGuardian', group: 'Protection', name: 'Network guardian', oneLiner: 'Sweeps your Wi-Fi for unknown devices and checks your encryption.', offCost: 'A stranger on your Wi-Fi goes unnoticed.', whoOff: 'Leave on \u2014 it only scans your own network.', path: 'settings.networkGuardian' },
  { id: 'breachMail', group: 'Protection', name: 'Email breach monitoring', oneLiner: 'Alerts you the moment your email shows up in a new breach.', offCost: 'You won\u2019t know your email leaked until someone uses it.', whoOff: 'Turn on if you want breach alerts; needs an API key.', path: 'settings.breachMail' },
  { id: 'selfhealBrowser', group: 'Protection', name: 'Self-healing: restart leaking browser', oneLiner: 'Restarts a browser that\u2019s leaking memory, using a rule you approved.', offCost: 'Leaks are only reported, never fixed.', whoOff: 'Only turn on rules you\u2019re comfortable with.', path: 'selfHealRules.restartLeakingBrowser' },
  { id: 'selfhealTemp', group: 'Protection', name: 'Self-healing: clear temp when disk is low', oneLiner: 'Clears temp files automatically when your disk drops below 5% free.', offCost: 'Low disk is only reported.', whoOff: 'Only turn on rules you\u2019re comfortable with.', path: 'selfHealRules.clearTempBelow5Pct' },
  { id: 'selfhealCpu', group: 'Protection', name: 'Self-healing: restart runaway process', oneLiner: 'Restarts a process stuck at high CPU, using a rule you approved.', offCost: 'Runaway processes are only reported.', whoOff: 'Only turn on rules you\u2019re comfortable with.', path: 'selfHealRules.restartHighCpuProcess' },
  { id: 'defenderWatch', group: 'Protection', name: 'Windows Defender status watch', oneLiner: 'Reads Defender\u2019s status so BamBoost can show it. Read-only \u2014 BamBoost never changes Defender.', offCost: '', whoOff: '', locked: true, lockReason: 'Read-only monitoring. There is nothing to switch off \u2014 BamBoost only reads Defender\u2019s status, it never touches it.', path: null },
  // --- Protection: AI Threat Shield (batch 3) ---
  { id: 'modelIntake', group: 'Protection', name: 'Model Intake Scanner', oneLiner: 'Scans every AI model before it loads \u2014 pickle code, hash vs the known-bad list, typosquat, trust_remote_code.', offCost: 'Models load unchecked \u2014 a poisoned checkpoint could run code.', whoOff: 'Leave on \u2014 it only scans, it never blocks without asking.', path: 'settings.modelIntake', live: true },
  { id: 'agentGuard', group: 'Protection', name: 'Agent Guard', oneLiner: 'Allow / Ask / Deny for local AI agents and servers (Ollama, Fooocus, Claude Code, Cursor, OpenClaw). Default: Ask.', offCost: 'AI agents run with no rules at all.', whoOff: 'Leave on \u2014 Ask means nothing is blocked until you say so.', path: 'settings.agentGuard' },
  { id: 'lolbinWatch', group: 'Protection', name: 'Behavioural intent scoring', oneLiner: 'Flags system tools (PowerShell, certutil, mshta\u2026) launched by browsers or documents, and trips an alert the moment something deletes shadow copies.', offCost: 'The shield only sees mass file changes \u2014 not the tools used to set an attack up.', whoOff: 'Leave on \u2014 it reports evidence, never a verdict.', path: 'settings.lolbinWatch' },
  { id: 'scamCheck', group: 'Protection', name: 'Scam & Deepfake Check (text/link)', oneLiner: 'Paste a link or message, get a likelihood + the signs. Links also get a VirusTotal check when your key is set. Text/link only — no audio or video deepfake detection.', offCost: 'No scam check on pasted links or messages.', whoOff: 'Leave on \u2014 it only reads what you paste.', path: 'settings.scamCheck' },
  { id: 'recallAudit', group: 'Protection', name: 'Recall & AI-privacy audit', oneLiner: 'Checks if Windows Recall is on, how much it stored, and which apps have AI permissions. One-click delete + disable.', offCost: 'Recall could be recording your screen without you knowing.', whoOff: 'Leave on \u2014 on most PCs it just says \u201cRecall is not on this PC\u201d.', path: 'settings.recallAudit' },
  { id: 'hardwareTrust', group: 'Protection', name: 'Hardware trust check', oneLiner: 'TPM 2.0, Secure Boot, HVCI, VBS \u2014 and whether enforcement is actually on, not just installed.', offCost: 'A protection that is configured but not running goes unnoticed.', whoOff: 'Leave on \u2014 it only reads firmware state.', path: 'settings.hardwareTrust' },
  { id: 'routerScan', group: 'Protection', name: 'Router vulnerability scan', oneLiner: 'Checks your router for open Telnet, HTTP-only admin, UPnP and smart devices with Telnet open.', offCost: 'Router problems go unchecked.', whoOff: 'Leave on \u2014 it only probes your own network.', path: 'settings.routerScan' },
  // --- Performance ---
  { id: 'telemetryPoll', group: 'Performance', name: 'Telemetry polling rate', oneLiner: 'How often BamBoost checks your PC\u2019s health. Slower = less CPU, but numbers update less often.', offCost: '', whoOff: 'On a slow machine, 5s or 30s keeps BamBoost tiny.', path: 'settings.autoRefreshMs', type: 'select', options: [{ v: 2000, label: 'Every 2 seconds (live)' }, { v: 5000, label: 'Every 5 seconds' }, { v: 30000, label: 'Every 30 seconds (lightest)' }] },
  { id: 'startupStaging', group: 'Performance', name: 'Startup staging', oneLiner: 'Delays non-essential startup apps so boot feels instant.', offCost: 'Apps all launch at once at sign-in.', whoOff: 'Leave on if boot feels slow.', path: 'settings.startupStaging', live: true },
  { id: 'sleepMode', group: 'Performance', name: 'Sleep Mode for background apps', oneLiner: 'Hibernates apps you\u2019re not using until you open them.', offCost: 'Updaters and tray apps keep eating CPU in the background.', whoOff: 'Turn on on laptops \u2014 it\u2019s the biggest battery win.', path: 'settings.sleepMode', live: true },
  { id: 'respGuard', group: 'Performance', name: 'Responsiveness guard', oneLiner: 'Instantly calms any background app that hogs the CPU.', offCost: 'A runaway app can freeze your PC for seconds.', whoOff: 'Leave on \u2014 it only touches background apps, never what you\u2019re using.', path: 'settings.respGuard', live: true },
  { id: 'tabAutoSleep', group: 'Performance', name: 'Tab auto-sleep', oneLiner: 'Puts tabs you haven\u2019t touched in 30 minutes to sleep — they pause, their memory stays held, it is not freed.', offCost: 'Tabs stay awake and keep using memory.', whoOff: 'Turn on if your browser eats your RAM.', path: 'tabSleepRules.enabled', live: true },
  { id: 'standbyReclaimer', group: 'Performance', name: 'Standby memory reclaimer', oneLiner: 'Frees cached memory Windows is holding \u201cjust in case\u201d.', offCost: 'AI apps and games get less free RAM to work with.', whoOff: 'Set to \u201cAI Mode only\u201d if you only want it before AI sessions.', path: 'settings.standbyReclaimer', type: 'select', options: [{ v: 'manual', label: 'Manual only' }, { v: 'ai', label: 'In AI Mode only' }, { v: 'auto', label: 'Automatic when RAM is tight' }] },
  { id: 'mempressureSampling', group: 'Performance', name: 'Memory pressure sampling', oneLiner: 'Records hard faults and memory pressure every 5 minutes, so the RAM Advisor can give a real verdict.', offCost: 'The RAM Advisor can\u2019t answer until it has about 4 hours of samples.', whoOff: 'Leave on \u2014 one tiny sample every 5 minutes.', path: 'settings.mempressureSampling' },
  { id: 'diskHistory', group: 'Performance', name: 'Disk history recording', oneLiner: 'Records free space daily, so the storage forecast knows when C: will fill up.', offCost: 'No storage forecast \u2014 BamBoost can\u2019t project what it hasn\u2019t measured.', whoOff: 'Leave on \u2014 one number a day.', path: 'settings.diskHistory' },
  { id: 'scoreHistory', group: 'Performance', name: 'Health Score history', oneLiner: 'Records your PC score daily, so the Impact graph shows your trend.', offCost: 'No score history \u2014 the graph stays empty.', whoOff: 'Leave on \u2014 one number a day.', path: 'settings.scoreHistory' },
  { id: 'driverCapsuleAuto', group: 'Performance', name: 'Driver capsule auto-snapshot', oneLiner: 'Snapshots your drivers before every update, so a bad driver can be rolled back in one click.', offCost: 'A bad driver update can\u2019t be undone automatically.', whoOff: 'Leave on \u2014 snapshots are small and local.', path: 'settings.driverCapsuleAuto' },
  { id: 'updateChecksWin', group: 'Performance', name: 'Windows Update checks', oneLiner: 'Shows pending Windows updates \u2014 BamBoost never installs them itself.', offCost: 'You won\u2019t see pending updates here.', whoOff: 'Turn off if Windows Update already nags you enough.', path: 'settings.updateChecksWin' },
  { id: 'updateChecksWinget', group: 'Performance', name: 'App update checks (winget)', oneLiner: 'Shows which apps have updates waiting.', offCost: 'App updates aren\u2019t listed.', whoOff: 'Turn off if you update apps another way.', path: 'settings.updateChecksWinget' },
  { id: 'updateChecksDrivers', group: 'Performance', name: 'Driver update checks', oneLiner: 'Lists installed drivers with versions and dates.', offCost: 'Driver updates aren\u2019t listed.', whoOff: 'Turn off if you update drivers by hand.', path: 'settings.updateChecksDrivers' },
  { id: 'aiTabSleep', group: 'Performance', name: 'AI Mode: sleep other tabs', oneLiner: 'During an AI session, sleeps every browser tab except the AI page.', offCost: 'Tabs keep eating the RAM your AI model needs.', whoOff: 'Leave on \u2014 it only runs during AI sessions.', path: 'settings.aiTabSleep' },
  { id: 'aiStandbyPurge', group: 'Performance', name: 'AI Mode: free standby memory', oneLiner: 'During an AI session, frees cached standby memory for the model.', offCost: 'Less free RAM when a generation starts.', whoOff: 'Leave on \u2014 it only runs during AI sessions.', path: 'settings.aiStandbyPurge' },
  { id: 'aiPriorityBoost', group: 'Performance', name: 'AI Mode: priority boost', oneLiner: 'During an AI session, gives the AI process High priority.', offCost: 'The AI app competes equally with everything else.', whoOff: 'Leave on \u2014 it only runs during AI sessions.', path: 'settings.aiPriorityBoost' },
  { id: 'gamingBoost', group: 'Performance', name: 'Gaming Boost offers', oneLiner: 'Offers Boost Mode when a game is detected in front.', offCost: 'No boost offer \u2014 you can still start it by hand.', whoOff: 'Turn off if you boost games yourself.', path: 'settings.gamingBoost' },
  { id: 'perGameProfiles', group: 'Performance', name: 'Per-game boost profiles', oneLiner: 'Remembers a boost profile per game and applies it automatically.', offCost: 'Every game gets the same generic boost.', whoOff: 'Leave on if you play more than one game.', path: 'settings.perGameProfiles', live: true },
  { id: 'smartHibernation', group: 'Performance', name: 'Smart Hibernation', oneLiner: 'Learns when you stop for the night and hibernates to save battery.', offCost: 'Your laptop sleeps and slowly drains instead.', whoOff: 'Turn on on laptops you leave unplugged overnight.', path: 'settings.smartHibernation' },
  { id: 'fanMonitoring', group: 'Performance', name: 'Fan monitoring', oneLiner: 'Shows fan speed and warns if your CPU is running hot.', offCost: 'No fan data and no heat warnings.', whoOff: 'Leave on \u2014 it only reads sensors.', path: 'settings.fanMonitoring' },
  { id: 'wifiOptimizer', group: 'Performance', name: 'Wi-Fi Optimizer scans', oneLiner: 'Scans nearby Wi-Fi and suggests the least-crowded channel.', offCost: 'No channel suggestions.', whoOff: 'Turn off if your Wi-Fi is already fine.', path: 'settings.wifiOptimizer' },
  { id: 'energyReport', group: 'Performance', name: 'Energy Report', oneLiner: 'A report ranking which apps used the most battery.', offCost: 'No battery ranking.', whoOff: 'Turn off if you don\u2019t want the weekly note.', path: 'settings.energyReport' },
  { id: 'gameDoctor', group: 'Performance', name: 'Game Library Doctor', oneLiner: 'Checks your game library for missing runtimes like VC++ and DirectX.', offCost: 'Broken games aren\u2019t diagnosed.', whoOff: 'Leave on if games ever fail to launch.', path: 'settings.gameDoctor' },
  { id: 'browserGovernor', group: 'Performance', name: 'Browser memory governor', oneLiner: 'One-click presets that pause tabs by the bucket — paused tabs stay in memory, they are not freed.', offCost: 'Presets aren\u2019t offered \u2014 you can still sleep tabs one by one.', whoOff: 'Leave on \u2014 it does nothing until you click a preset.', path: 'settings.browserGovernor' },
  { id: 'gameOptimizer', group: 'Performance', name: 'Game settings optimiser', oneLiner: 'Suggests better graphics settings per game for your target FPS.', offCost: 'No settings suggestions \u2014 games run as installed.', whoOff: 'Turn on if you want a free FPS boost without new hardware.', path: 'settings.gameOptimizer' },
  // --- Performance: predictive health + game launcher (batch 3) ---
  { id: 'predictiveHealth', group: 'Performance', name: 'Predictive health timeline', oneLiner: '\u201cWhat breaks next\u201d \u2014 drive, battery and fan forecasts as date ranges with the evidence behind them.', offCost: 'No forecast of when parts wear out \u2014 you find out when they fail.', whoOff: 'Leave on \u2014 forecasts are labelled estimates, never colours.', path: 'settings.predictiveHealth' },
  { id: 'gameLauncher', group: 'Performance', name: 'Unified game launcher', oneLiner: 'All your games (Steam + Epic) in one list, launch boosted. No deals feed \u2014 there is no honest free source for one.', offCost: 'Games stay in their separate launchers.', whoOff: 'Turn on if you play across Steam and Epic.', path: 'settings.gameLauncher' },
  { id: 'tempHistory', group: 'Performance', name: 'Temperature history recording', oneLiner: 'Records CPU temperature daily, so the fan-failure forecast has real data to work with.', offCost: 'The fan forecast has nothing to project from.', whoOff: 'Leave on \u2014 one number a day.', path: 'settings.tempHistory' },
  // --- Privacy ---
  { id: 'profileDoctor', group: 'Privacy', name: 'Browser Profile Doctor (scheduled)', oneLiner: 'Checks browser profiles weekly for bloat and corruption.', offCost: 'Browser problems are only found when you ask.', whoOff: 'Leave on \u2014 it only checks, it never changes anything alone.', path: 'settings.profileDoctor' },
  { id: 'contextMenuCleaner', group: 'Privacy', name: 'Context Menu Cleaner', oneLiner: 'Removes junk right-click menu entries, with a backup first. Manual only \u2014 never automatic.', offCost: '', whoOff: '', type: 'info', path: null },
  // --- Privacy: parental controls (batch 3) ---
  { id: 'parentalControls', group: 'Privacy', name: 'Parental controls', oneLiner: 'Screen-time limits and app blocking per child. Off until a parent sets it up \u2014 web filtering needs Family Safety or a DNS filter, and the page says so.', offCost: 'No screen-time limits or app blocking for kids.', whoOff: 'Turn on only after adding a child profile in Family Shield.', path: 'settings.parentalControls' },
  // --- Power & Battery ---
  { id: 'perAppPowerProfiles', group: 'Power & Battery', name: 'Per-app power profiles', oneLiner: 'Switches the Windows power plan when a watched app is in front, and back when it leaves.', offCost: 'Apps always use the same power plan.', whoOff: 'Leave on if you set any per-app rules.', path: 'settings.perAppPowerProfiles' },
  { id: 'batteryBrain', group: 'Power & Battery', name: 'Battery Brain', oneLiner: 'Tracks how long your battery sits at full charge, so Battery Brain can warn you about it.', offCost: 'No battery guidance.', whoOff: 'Leave on on laptops.', path: 'settings.batteryBrain', live: true },
  { id: 'powerPlanSwitching', group: 'Power & Battery', name: 'Power plan switching', oneLiner: 'Lets BamBoost change power plans at all \u2014 turn this off and no profile can switch plans.', offCost: 'BamBoost never touches your power plan.', whoOff: 'Turn off if you manage power plans yourself.', path: 'settings.powerPlanSwitching' },
  { id: 'hibernationCheck', group: 'Power & Battery', name: 'Hibernation availability check', oneLiner: 'Checks whether hibernation can run before offering it.', offCost: 'Hibernation is offered without checking first.', whoOff: 'Leave on \u2014 it prevents a confusing failed hibernate.', path: 'settings.hibernationCheck' },
  // --- Notifications ---
  { id: 'autopilot', group: 'Notifications', name: 'Autopilot mode', oneLiner: 'Lets BamBoost handle routine cleanups quietly.', offCost: 'It asks you about everything.', whoOff: 'Turn on if you want BamBoost to just handle it.', path: 'settings.autopilot' },
  { id: 'weeklyDigest', group: 'Notifications', name: 'Weekly digest', oneLiner: 'One short summary a week instead of constant notices.', offCost: 'No weekly summary.', whoOff: 'Turn off if you check the app yourself.', path: 'settings.weeklyDigest' },
  { id: 'idleCleanupPrompts', group: 'Notifications', name: 'Idle cleanup prompts', oneLiner: 'Only suggests cleanups when you\u2019re away and the disk is low.', offCost: 'No cleanup suggestions.', whoOff: 'Leave on \u2014 it never interrupts you.', path: 'settings.idleCleanupPrompts' },
  { id: 'quarantineAsk', group: 'Notifications', name: 'Ask before quarantining', oneLiner: 'BamBoost always asks before moving a file to quarantine. Auto-quarantine is off and stays off.', offCost: 'Files are quarantined the moment they\u2019re flagged, with no chance to say no.', whoOff: 'Leave on \u2014 quarantining is reversible, but asking first is safer.', path: 'settings.quarantineAsk' },
  // --- Advanced ---
  { id: 'procRulesEnabled', group: 'Advanced', name: 'Per-process rules', oneLiner: 'Always run chosen apps at a priority you set \u2014 e.g. Fooocus at High. Managed in the list below.', offCost: 'Your per-process rules stop applying.', whoOff: 'Leave on if you set any rules.', path: 'settings.procRulesEnabled' },
  { id: 'disallowedEnabled', group: 'Advanced', name: 'Disallowed processes', oneLiner: 'Ends listed apps the moment they appear. You list them \u2014 BamBoost never guesses.', offCost: 'Listed apps run freely.', whoOff: 'Only list apps you never want running.', path: 'settings.disallowedEnabled' },
  { id: 'keepRunningEnabled', group: 'Advanced', name: 'Keep-running apps', oneLiner: 'Restarts listed apps if they exit.', offCost: 'Apps that crash stay closed.', whoOff: 'Only list apps that must stay up.', path: 'settings.keepRunningEnabled' },
  // --- Advanced: widget, Repair Centre, updater (batch 3) ---
  { id: 'desktopWidget', group: 'Advanced', name: 'Desktop widget', oneLiner: 'A small always-on-top window with live CPU, RAM, network and battery \u2014 no need to open the app.', offCost: 'No live numbers without opening BamBoost.', whoOff: 'Turn on if you like a glanceable widget; off by default because it sits on top of everything.', path: 'settings.desktopWidget', live: true },
  { id: 'repairCentre', group: 'Advanced', name: 'Repair Centre', oneLiner: 'Diagnoses broken devices and drivers (Bluetooth, USB, audio, network, display) and guides snapshot-first fixes with one-click undo.', offCost: 'Broken devices are only diagnosed in Device Manager.', whoOff: 'Leave on \u2014 it only diagnoses until you confirm a fix.', path: 'settings.repairCentre' },
  { id: 'repairBackground', group: 'Advanced', name: 'Background repair queue', oneLiner: 'Lets the Repair Centre apply safe fixes in the background; fixes that need a restart wait for your say-so.', offCost: 'Every fix waits for you to watch it.', whoOff: 'Leave on \u2014 restart fixes are never applied silently.', path: 'settings.repairBackground' },
  { id: 'updateCheckAuto', group: 'Advanced', name: 'Automatic update checks', oneLiner: 'Checks for BamBoost updates when the app starts. Opt-in \u2014 off by default. Staged rollout, hash-verified, never auto-installs.', offCost: 'You only find out about updates when you check by hand.', whoOff: 'Turn on if you want to hear about updates automatically.', path: 'settings.updateCheckAuto' },
];

const GROUPS = ['Protection', 'Performance', 'Privacy', 'Power & Battery', 'Notifications', 'Advanced'];

/* ------------------------------------------------------------------ */
/* Power modes — a mode is a set of toggle values + a poll rate.       */
/* Featherweight: core protection only. Balanced: the defaults.        */
/* Full Power: everything on. Custom: any manual edit becomes Custom.  */
/* ------------------------------------------------------------------ */
const MODES = {
  featherweight: {
    label: 'Featherweight', icon: '\u{1FAB6}', desc: 'Smallest possible footprint. Core protection only.',
    toggles: {
      downloadsWatcher: true, engineScans: false, behavioralShield: true, canaryFiles: true,
      canaryAutoKill: false, folderGuard: true, cfaPrompt: true, reputationCheck: true,
      cloudReputation: false, remediationCopies: true, tamperProtect: false, clipboardGuard: false,
      usbGuardian: false, miccamGuard: false, portsAuditor: false, threatDigest: false,
      networkGuardian: false, breachMail: false, selfhealBrowser: false, selfhealTemp: false,
      selfhealCpu: false, telemetryPoll: 30000, startupStaging: false, sleepMode: false,
      respGuard: true, tabAutoSleep: false, standbyReclaimer: 'manual', mempressureSampling: false,
      diskHistory: true, scoreHistory: false, driverCapsuleAuto: false, updateChecksWin: false,
      updateChecksWinget: false, updateChecksDrivers: false, aiTabSleep: false, aiStandbyPurge: false,
      aiPriorityBoost: false, gamingBoost: false, perGameProfiles: false, smartHibernation: false,
      fanMonitoring: false, wifiOptimizer: false, energyReport: false, gameDoctor: false,
      browserGovernor: false, gameOptimizer: false, profileDoctor: false, perAppPowerProfiles: false,
      batteryBrain: false, powerPlanSwitching: false, hibernationCheck: false, autopilot: false,
      weeklyDigest: false, idleCleanupPrompts: false, quarantineAsk: true, procRulesEnabled: false,
      disallowedEnabled: false, keepRunningEnabled: false,
      // Batch 3: core protection on, everything else off.
      modelIntake: true, agentGuard: true, lolbinWatch: true, scamCheck: false, recallAudit: false,
      hardwareTrust: false, routerScan: false, predictiveHealth: false, gameLauncher: false,
      tempHistory: false, parentalControls: false, desktopWidget: false, repairCentre: true,
      repairBackground: false, updateCheckAuto: false,
    },
  },
  balanced: {
    label: 'Balanced', icon: '\u2696\uFE0F', desc: 'Everything most people need, nothing noisy. The default.',
    toggles: null, // null = the store defaults (the recommended set)
  },
  fullpower: {
    label: 'Full Power', icon: '\u{1F4AA}', desc: 'Everything on, maximum protection and optimisation.',
    toggles: {
      downloadsWatcher: true, engineScans: true, behavioralShield: true, canaryFiles: true,
      canaryAutoKill: false, folderGuard: true, cfaPrompt: true, reputationCheck: true,
      cloudReputation: false, remediationCopies: true, tamperProtect: true, clipboardGuard: true,
      usbGuardian: true, miccamGuard: true, portsAuditor: true, threatDigest: true,
      networkGuardian: true, breachMail: false, selfhealBrowser: true, selfhealTemp: true,
      selfhealCpu: true, telemetryPoll: 2000, startupStaging: true, sleepMode: true,
      respGuard: true, tabAutoSleep: true, standbyReclaimer: 'auto', mempressureSampling: true,
      diskHistory: true, scoreHistory: true, driverCapsuleAuto: true, updateChecksWin: true,
      updateChecksWinget: true, updateChecksDrivers: true, aiTabSleep: true, aiStandbyPurge: true,
      aiPriorityBoost: true, gamingBoost: true, perGameProfiles: true, smartHibernation: true,
      fanMonitoring: true, wifiOptimizer: true, energyReport: true, gameDoctor: true,
      browserGovernor: true, gameOptimizer: true, profileDoctor: true, perAppPowerProfiles: true,
      batteryBrain: true, powerPlanSwitching: true, hibernationCheck: true, autopilot: true,
      weeklyDigest: true, idleCleanupPrompts: true, quarantineAsk: true, procRulesEnabled: true,
      disallowedEnabled: true, keepRunningEnabled: true,
      // Batch 3: everything on except the two that need a person to set
      // them up (parental controls need a child profile; automatic
      // update checks stay opt-in even here — flip it by hand).
      modelIntake: true, agentGuard: true, lolbinWatch: true, scamCheck: true, recallAudit: true,
      hardwareTrust: true, routerScan: true, predictiveHealth: true, gameLauncher: true,
      tempHistory: true, parentalControls: false, desktopWidget: true, repairCentre: true,
      repairBackground: true, updateCheckAuto: false,
    },
  },
};

/* ------------------------------------------------------------------ */
/* Situation profiles — a full toggle preset + power plan + tab rules,  */
/* switched automatically by a trigger the user picks.                 */
/* ------------------------------------------------------------------ */
function defaultProfiles() {
  return [
    { id: 'ai', name: 'AI Session', icon: '\u{1F916}', desc: 'Fooocus / Stable Diffusion is running. Maximum free RAM, tabs asleep except the AI page.', trigger: { type: 'app', exe: 'fooocus.exe', note: 'or start it by hand' }, toggles: { aiTabSleep: true, aiStandbyPurge: true, aiPriorityBoost: true, sleepMode: true, tabAutoSleep: true, standbyReclaimer: 'ai', respGuard: true, gamingBoost: false, telemetryPoll: 5000 }, powerPlan: 'High performance' },
    { id: 'gaming', name: 'Gaming', icon: '\u{1F3AE}', desc: 'A game is fullscreen. Boost Mode on, background apps suspended, notifications silenced.', trigger: { type: 'fullscreen', note: 'any fullscreen game' }, toggles: { gamingBoost: true, perGameProfiles: true, sleepMode: true, respGuard: true, tabAutoSleep: true }, powerPlan: 'High performance' },
    { id: 'work', name: 'Work', icon: '\u{1F4BC}', desc: 'Weekdays 9\u20135. Notifications batched, updaters deferred, Balanced power.', trigger: { type: 'time', days: [1, 2, 3, 4, 5], start: '09:00', end: '17:00' }, toggles: { autopilot: true, weeklyDigest: true, updateChecksWin: false, updateChecksWinget: false, telemetryPoll: 5000 }, powerPlan: 'Balanced' },
    { id: 'battery', name: 'Battery Saver', icon: '\u{1F50B}', desc: 'Unplugged, or battery below 30%. Featherweight + power-saver plan, polling to 30s.', trigger: { type: 'battery', below: 30, unplugged: true }, toggles: { sleepMode: true, tabAutoSleep: true, telemetryPoll: 30000, smartHibernation: true, updateChecksWin: false, updateChecksWinget: false, updateChecksDrivers: false, fanMonitoring: false, energyReport: false }, powerPlan: 'Power saver' },
    { id: 'night', name: 'Night', icon: '\u{1F319}', desc: '23:00\u201307:00. Full scan + cleanup scheduled (idle-only), digest held until morning.', trigger: { type: 'time', days: [0, 1, 2, 3, 4, 5, 6], start: '23:00', end: '07:00' }, toggles: { engineScans: true, idleCleanupPrompts: true, weeklyDigest: false, telemetryPoll: 30000 }, powerPlan: 'Balanced' },
    { id: 'wifi', name: 'Public Wi-Fi', icon: '\u2708\uFE0F', desc: 'Joined an untrusted network. Strictest network posture: firewall check, unknown-device sweep.', trigger: { type: 'wifi', note: 'any network that isn\u2019t your home Wi-Fi' }, toggles: { networkGuardian: true, portsAuditor: true, usbGuardian: true }, powerPlan: 'Balanced' },
  ];
}

/* ------------------------------------------------------------------ */
/* Schedules — plain-English sentences, real computed next-run times.  */
/* ------------------------------------------------------------------ */
function defaultSchedules() {
  return [
    { id: 'sched-engine-full', feature: 'BamShield Engine full scan', label: 'Full scan: every Sunday at 2 AM, only if I\u2019m not using the PC.', freq: 'weekly', day: 0, hour: 2, minute: 0, enabled: true, lastRun: null },
    { id: 'sched-cleanup', feature: 'Disk cleanup reminder', label: 'Disk cleanup reminder: first Friday of the month.', freq: 'monthly', day: 5, week: 1, hour: 9, minute: 0, enabled: true, lastRun: null },
    { id: 'sched-digest', feature: 'Threat Intel Digest', label: 'Threat digest: every Monday morning.', freq: 'weekly', day: 1, hour: 8, minute: 0, enabled: true, lastRun: null },
    { id: 'sched-profile-doctor', feature: 'Browser Profile Doctor', label: 'Browser Profile Doctor: every Monday at 8:30 AM.', freq: 'weekly', day: 1, hour: 8, minute: 30, enabled: true, lastRun: null },
    { id: 'sched-backup', feature: 'Real backup', label: 'Back up Documents, Pictures and Desktop: every day at 2 AM.', freq: 'daily', hour: 2, minute: 0, enabled: false, lastRun: null },
    { id: 'sched-breach', feature: 'Email breach check', label: 'Check my monitored emails for new breaches: every Monday at 9 AM.', freq: 'weekly', day: 1, hour: 9, minute: 0, enabled: false, lastRun: null },
  ];
}

/** Compute the next run time for a schedule (real, from the clock). */
function nextRun(sched, fromDate) {
  const from = fromDate ? new Date(fromDate) : new Date();
  const at = new Date(from);
  at.setSeconds(0, 0);
  at.setHours(sched.hour || 0, sched.minute || 0, 0, 0);
  if (sched.freq === 'daily') {
    if (at <= from) at.setDate(at.getDate() + 1);
    return at;
  }
  if (sched.freq === 'weekly') {
    const target = sched.day == null ? 0 : sched.day;
    let diff = (target - from.getDay() + 7) % 7;
    if (diff === 0 && at <= from) diff = 7;
    at.setDate(at.getDate() + diff);
    return at;
  }
  if (sched.freq === 'monthly') {
    // First (week) occurrence of weekday (day) in the month.
    const y = from.getFullYear(), m = from.getMonth();
    const first = new Date(y, m, 1);
    const offset = ((sched.day - first.getDay()) + 7) % 7;
    const date = 1 + offset + 7 * ((sched.week || 1) - 1);
    const cand = new Date(y, m, date, sched.hour || 0, sched.minute || 0, 0, 0);
    if (cand <= from) {
      const nm = new Date(y, m + 1, 1);
      const off2 = ((sched.day - nm.getDay()) + 7) % 7;
      return new Date(nm.getFullYear(), nm.getMonth(), 1 + off2 + 7 * ((sched.week || 1) - 1), sched.hour || 0, sched.minute || 0, 0, 0);
    }
    return cand;
  }
  return at;
}

/* ------------------------------------------------------------------ */
/* Store path helpers                                                  */
/* ------------------------------------------------------------------ */
function getPath(store, p) {
  if (!p) return undefined;
  const parts = p.split('.');
  let cur = store.data;
  for (const part of parts) {
    if (cur == null) return undefined;
    cur = cur[part];
  }
  return cur;
}
function setPath(store, p, value) {
  const parts = p.split('.');
  let cur = store.data;
  for (let i = 0; i < parts.length - 1; i++) {
    if (cur[parts[i]] == null || typeof cur[parts[i]] !== 'object') cur[parts[i]] = {};
    cur = cur[parts[i]];
  }
  cur[parts[parts.length - 1]] = value;
}

/** Current value of every catalogue toggle (for the UI). */
function catalogueState(store) {
  return CATALOGUE.map((row) => {
    const val = row.path ? getPath(store, row.path) : null;
    return { ...row, value: val };
  });
}

/**
 * I39: the four AI Mode / standby switches as one object, for the
 * caller that starts AI Mode (main.js `aimode:start` must pass this
 * to `aimode.start(...)`) and for the background loop that drives
 * the standby reclaimer's auto mode (`standby.maybeReclaimAuto(...)`).
 * Values come from the store, falling back to the store defaults
 * (all three AI Mode switches on, reclaimer 'ai') when a key is
 * missing from an older save — a missing key must never silently
 * turn a feature off, nor silently turn one on that the user
 * switched off (only an explicit `false` is off).
 */
function aiModeSettings(store) {
  const s = (store && store.data && store.data.settings) || {};
  return {
    aiTabSleep: s.aiTabSleep !== false,
    aiStandbyPurge: s.aiStandbyPurge !== false,
    aiPriorityBoost: s.aiPriorityBoost !== false,
    standbyReclaimer: typeof s.standbyReclaimer === 'string' ? s.standbyReclaimer : 'ai',
  };
}

/** The store defaults for Balanced mode (the recommended set). */
function balancedDefaults() {
  // M37: derived from store.js DEFAULTS, never a hand-written copy.
  // Each catalogue row's path ('settings.sleepMode',
  // 'selfHealRules.clearTempBelow5Pct', 'canaryArmed', ...) is read
  // from the defaults object itself. A row with no default in the
  // store falls back to the old opt-in rule (false for the known
  // opt-ins, true otherwise) so a catalogue row added without a store
  // default still gets a sane value instead of undefined.
  const OPT_IN_OFF = new Set(['cloudReputation', 'breachMail', 'sleepMode', 'smartHibernation', 'tamperProtect', 'canaryAutoKill']);
  const out = {};
  for (const row of CATALOGUE) {
    if (!row.path) continue;
    let cur = DEFAULTS;
    for (const part of row.path.split('.')) {
      if (cur == null) break;
      cur = cur[part];
    }
    out[row.id] = cur === undefined ? !OPT_IN_OFF.has(row.id) : cur;
  }
  return out;
}

/** Diff between current toggle values and a mode's set. */
function modeDiff(store, modeId) {
  const mode = MODES[modeId];
  if (!mode) return { ok: false, error: 'Unknown power mode.' };
  const target = mode.toggles || balancedDefaults();
  const changes = [];
  const ramDelta = store.data.ccRamDelta || {};
  for (const row of CATALOGUE) {
    if (!row.path || row.type === 'info' || row.locked) continue;
    const current = getPath(store, row.path);
    const want = target[row.id];
    if (want === undefined) continue;
    if (current !== want) {
      changes.push({
        id: row.id, name: row.name, group: row.group, from: current, to: want,
        measuredMB: ramDelta[row.id] ? ramDelta[row.id].mb : null,
        measuredAt: ramDelta[row.id] ? ramDelta[row.id].at : null,
      });
    }
  }
  return { ok: true, mode: modeId, label: mode.label, desc: mode.desc, changes };
}

/* ------------------------------------------------------------------ */
/* CPU ledger — measured CPU time per named feature (real cpuUsage).    */
/* ------------------------------------------------------------------ */
const cpuLedger = new Map(); // name -> { cpuMs, wallMs, since }
function meterStart() {
  return { cpu: process.cpuUsage(), at: Date.now() };
}
function meterEnd(name, start) {
  try {
    const end = process.cpuUsage(start.cpu);
    const wallMs = Date.now() - start.at;
    const cpuMs = (end.user + end.system) / 1000;
    const cur = cpuLedger.get(name) || { cpuMs: 0, wallMs: 0, since: Date.now() };
    // Reset the window every hour so the number stays "the last hour".
    if (Date.now() - cur.since > 3600 * 1000) { cur.cpuMs = 0; cur.wallMs = 0; cur.since = Date.now(); }
    cur.cpuMs += cpuMs;
    cur.wallMs += wallMs;
    cpuLedger.set(name, cur);
  } catch (e) { /* measuring must never break the feature */ }
}
function cpuStats() {
  const out = {};
  for (const [name, cur] of cpuLedger) {
    out[name] = {
      cpuPct: cur.wallMs > 0 ? Math.round((cur.cpuMs / cur.wallMs) * 1000) / 10 : null,
      measuredMinutes: Math.round((Date.now() - cur.since) / 60000),
    };
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* Footprint — whole-app RSS + CPU sampled every 10 min, kept 7 days.  */
/* ------------------------------------------------------------------ */
let lastCpuSample = null;
function recordFootprint(store) {
  try {
    const rssMB = Math.round(process.memoryUsage().rss / 1024 / 1024);
    const now = process.cpuUsage();
    let cpuPct = null;
    if (lastCpuSample) {
      const dtMs = Date.now() - lastCpuSample.at;
      const dCpuMs = ((now.user - lastCpuSample.cpu.user) + (now.system - lastCpuSample.cpu.system)) / 1000;
      if (dtMs > 0) cpuPct = Math.round((dCpuMs / dtMs) * 1000) / 10;
    }
    lastCpuSample = { cpu: now, at: Date.now() };
    const hist = store.data.footprintHistory || [];
    hist.push({ ts: new Date().toISOString(), rssMB, cpuPct });
    // 7 days at 10-min samples = 1008 entries max.
    store.data.footprintHistory = hist.slice(-1008);
    store.save();
    return { rssMB, cpuPct };
  } catch (e) { return null; }
}
function footprintNow() {
  const rssMB = Math.round(process.memoryUsage().rss / 1024 / 1024);
  const cpu = process.cpuUsage();
  return { rssMB, cpuUserMs: Math.round(cpu.user / 1000), cpuSystemMs: Math.round(cpu.system / 1000) };
}

/* ------------------------------------------------------------------ */
/* Change log — every settings change, with one-click revert.          */
/* ------------------------------------------------------------------ */
function logChange(store, what, from, to, why, deltaMB) {
  // M37: deltaMB is the MEASURED RAM change for this change (system
  // available-memory delta, recorded by the caller after measuring).
  // It defaults to null — "not measured" — never a made-up number.
  const log = store.data.ccChangeLog || [];
  log.unshift({ ts: new Date().toISOString(), what, from, to, why, deltaMB: deltaMB != null ? deltaMB : null });
  store.data.ccChangeLog = log.slice(0, 100);
  store.save();
  return log[0];
}

/* ------------------------------------------------------------------ */
/* Recommended-for-you badges — from real telemetry, citing the reason.*/
/* ------------------------------------------------------------------ */
function recommended(store, overview) {
  const out = [];
  const totalGB = overview && overview.memTotal ? overview.memTotal / 1024 / 1024 / 1024 : null;
  if (totalGB != null && totalGB <= 12) {
    out.push({ id: 'sleepMode', text: 'Sleep Mode is recommended for you', reason: `Your PC has ${totalGB.toFixed(0)} GB RAM \u2014 background apps are your biggest memory cost.` });
  }
  if (overview && overview.diskTotal && overview.diskFree != null) {
    const freePct = (overview.diskFree / overview.diskTotal) * 100;
    if (freePct < 20) {
      // Disk cleanup is a manual action on the Cleanup page, not a
      // Control Centre switch — there is no cleanup toggle to point
      // this badge at. It used to carry the startupStaging id, so
      // acting on it flipped startup staging instead of cleanup.
      out.push({ id: 'diskCleanup', action: 'cleanup', text: 'Disk cleanup is recommended for you', reason: `Only ${freePct.toFixed(0)}% of your disk is free \u2014 cleanup frees real space.` });
    }
  }
  const staged = (store.data.stagedApps || []).length;
  const startupCount = store.data.baselines && store.data.baselines.startup ? store.data.baselines.startup.length : 0;
  if (startupCount > 10 && staged === 0) {
    out.push({ id: 'startupStaging', text: 'Startup staging is recommended for you', reason: `${startupCount} apps launch at sign-in \u2014 staging them speeds up boot.` });
  }
  if (store.data.aiMode && store.data.aiMode.session) {
    out.push({ id: 'ai', text: 'The AI Session profile is recommended for you', reason: 'You run local AI models \u2014 this profile frees maximum RAM before a session.' });
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* Profile trigger evaluation — pure logic, called from main's loops.   */
/* ------------------------------------------------------------------ */
function timeInRange(now, start, end) {
  const [sh, sm] = start.split(':').map(Number);
  const [eh, em] = end.split(':').map(Number);
  const mins = now.getHours() * 60 + now.getMinutes();
  const s = sh * 60 + sm, e = eh * 60 + em;
  if (s <= e) return mins >= s && mins < e;
  return mins >= s || mins < e; // overnight range, e.g. 23:00–07:00
}
function profileMatches(profile, ctx) {
  const t = profile.trigger || {};
  if (t.type === 'time') {
    if (t.days && !t.days.includes(ctx.now.getDay())) return false;
    return timeInRange(ctx.now, t.start, t.end);
  }
  if (t.type === 'battery') {
    if (!ctx.battery) return false;
    // M37: an unknown battery % is NOT "below threshold" — the old code
    // skipped the below-check when percent was null, so Battery Saver
    // could trigger with no battery reading at all. Unknown means no
    // match. Same for a machine with no battery: a battery trigger
    // cannot match what does not exist.
    if (ctx.battery.hasBattery === false) return false;
    if (t.below != null && ctx.battery.percent == null) return false;
    if (t.unplugged && ctx.battery.isCharging) return false;
    if (t.below != null && ctx.battery.percent != null && ctx.battery.percent > t.below) return false;
    return true;
  }
  if (t.type === 'app') {
    return ctx.foregroundExe && ctx.foregroundExe.toLowerCase() === (t.exe || '').toLowerCase();
  }
  if (t.type === 'fullscreen') {
    return !!ctx.isFullscreenGame;
  }
  if (t.type === 'wifi') {
    return ctx.wifiUntrusted === true;
  }
  return false;
}

/* ------------------------------------------------------------------ */
/* Import validation (M70) — a setup file is user-picked, but its     */
/* contents are still untrusted data: the old import only checked      */
/* that the top-level lists were arrays, so a crafted file could      */
/* plant a keep-running entry that relaunches any program every 20    */
/* seconds, a proc rule with a nonsense priority, or a toggle value   */
/* of the wrong type. Every entry is now checked for shape, allowed  */
/* fields and allowed values; anything that fails is skipped and      */
/* named, never applied. Import is still user-initiated via the file  */
/* dialog — this checks the file, not the user's choice to open it.   */
/* A crafted entry naming a REAL installed program (e.g. an exe that   */
/* already exists on the PC) still passes shape checks, exactly as    */
/* the by-hand add dialogs accept it — shape validation cannot tell   */
/* a program the user wants from one they do not.                     */
/* ------------------------------------------------------------------ */
const EXE_RE = /^[a-z0-9._-]+\.exe$/i;
const PRIORITIES = new Set(['high', 'above', 'normal', 'below']);
const TRIGGER_TYPES = new Set(['app', 'fullscreen', 'time', 'battery', 'wifi']);
const FREQS = new Set(['daily', 'weekly', 'monthly']);
const HHMM_RE = /^([01]\d|2[0-3]):[0-5]\d$/;

function _isPlainObj(v) { return v != null && typeof v === 'object' && !Array.isArray(v); }
function _isIntIn(v, lo, hi) { return Number.isInteger(v) && v >= lo && v <= hi; }

/** Is this toggle value the right shape for its catalogue row? The type must match the row's recommended default (a boolean row never takes a string, a number row never takes a boolean), and a select row only takes one of its listed options. */
function _validToggleValue(row, val) {
  const def = balancedDefaults()[row.id];
  if (def === undefined) return typeof val === 'boolean'; // no known default — only a plain on/off is safe
  if (typeof val !== typeof def) return false;
  if (row.type === 'select' && Array.isArray(row.options)) {
    return row.options.some((o) => o.v === val);
  }
  return true;
}

/** Validate one situation profile. Returns an error string, or null when it is fine. */
function _validProfile(p, seenIds) {
  if (!_isPlainObj(p)) return 'not an object';
  if (typeof p.id !== 'string' || !p.id.trim()) return 'missing id';
  if (seenIds.has(p.id)) return 'duplicate id';
  if (typeof p.name !== 'string' || !p.name.trim()) return 'missing name';
  if (p.toggles != null) {
    if (!_isPlainObj(p.toggles)) return 'toggles is not an object';
    for (const [id, val] of Object.entries(p.toggles)) {
      const row = CATALOGUE.find((r) => r.id === id);
      if (!row || !row.path) return `unknown toggle '${id}'`;
      if (!_validToggleValue(row, val)) return `toggle '${id}' has the wrong type`;
    }
  }
  if (p.trigger != null) {
    if (!_isPlainObj(p.trigger) || !TRIGGER_TYPES.has(p.trigger.type)) return 'bad trigger type';
    if (p.trigger.type === 'app' && !EXE_RE.test(p.trigger.exe || '')) return 'app trigger needs an exe name';
    if (p.trigger.type === 'time') {
      if (!Array.isArray(p.trigger.days) || !p.trigger.days.every((d) => _isIntIn(d, 0, 6))) return 'time trigger needs days 0-6';
      if (!HHMM_RE.test(p.trigger.start || '') || !HHMM_RE.test(p.trigger.end || '')) return 'time trigger needs HH:MM start/end';
    }
    if (p.trigger.type === 'battery' && p.trigger.below != null && !_isIntIn(p.trigger.below, 0, 100)) return 'battery trigger below must be 0-100';
  }
  if (p.powerPlan != null && (typeof p.powerPlan !== 'string' || !p.powerPlan.trim())) return 'bad powerPlan';
  return null;
}

/** Validate one schedule. Returns an error string, or null when it is fine. */
function _validSchedule(s) {
  if (!_isPlainObj(s)) return 'not an object';
  if (typeof s.id !== 'string' || !s.id.trim()) return 'missing id';
  if (typeof s.feature !== 'string' || !s.feature.trim()) return 'missing feature';
  if (typeof s.label !== 'string' || !s.label.trim()) return 'missing label';
  if (!FREQS.has(s.freq)) return 'bad freq';
  if ((s.freq === 'weekly' || s.freq === 'monthly') && !_isIntIn(s.day, 0, 6)) return 'bad day';
  if (s.freq === 'monthly' && !_isIntIn(s.week, 1, 5)) return 'bad week';
  if (!_isIntIn(s.hour, 0, 23) || !_isIntIn(s.minute, 0, 59)) return 'bad hour/minute';
  if (typeof s.enabled !== 'boolean') return 'enabled must be true/false';
  if (s.lastRun != null && (typeof s.lastRun !== 'string' || Number.isNaN(Date.parse(s.lastRun)))) return 'bad lastRun';
  return null;
}

/**
 * Validate a parsed setup file (the shape cc:export writes). Returns
 * { valid, skipped } — valid holds only the entries that passed, each
 * already cleaned to the fields BamBoost uses; skipped names every
 * entry that was dropped and why. Nothing invalid is ever applied.
 */
function validateImport(data) {
  const skipped = [];
  const valid = {
    toggles: {}, profiles: null, profileOrder: null, schedules: null,
    procRules: null, disallowed: null, keepRunning: null,
    homeSsid: undefined, powerMode: undefined,
  };
  if (!_isPlainObj(data)) return { valid, skipped: ['whole file (not an object)'] };
  if (data.toggles != null) {
    if (!_isPlainObj(data.toggles)) skipped.push('toggles (not an object)');
    else for (const [id, val] of Object.entries(data.toggles)) {
      const row = CATALOGUE.find((r) => r.id === id);
      if (!row || !row.path || row.locked) { skipped.push(`toggle '${id}' (unknown or locked)`); continue; }
      if (!_validToggleValue(row, val)) { skipped.push(`toggle '${id}' (wrong type for this setting)`); continue; }
      valid.toggles[id] = val;
    }
  }
  if (data.profiles != null) {
    if (!Array.isArray(data.profiles)) skipped.push('profiles (not a list)');
    else {
      const seen = new Set();
      const good = [];
      for (const p of data.profiles) {
        const why = _validProfile(p, seen);
        if (why) { skipped.push(`profile '${(p && p.id) || '?'}' (${why})`); continue; }
        seen.add(p.id);
        good.push(p);
      }
      valid.profiles = good;
    }
  }
  if (data.schedules != null) {
    if (!Array.isArray(data.schedules)) skipped.push('schedules (not a list)');
    else {
      const good = [];
      for (const s of data.schedules) {
        const why = _validSchedule(s);
        if (why) { skipped.push(`schedule '${(s && s.id) || '?'}' (${why})`); continue; }
        good.push(s);
      }
      valid.schedules = good;
    }
  }
  if (data.procRules != null) {
    if (!Array.isArray(data.procRules)) skipped.push('procRules (not a list)');
    else {
      const good = [];
      for (const r of data.procRules) {
        if (!_isPlainObj(r) || !EXE_RE.test(r.exe || '')) { skipped.push(`proc rule '${(r && r.exe) || '?'}' (bad exe name)`); continue; }
        if (!PRIORITIES.has((r.priority || '').toLowerCase())) { skipped.push(`proc rule '${r.exe}' (bad priority)`); continue; }
        good.push({ exe: r.exe.toLowerCase(), priority: r.priority.toLowerCase() });
      }
      valid.procRules = good;
    }
  }
  if (data.disallowed != null) {
    if (!Array.isArray(data.disallowed)) skipped.push('disallowed (not a list)');
    else {
      const good = [];
      for (const e of data.disallowed) {
        if (typeof e !== 'string' || !EXE_RE.test(e.trim())) { skipped.push(`disallowed entry '${String(e)}' (bad exe name)`); continue; }
        good.push(e.trim().toLowerCase());
      }
      valid.disallowed = good;
    }
  }
  if (data.keepRunning != null) {
    if (!Array.isArray(data.keepRunning)) skipped.push('keepRunning (not a list)');
    else {
      const good = [];
      for (const r of data.keepRunning) {
        // Same bar as the by-hand add dialog: a real exe name and a
        // launch path that exists on this PC right now.
        if (!_isPlainObj(r) || !EXE_RE.test(r.exe || '')) { skipped.push(`keep-running entry '${(r && r.exe) || '?'}' (bad exe name)`); continue; }
        if (typeof r.path !== 'string' || !r.path.trim() || !fs.existsSync(r.path)) { skipped.push(`keep-running entry '${r.exe}' (launch path does not exist)`); continue; }
        good.push({ exe: r.exe.toLowerCase(), path: r.path });
      }
      valid.keepRunning = good;
    }
  }
  if (data.profileOrder != null) {
    if (!Array.isArray(data.profileOrder)) skipped.push('profileOrder (not a list)');
    else {
      const ids = new Set((valid.profiles || []).map((p) => p.id));
      const kept = data.profileOrder.filter((id) => typeof id === 'string' && ids.has(id));
      if (kept.length !== data.profileOrder.length) skipped.push('profileOrder (unknown ids dropped)');
      valid.profileOrder = kept;
    }
  }
  if (data.homeSsid !== undefined) {
    if (typeof data.homeSsid !== 'string') skipped.push('homeSsid (not text)');
    else valid.homeSsid = data.homeSsid.trim() || null;
  }
  if (data.powerMode !== undefined) valid.powerMode = data.powerMode; // main.js still checks it against MODES
  return { valid, skipped };
}

module.exports = {
  CATALOGUE, GROUPS, MODES, defaultProfiles, defaultSchedules, nextRun,
  getPath, setPath, catalogueState, aiModeSettings, balancedDefaults, modeDiff,
  meterStart, meterEnd, cpuStats, recordFootprint, footprintNow,
  logChange, recommended, profileMatches, validateImport,
};
