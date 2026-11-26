# BamBoost — a real Windows app

**Know What's Happening. Improve It. Protect It.**

BamBoost is a personal PC command center for Windows 10/11. It shows you
what your PC is really doing, explains it in plain English, and helps you
fix what's actually wrong — with real numbers from your own computer.

## The honesty rules (these are the product)

- **No fake data.** Every number comes from real system telemetry. If a
  metric can't be read, BamBoost says "Not available" and explains why.
- **No scareware.** A clean scan says clean. Nothing is exaggerated to
  sell you something.
- **No fake optimizations.** No registry-cleaner gimmicks, no "one-click
  magic booster". Every recommendation explains What / Why / Impact / Risk
  / Expected Result.
- **Nothing happens without you.** Nothing is deleted, disabled, killed
  or changed without showing it first and getting your confirmation —
  except actions under self-heal rules you approved in advance, which are
  always logged with before/after measurements.
- **Protected Windows processes are never touched.** System, Registry,
  smss, csrss, wininit, winlogon, services, lsass, svchost, dwm, explorer
  and friends can never be ended or suspended from BamBoost.
- **No phoning home.** No analytics, no trackers, no account needed. All
  data lives in one local file on your PC.

## Run it (on your Windows PC)

You need [Node.js](https://nodejs.org/) 20 or newer installed.

```bat
cd bamboost-app
npm install
npm start
```

That runs BamBoost directly. To build a standalone `.exe` you can
double-click (no Node needed afterwards):

```bat
npm run dist
```

The finished file lands in `dist\` — `BamBoost-Setup-1.2.2.exe`.
Double-click it, and if Windows SmartScreen warns (the app is
unsigned), click “More info” → “Run anyway”. That's it — BamBoost
installs itself for this user (no admin needed) and from then on
updates itself in one click from Settings → BamBoost updates.

> **Lightweight by design:** BamBoost polls telemetry every 2 seconds
> while the window is visible, and drops to every 30 seconds when
> minimized or closed to the tray. Closing the window sends it to the
> tray — it keeps watching quietly. On an 8 GB laptop it stays tiny.

## What it does

### Dashboard
Live CPU %, RAM used/total, disk free, network up/down, uptime, plus a
**PC Score** (0–100) computed from real metrics — CPU load, memory
pressure, disk free space, temperature, uptime, startup item count — with
the formula shown in the app. **PC Mood** (Flying / Happy / Healthy /
Needs Restart / Under Pressure / Overheating / Protected / Idle) is
derived from the same real telemetry. Autopilot status and the weekly
digest live here too.

### BamCoach
A rules engine on real data — a process using >1 GB RAM, uptime over 7
days, disk under 10% free, many startup items, sustained high CPU,
battery health under 70%, CPU temp 85 °C+. Each recommendation shows
What / Why / Impact / Risk / Expected result, with a working action
button where one exists. Never nags, never exaggerates.

**Self-healing performance** lives here too: a watcher samples your PC
every 5 minutes and looks for a memory leak pattern (steady growth over
hours), disk space trending to zero, or a process stuck at high CPU. It
only **acts** under rules you approve in advance (restart a leaking
browser, clear temp files below 5% disk free, restart a stuck process) —
all off by default. Everything else is a recommendation. Every action is
logged with measured before/after.

### Performance / Process Explorer
Real process list (name, PID, CPU, memory, parent, path). Click any
process for **"Why is this running?"** — what it is (built-in dictionary
for svchost, explorer, dwm, csrss, winlogon, SearchIndexer, etc.), why it
runs, a safe-to-close verdict, and the estimated benefit. Real **End
process** with the hard protection list enforced.

**Startup Manager** — real startup entries from the Run registry keys and
the Startup folder. Enable/disable for real, with a recorded backup so it
can be undone. **Startup time in real seconds** from the Windows event
log (Diagnostics-Performance, Event 100) with a trend over boots.
Per-app seconds are *not* shown — they can't be measured honestly.

**Startup staging** — delay non-essential startup apps 30–60 s after
sign-in so boot feels instant. BamBoost disables their normal entry and
launches them itself after the delay (only while BamBoost runs at
startup). Boot improvement is measured from the real event log.

**Honest disk cleanup** — scans %TEMP%, Recycle Bin, browser caches,
Windows Update leftovers and Delivery Optimization files. Real sizes are
listed first; you tick what to remove, confirm, and BamBoost deletes
only those, then shows the bytes actually freed.

**Big-file & duplicate finder** — pick a folder; lists files over 100 MB
(largest first) and finds duplicates by size first, then hashing only
same-size candidates. Deletion only with confirmation.

**Tab Intelligence** — browser renderer processes grouped by browser
with real RAM/CPU per process. Tab *names* come only from the Chrome
DevTools Protocol, which needs the browser running with
`--remote-debugging-port` — BamBoost offers to relaunch the browser with
it, explaining exactly why, and only with your confirmation. One-click
**sleep tab** suspends the renderer (the tab stays open, wakes any
time). Auto-sleep rules (e.g. sleep tabs untouched for 30 min) are
off by default and logged. BamBoost never guesses which tab is which.

### Security
**BamShield status** — Windows Defender status (PowerShell
`Get-MpComputerStatus`), firewall status, and **ThreatDNA** checks that
are real: processes whose exe path is not the genuine Windows location
(e.g. `svchost.exe` outside `C:\Windows\System32`), heavy processes in
temp/download folders. Clean means clean.

**BamShield real-time protection** — watches the Downloads folder. When
a new .exe/.msi/.bat lands, BamBoost checks its Authenticode signature
and whether its name mimics a system process. Flagged files can be
**quarantined** (moved to a quarantine folder, never deleted) and
restored with one click.

**Ransomware folder guard** — two honest layers. Windows **Controlled
Folder Access** status is shown, and BamBoost can enable it (with your
confirmation) — that's the real OS protection. Plus BamBoost's own burst
monitor on Documents/Pictures/Desktop, which alerts on mass-write
bursts and says plainly that it can't tell which process did it from
file events alone.

**Behavioral shield** — scores bursts like ransomware (50+ changes in
10 s, 20+ renames, or 10+ files gaining the same new extension) and
identifies the suspect by measuring per-process disk writes
(`Win32_Process` write counters, 2-second window) — presented as
evidence with the numbers, never as certainty. One-click kill. Rollback
restores touched files from **Windows shadow copies** if they exist; if
System Protection is off, BamBoost says so and offers to enable it.
Files changed before any snapshot existed can't be restored — the UI
states this plainly.

**Canary files** — opt-in tripwires: small clearly-named files
(`BamBoost-Canary-DO-NOT-DELETE.txt`) planted in Documents, Pictures
and Desktop. The file itself says it's a tripwire. The instant anything
touches one, that is ransomware by definition. Auto-kill of the suspect
is a separate toggle, off by default.

**Password & breach check** (opt-in) — Have I Been Pwned k-anonymity:
the SHA-1 hash is computed on your PC and only its **first 5
characters** are sent. Your password never leaves the PC and nothing is
stored. Stored browser passwords are never touched. Email breach checks
aren't done here — HIBP's email API needs a paid key and the account
name; check your email at haveibeenpwned.com directly.

**Browser guardian** — audits Chrome/Edge/Firefox extensions from their
real manifests: what each one can see, and matches against a built-in
known-bad list (labelled as list matches). One-click disable for flagged
Chromium extensions (reversible folder rename). Browsers don't expose a
blocked-tracker count to other apps, so BamBoost says so and shows
permissions instead.

### Time Machine
A local timeline of what changed and when: app installs/removals
(diffed each launch), startup changes, driver changes (diffed graphics
controllers), daily performance snapshots, and every action BamBoost
takes. Filter 1 / 7 / 30 / 90 days / All Time. **One-click undo** on
every event where a safe reversal exists (re-enable a disabled startup
item, restore a quarantined file, flip Controlled Folder Access back,
open Device Manager for a driver rollback). Where no safe reversal
exists — deleted files, uninstalled apps — it says so honestly instead
of faking one.

### Gaming / Boost Mode
Suspends or deprioritises non-essential background apps (never
protected processes, never your game/browser/launcher) and restores
everything when you stop — or when BamBoost closes. Shows what was
paused and CPU/RAM before/after from real telemetry.

**Per-game intelligence** — detects the game in the foreground (known
game list + real Steam/Epic library scan) and applies a per-game boost
profile. Keeps a per-game record: boost used, CPU/RAM before and after.
**FPS is not measured** — BamBoost does not hook the game. The optional
overlay shows live CPU / RAM / ping while you play.

### Health
CPU/GPU temps (or "Not available" with the reason), battery health
(designed vs current capacity), disk health/SMART where available, RAM,
uptime/reliability.

**Battery Brain** — battery health %, charge-cycle count, charging-habit
guidance (e.g. sitting at 100% while plugged in wears the battery), and
power-plan switching via real Windows `powercfg` plans — only when you
pick one.

**Update everything in one place** — drivers (`Win32_PnPSignedDriver`),
pending Windows updates (Microsoft.Update.Session COM API) and winget
app updates (`winget upgrade`) in one list. One button per item, nothing
installed without your explicit confirmation.

**Backup guardian** — checks whether Documents/Pictures/Desktop are
actually backed up: is the folder inside OneDrive, is OneDrive running,
is File History on? Never claims a backup exists without evidence.

### Network
Real up/down throughput, ping, DNS latency, adapter info.

**Network guardian** — who's on your Wi-Fi: ARP table + ping sweep of
your subnet, router status, and your connection's real security
(WPA2/WPA3). Unknown devices are labelled **unknown device** — never
"malicious" without evidence. Devices you label "mine" are remembered.

### Programs
Real installed-programs list (registry Uninstall keys) with publisher,
install date, size, and a profile per program (resource history, startup
impact).

**Honest Windows debloat** — preinstalled Store apps with a plain-English
explanation of what each one does, whether it's safe to remove, and what
breaks if you do. Removal is one app at a time, with confirmation, via
the real uninstall path. Windows components are never offered. Apps
BamBoost doesn't know are labelled unknown and not offered.

**App usage insights** — last-launched time and launch frequency from
Windows UserAssist and Prefetch (source labelled on every number).
"You haven't opened this in 90 days" only appears when a real last-run
time exists. No data means "usage unknown".

### Family Shield
A view for every PC you look after: this PC (live data) plus other PCs
as manual profiles — starting with Grandma's PC. A linked PC shows as
**not connected** with its last-known status and timestamp until it is
actually connected. BamBoost never fakes a remote PC's live data. Status
is in plain English a non-technical person can understand.

### Rescue Mode
One-click diagnostics that read the real Windows crash/error logs
(Event Viewer Application/System errors, Reliability Monitor records),
explain the top problems in plain English, and offer safe fixes
(restart, System File Checker). If a problem can't be diagnosed, it says
"I don't know what's causing this yet" instead of guessing.

### Repair Centre
Device & driver diagnostics: every problem device Windows reports
(Bluetooth, USB, audio, network, display) with a plain-English
explanation of its error code and the evidence behind it. Guided
fixes — uninstall + rescan, driver rollback, reinstall from the
driver store, service restart, Bluetooth re-pair, USB hub reset —
each snapshot-first (Driver Time Capsule + Time Machine entry) and
one-click undoable. See the Batch 3 section for the full spec.

### AI Threat Shield
The third pillar: protection from threats that use AI, and from the
AI tools on your own PC. Model Intake Scanner (every model scanned
before it loads), Agent Guard (Allow/Ask/Deny for local AI agents),
Scam & Deepfake Check (text/link only — likelihood + signs, never a
fake/real verdict), plus the behavioural intent scoring (LOLBins +
shadow-copy tripwire) on the Security page, the Recall audit on the
Privacy page, the hardware trust check on Security, and the
predictive health timeline on Health. See the Batch 3 section for
the full spec and honest limits.

### Privacy dashboard
Which apps can access your mic/camera/location (Windows privacy
settings, read from the same store Windows Settings reads) — turn access
off from here. Plus installed apps matched against a small built-in list
of apps documented as collecting heavy telemetry, labelled as
known-list matches, never guesses.

### Impact
Persisted counters from real actions only: RAM freed, startup items
disabled, processes closed, threats flagged, problems diagnosed — with
Week / Month / Year / Lifetime views. **Proof on everything**: every fix
shows measured before/after (boot seconds, GB freed, RAM recovered)
with dates. No claimed benefit without a measurement behind it.

### Discoveries
Unlocks when you meaningfully use a feature (first "Why is this
running?", first startup item disabled, first Time Machine browse).
Rewards are cosmetic/advanced views only — protection and performance
are never locked.

### Autopilot (Settings + Dashboard)
One master toggle, **off by default**. When on: quiet running, idle-only
cleanup prompts, automatic threat-quarantine prompts (still asks before
quarantining), and a weekly digest instead of constant notices.

### Idle-only scans (Settings + Security)
Scheduled scans run only when the machine is idle (5+ min without
input), nothing fullscreen is in front, and not on battery. The rule is
stated in the UI.

### First-run Health Report
On first launch, BamBoost runs a full diagnostic pass and shows a
one-page report: the real PC Score, what's actually wrong, what BamBoost
did, and what it left alone and why.

### Account
**Sign-in is required to open BamBoost** (batch 5). Create an account
with your full name, date of birth, email and password; the password
is hashed with scrypt on this PC and never stored in plain text. A
recovery key is shown once at sign-up — it is the only way back in if
you forget your password, because reset-by-email is coming only once
the server is live. Google/GitHub sign-in says "coming soon" and does
nothing until the OAuth apps exist. **Core protection is free forever
and never locked. Pro is for automation/deep features. Family covers
multiple PCs.** No payments are implemented — this is the honest plan,
not a paywall. Accounts live on this PC by default; paste a server URL
in Settings → Account to verify sign-in against the BamBoost server
instead.

### Account
**Sign-in is required to open BamBoost** (batch 5). Create an account
with your full name, date of birth, email and password; the password
is hashed with scrypt on this PC and never stored in plain text. A
recovery key is shown once at sign-up — it is the only way back in if
you forget your password, because reset-by-email is coming only once
the server is live. Google/GitHub sign-in says "coming soon" and does
nothing until the OAuth apps exist. **Core protection is free forever
and never locked. Pro is for automation/deep features. Family covers
multiple PCs.** No payments are implemented — this is the honest plan,
not a paywall. Accounts live on this PC by default; paste a server URL
in Settings → Account to verify sign-in against the BamBoost server
instead.

## Control Centre — every feature, one place (Settings, 2026-11-24)

The Settings page is now the **BamBoost Control Centre**: one place where
every feature in the app can be turned on or off, with honest costs.

- **Every toggle, with a one-line explanation** — Protection,
  Performance, Privacy, Power & Battery, Notifications, Advanced process
  rules. Each row shows what it does, what turning it off costs you, and
  an "Explain this setting" expander (what it does / what off means / who
  should turn it off, one line each).
- **Live costs, honestly measured** — CPU cost per feature from real
  `process.cpuUsage` deltas ("uses 0.3% CPU on this PC (measured over the
  last hour)"). RAM shown as a **measured delta when a toggle flips**
  ("BamBoost RAM: 142 MB → 118 MB, freed 24 MB, measured just now"); if
  no measurement exists yet the chip says **"not measured yet — flip it
  and I'll measure"** — never an invented number. Battery shown only
  where measurable (disk wakes/hour, polling frequency) — never a fake
  "saves 30% battery" claim.
- **Footprint meter at the top** — "BamBoost is using X MB RAM · Y% CPU
  right now" + sparkline + "Your last 3 changes freed Z MB" + a 7-day
  footprint history graph from recorded daily data (samples every
  10 minutes).
- **Power modes** — Featherweight (core protection only) / Balanced
  (default) / Full Power (everything on) / Custom (any manual edit
  becomes Custom). Switching modes shows a **preview card** of exactly
  what will change and needs confirmation before anything changes.
- **Profiles per situation** — AI Session, Gaming, Work, Battery Saver,
  Night, Public Wi-Fi. Each is a full toggle preset + power plan + tab
  rules, auto-switched by a trigger you pick (foreground app, power
  state, time of day, Wi-Fi network), with drag-to-set priority for
  conflicts and a "Try it now" button. Applying a profile snapshots your
  current toggles; when the trigger ends, BamBoost restores them.
- **Per-feature schedules in plain English** — "Full scan: every Sunday
  at 2 AM, only if I'm not using the PC". Each shows its real next run
  time (computed) and a Run now button. All schedules respect the
  idle/fullscreen/battery gate and say so.
- **Settings search (Ctrl+K)** — searches every setting by name, synonym
  and plain description. Ctrl+K anywhere jumps to Settings and focuses
  the search box.
- **"Try it for a day"** — temporary toggles with auto-restore after
  24 hours and a "Did that feel better?" prompt.
- **"What changed and why" log** — in Time Machine: what changed, when,
  why (you / profile switch / Autopilot / mode change), with one-click
  revert. Mode changes and profile switches are logged as one entry each.
- **Import/export profiles as JSON** — send a setup to another PC
  (Grandma's). Import only applies settings BamBoost knows; unknown or
  locked ones are skipped and reported.
- **Per-section "reset to recommended"** — Featherweight/Balanced/Full
  Power presets are the recommended baselines.
- **"Recommended for you" badges citing real telemetry** — e.g. "Your PC
  has 8 GB RAM — Sleep Mode is recommended for you."
- **Accessibility** — large text, high contrast, reduce motion (also
  respects `prefers-reduced-motion`), full keyboard navigation (every
  toggle is a labelled checkbox), screen-reader labels on every control.
- **Core protection can never be turned off** — the one lock in the
  catalogue says so and stays on, with the reason.

## The 8 missing features + 2 easy wins (2026-11-24)

### 1. Opt-in cloud reputation for BamShield Engine (Security)
The existing configurable feed URL is now wired to a real hash-verdict
lookup: **hash only, nothing uploaded, opt-in, off by default**. Per-file
verdicts: known-bad / known-good / unknown. **Until Brody picks a feed,
the UI honestly says "no reputation feed configured yet"** — no feed is
invented and no verdict is faked. Providers: **MalwareBazaar**
(free API key from abuse.ch) and **VirusTotal** (free-tier key), plus a
generic JSON feed URL option. See "Needs a feed/key from Brody" below.

### 2. Real backup — the 4th ransomware layer (Health)
Scheduled backup of Documents / Pictures / Desktop to an external drive
of your choice (robocopy-based on Windows; plain copy on other systems).
**Verified restores**: every run ends by restoring one backed-up file and
comparing its hash — a backup that can't restore is reported as failed,
not trusted. "Last good backup" date is shown. This turns Backup Guardian
from a checker into a protector.

### 3. Sleep Mode for background apps (Performance)
A persistent sleep list: pick any background app, BamBoost suspends it
until you open it again (or press Wake). Shows RAM freed per app. Reuses
Gaming Boost's suspend machinery, but permanent and per-app, not
session-only. Browsers, games and protected system processes can never
be slept. On Windows, sleeping uses `NtSuspendProcess` via PowerShell —
verified safe on the same call Boost Mode uses.

### 4. ProBalance-style responsiveness guard (Performance)
An always-on watcher sampling every 1–2 s: the instant a background
process hogs the CPU (60%+ for two samples) its priority drops to Below
Normal, and is restored when it calms below 20%. **On by default**,
logged in Time Machine, one toggle in the Control Centre. Only background
apps — never the foreground app, your game, browser or a protected
process.

### 5. Ransomware auto-remediation copies (Security)
BamBoost keeps its own backup copies of files in protected folders
(Documents / Pictures / Desktop) so rollback works even with no shadow
copy — which is exactly when ransomware deletes shadow copies first.
Copy-on-first-change, once per file per day, rolling disk cap (default
2 GB, user-set). **Honest limit, stated in the UI**: the copy is the
version BamBoost saw when it first noticed the change, so the very first
change to a file may already be in the copy — the vault protects against
the second change onwards. A true pre-change copy needs a filesystem
filter driver, which BamBoost does not have. Files over 50 MB are not
copied.

### 6. Safe Banking Mode (Security)
One click opens your bank in a hardened browser session: a throwaway
profile, incognito, extensions off. Ending the session kills it and
deletes the profile. **Honest limit, stated in the UI**: this is a
hardened session, **not** a virtual desktop — a full isolated banking
desktop needs a verified Windows mechanism BamBoost doesn't have yet.

### 7. Email breach monitoring (Privacy)
Opt-in email breach check + alerts when a monitored address appears in a
new breach, with "change this password now" guidance. Uses the Have I
Been Pwned breached-account API (k-anonymity — the address is never sent
in full). **The email API needs a paid HIBP key — until one is provided
the UI says "needs API key" and never invents results.** See "Needs a
feed/key from Brody" below. Password breach checks (the free k-anonymity
endpoint) already work on the Security page.

### 8. Booster Prime-style game settings optimiser (Gaming)
Pick a game + target FPS slider; BamBoost writes better graphics settings
into the game's own config file, shows exactly what changed, and reverts
in one click via a Time Machine record. Starts with a config-file map for
**10 titles**: Fortnite, Minecraft (Java), CS2, Valorant, Apex Legends,
GTA V, Elden Ring, Cyberpunk 2077, Rocket League, League of Legends.
**Config files only — no game hooking.** Only installed games are
offered, and the config path is shown before anything is written.

### Easy win (a). File shredder (Performance)
Secure multi-pass overwrite delete (3 passes, random bytes) for sensitive
files — from Cleanup and from the quarantine vault. Always confirms
first, shows bytes shredded. **Honest limit, stated in the UI**: on SSDs,
wear-levelling makes recovery far harder, not mathematically impossible.

### Easy win (b). Tamper Protection for BamBoost itself (Settings)
Watches BamBoost's own settings and restores them from a last-known-good
backup if something changes them outside the app (checked every 30 s,
with a Time Machine event when it repairs). **Honest limit, stated in
the UI**: full self-defence (a Windows Protected Process) needs a signed
ELAM driver BamBoost doesn't have. What it does is notice tampering fast
and undo it — that's what's built here. Not yet verified on Windows.

## Needs a feed/key from Brody

Two features are fully built but **cannot do anything real until Brody
picks/provides a credential**. Both say so in the UI and never fake a
result.

1. **Cloud reputation (#1)** — pick one:
   - **MalwareBazaar (abuse.ch)** — free API key, sign up at
     abuse.ch; hash lookup only, nothing uploaded.
   - **VirusTotal** — free-tier API key (4 lookups/min, 500/day);
     hash lookup only.
   - **Generic JSON feed** — any URL returning `{ "hashes": [...] }`
     for a list of known-bad SHA-256s; no key needed if the feed is
     public.
   Brody's pick: which provider + the key (pasted in the app, stored
   locally, never sent anywhere else).
2. **Email breach monitoring (#7)** — a **paid Have I Been Pwned API
   key** (from haveibeenpwned.com/API/Key). The free HIBP endpoints
   don't cover email-breach lookups. Until the key arrives the card
   says "needs API key" and checks nothing.

## The 25 ideas (P0 → P1 → P2)

**P0 — the five that matter most**
- **Crash Translator** (Rescue Mode) — blue screens and app crashes from
  the real event log, translated into plain English with the most likely
  cause and one fix to try first. 20 known stop codes; unknown crashes
  get an honest "I don't know" instead of a guessed diagnosis.
- **SSD Health Forecaster** (Health) — real SMART wear + power-on hours,
  projected remaining life labelled as an estimate. If wear isn't
  readable, it says so.
- **Driver Time Capsule** (Updates) — snapshots the working driver store
  (`pnputil /export-driver`) before any update; one-click restore of the
  last working set. A restore may need a restart — the UI says so.
- **RAM Upgrade Advisor** (Health) — measures real memory pressure over
  a week (hard faults/sec — the honest metric) and tells you whether
  more RAM would actually help. Sometimes the honest answer is "don't
  spend the money."
- **Download Reputation Check** (Security) — SHA-256 of every download,
  checked locally against a known-bad list (EICAR-verifiable). Unknown
  means unknown, not safe. Verdicts are shared with BamShield's
  Downloads watcher.

**P1**
- **Game Library Doctor** (Gaming) — Steam/Epic scan, missing VC++ /
  DirectX check, hands you to Steam's own verify button where only the
  launcher can fix it.
- **Mic / Camera Guard** (Privacy) — live indicator + full access log
  from Windows' per-app last-used records, one-click block. Windows
  doesn't log every access, and the UI says so.
- **Wi-Fi Optimizer** (Network) — nearby-network scan (`netsh wlan`),
  least-congested channel recommendation, 5 GHz vs 2.4 GHz advice, and
  the exact router steps (BamBoost can't change the channel itself).
- **Duplicate Photo Finder** (Performance) — perceptual hashing (average
  hash, Hamming distance ≤ 5) on Pictures, side-by-side groups, you
  pick what to delete. Never auto-deletes.
- **File Recovery Helper** (Health) — Recycle Bin contents with original
  paths and deletion times (parsed from the real `$I` metadata files),
  one-click restore. Permanently deleted files are honestly gone.
- **Exportable Health Report** (Health) — one-page PDF from live
  telemetry (Chromium printToPDF), dated, shareable.
- **Health Score History** (Impact) — daily PC Score recorded once a
  day, graphed with Time Machine events overlaid. The graph fills in
  from today.

**P2**
- **Clipboard Guardian** (Security, opt-in) — watches for swapped crypto
  wallet addresses; Windows doesn't say *which* app read the clipboard,
  so BamBoost never names a thief — it warns and logs.
- **Smart Hibernation** (Settings) — learns your usual "stopped for the
  night" time, hibernates instead of sleeping on long idle. Checks free
  space first (hibernation needs ~RAM-sized free space).
- **Fan Curve Tuner** (Health) — probes for real fan control (WMI +
  vendor tools). Most laptops lock it away; if yours does, there is no
  fake slider — temperatures are monitored with a danger warning at
  90 °C.
- **Old Installer Cleaner** (Performance) — forgotten .exe/.msi in
  Downloads/Desktop with real sizes and ages.
- **Context Menu Cleaner** (Programs) — every right-click handler with
  its owner, disable with a recorded backup, restore any time. Windows'
  own handlers are never offered.
- **Browser Profile Doctor** (Security) — profile sizes, biggest cache
  folders, repair ladder (clear cache → clear cookies → full reset with
  a backup first). Browser must be closed for a file-level clear.
- **Energy Report** (Health) — per-app battery drain from Windows'
  battery report (last 3 days of battery-powered use; plugged-in use
  isn't counted because Windows doesn't track it).
- **Per-App Power Profiles** (Settings) — a power plan per app, switched
  when the app is in front, restored when it leaves.
- **Update Staging with Rollback Point** (Health) — restore point +
  driver capsule before any update; one-click rollback. A restore point
  restores system files and drivers, not documents.
- **Focus Mode** (Settings) — Focus Assist + quiet apps for a set time,
  then everything back automatically.
- **Threat Intel Digest** (Security) — weekly plain-English summary from
  BamBoost's own detections on this machine + dated, sourced public
  intel. "Nothing new this week" is a valid digest.
- **Port & Firewall Auditor** (Network) — every listening port with its
  owning program, labelled against known services, with firewall state.
- **USB Device Guardian** (Security) — new USB devices reported with
  their real hardware ID; block new USB storage (admin, reversible).
  Honest limit: it can't stop a BadUSB device pretending to be a
  keyboard — no software on Windows can, reliably.

## AI Mode — built for Brody's actual use (Dashboard + Performance)

Brody mainly runs local AI models (Fooocus / Stable Diffusion — GTX
1650, 4 GB VRAM, 8 GB RAM) or one browser with many tabs. Gaming boosts
stay for other people; this is for him.

- **AI Mode** — one click before a session: frees standby memory, sleeps
  browser tabs except the AI web UI (Fooocus on localhost:7865 — found
  by its real localhost connection in the TCP table, never guessed),
  lowers background updaters/indexing priority, sets the AI backend
  process to High priority. Shows real RAM/VRAM freed and temps during
  the session. One click ends it — everything restores.
- **VRAM monitor** (Health) — real GPU memory via `nvidia-smi`:
  total/used/free, per-process VRAM, temperature, warning at 90% used.
  Non-NVIDIA or missing nvidia-smi → "Not available" with the reason.
- **Model library manager** (Performance) — finds .safetensors / .ckpt /
  .pt / .bin / .gguf files with real sizes, paths, last-used dates and
  hash duplicates; **move to another drive** (C: → D:) copies, verifies
  byte-for-byte, then deletes the original — and shows the exact steps
  to point Fooocus at the new location.
- **Standby memory reclaimer** (Performance + AI Mode) — the real
  standby-list purge (`NtSetSystemInformation`, the RAMMap/ISLC call),
  with measured before/after RAM. Only on your action or inside AI
  Mode — never silent.
- **Memory pressure dashboard** (Performance) — live hard faults/sec,
  compressed memory, pagefile use, standby vs free RAM, tied into the
  RAM Upgrade Advisor's verdict.
- **Browser memory governor** (Performance) — presets: **AI session**
  (sleep all except the AI UI), **Focus** (keep the busiest renderer
  awake — a labelled best-effort heuristic, not a guarantee),
  **Maximum free** (sleep every renderer at ~0% CPU). Real RAM freed
  per action.
- **Storage help, deeper** (Performance) — hiberfil.sys / pagefile size
  advisor (disable hibernation to free hiberfil.sys, tradeoff
  explained), OneDrive "Free up space" (makes cloud files cloud-only
  to free C:), and a **storage forecast** — days until C: is full from
  real recorded disk-free history (needs a week of data first,
  labelled as a projection).

## BamShield Engine — BamBoost's own antivirus (Security)

Windows Defender stays the real-time primary engine where it works.
BamShield Engine is the second opinion + on-demand scanner.

- **On-demand scanner** — hash signatures (bundled starter list,
  EICAR-verifiable: put an EICAR test file in Downloads and run a Quick
  scan — it must flag it) + heuristics on real PE parsing in pure Node:
  packing detection (section entropy > 7.2, known packer sections),
  suspicious imports (VirtualAllocEx, WriteProcessMemory,
  CreateRemoteThread, URLDownloadToFile, GetAsyncKeyState…), entry
  point in a non-code section, whole-file entropy, double-extension
  tricks, unsigned executables in sensitive locations (Temp, AppData,
  Downloads). Every finding shows the evidence: which check fired and
  why.
- **Scan modes** — Quick (running processes + startup entries +
  Temp/AppData/Downloads) and Full (whole user profile + common malware
  locations). Both idle-only by default for scheduled runs.
- **Quarantine vault** — flagged files move to the vault (never
  deleted), one-click restore, scan history and a threat log (what was
  found, when, what check caught it).
- **Signature updates** — the local DB can be refreshed from a public
  hash feed you configure. Until you do, it honestly reports **"no
  update feed configured yet"** with the bundled list's date, and never
  claims to be current.
- **Honest limits** — a local engine can't match enterprise AV
  signature coverage. Its value is second-opinion scanning, behavioral
  detection and zero bloat — not a claim to catch everything.

## Batch 3 — AI Threat Shield + next wave + Repair Centre + auto-updater (2026-11-24)

The vision report (`worlds-best-vision-2026-11-24.md`) ranked the
next-level ideas; this batch builds all of them in one go, plus the
auto-updater and the Repair Centre. New sidebar page: **AI Threat
Shield**. Every new feature is a toggle in the Control Centre with a
one-liner and an off-cost.

### AI Threat Shield (new page)

- **Model Intake Scanner** — scans every AI model **before** it
  loads: format check (safetensors is safe by construction — no code
  on load, Trail of Bits audit 2023; `.gguf`/`.onnx` are weights-only;
  `.ckpt`/`.pt`/`.bin`/`.pkl` are pickles and get scanned), a
  pickle-opcode scan for dangerous calls (`GLOBAL`/`REDUCE`/`NEWOBJ`/
  `BUILD`/`INST` to `os.system`, `subprocess`, `eval`/`exec`, `socket`,
  `urllib`, `ctypes`…), SHA-256 vs a bundled known-bad model list
  (starts **empty**, dated 2026-11-24 — no real backdoored-model hashes
  were available to bundle, and none are invented), typosquat/
  provenance on the name, and a loud warning on `trust_remote_code`
  in a neighbouring `config.json`. Wired into the Model library
  manager (every model gets an intake verdict) and into the Downloads
  watcher (model downloads are scanned on arrival, once the file
  stops growing). Verdicts are likelihood + signs, never fake/real.
  “Unknown” means the hash is not in the list — never “safe” by
  default. A clean scan cannot prove the weights are unpoisoned.
- **Behavioural engine upgrade** — intent scoring on top of the
  burst scoring: living-off-the-land detection (PowerShell, certutil,
  mshta, rundll32… launched by unusual parents — a browser or a
  document starting a system tool — with suspicious command-line
  flags), and a **shadow-copy-deletion tripwire** (vssadmin/wmic/
  bcdedit deleting shadows, or the recorded shadow-copy count
  dropping) that alerts immediately. LOLBin evidence is presented as
  evidence, never certainty; process-tree storylines show the chain
  in plain English. Checked every 60 seconds while the watch is on.
- **Agent Guard** — Allow / Ask / Deny for local AI agents:
  inventory of local AI servers (Ollama :11434 — the PromptLock
  target — Fooocus :7865, SD WebUI :7860) and tools (Claude Code,
  Cursor, OpenClaw), per-agent rules, default **Ask**, destructive
  commands + credential-store reads + download-pipe-to-shell denied
  automatically, a prompt-injection watch on pasted text (fake
  `[SYSTEM]` markers, zero-width characters, “ignore your
  instructions”), and a LOUD BragJack warning when a network-powerful
  browser extension sits next to an AI assistant in the same browser.
  Honest limit: BamBoost cannot see an agent's tool calls or prompts
  — it sees processes, ports and served models, and says so.
- **Scam & Deepfake Check (text/link only)** — paste a message or a
  link, get a likelihood + the signs (scam patterns, URL structure,
  typosquat domains, display-vs-real URL mismatch, public-figure
  impersonation). **Never a fake/real verdict.** Audio/video deepfake
  detection is **not built**: there is no shippable on-device model
  and this PC has no NPU. The UI says audio checks come later
  (revisit 2027). Reference fact shown in the UI: people identified
  only 24.5% of deepfake videos in independent testing (Bitdefender,
  2026).
- **Recall & AI-privacy audit (Privacy)** — one screen: is Windows
  Recall on, how much has it stored, one-click delete + disable.
  On most PCs the honest answer is “Recall is not on this PC” — that
  is itself the answer. Includes the independent-testing fact
  (Recall's filter misses card numbers, CVCs and passwords). Windows
  exposes no per-app AI-permissions list — the page says so.
- **Hardware trust check (Security)** — TPM 2.0, Secure Boot, HVCI,
  VBS, firmware version — and whether **enforcement is actually
  active**, not just installed (the BlackX lesson: patch installed,
  enforcement never deployed). Flags known-vulnerable firmware
  (Baton Drop, CVE-2022-21894 family) as a sign, never a verdict.
- **Predictive health timeline (Health)** — the SSD Forecaster +
  Battery Brain + fan signals unified into “What breaks next”: every
  forecast is a **date range with the evidence**, never a colour.
  Drive wear is a slope projection (labelled an estimate until a
  trained model exists), battery end-of-life assumes ~1 full cycle a
  day (stated on the card), and the fan forecast needs temperature
  history — BamBoost records one sample a day from now and says so
  until it has a week of data.

### Next wave

- **Unified game launcher (Gaming)** — Steam + Epic in one list,
  sorted by launch count, launch boosted. **No deals feed** — there
  is no honest free deals source, so none is shown.
- **Parental controls (Family Shield)** — screen-time budgets,
  allowed hours and app blocking per child, off by default. Time is
  sampled once a minute from the foreground app (±1 min, only while
  BamBoost runs). **Web content filtering needs a browser/DNS layer
  BamBoost doesn't have** — the page gives the two real options
  (Windows Family Safety, OpenDNS FamilyShield) with steps.
- **Desktop widget (Settings)** — a small always-on-top window with
  live CPU, RAM, network and battery. Toggleable, off by default,
  draggable, remembered position.
- **Router vulnerability scan (Network)** — router identity (vendor
  from MAC), open Telnet, HTTP-only admin, UPnP, smart devices with
  Telnet open, Wi-Fi encryption. **Cannot check:** firmware version
  (no standard API — the card tells you where to look), admin
  password strength (BamBoost never tries passwords), or whether the
  admin page is exposed to the internet.

### Repair Centre (new page)

Device & driver diagnostics and guided, snapshot-first fixes, built
on Rescue Mode + the Driver Time Capsule (reused, not duplicated).

- **Diagnose** — every device Windows reports as a problem
  (`Win32_PnPEntity`, error code ≠ 0) across Bluetooth, USB, audio,
  network and display, with a plain-English explanation per code
  (Code 10 device cannot start, Code 28 driver missing, Code 43
  stopped…), the evidence (name, code, driver version/date) and
  “I don't know yet” when the cause isn't determinable. Also reads
  the Bluetooth Support Service state and the USB hubs.
- **Guided fixes, snapshot-first** — before any fix, the Driver Time
  Capsule exports the current drivers and a Time Machine entry is
  recorded. Fixes: uninstall + rescan, roll back driver (only when a
  previous driver exists), reinstall from the driver store, restart
  the device's service, remove + re-pair a Bluetooth device (with
  the warning that it needs re-pairing), reset the USB hub. Every
  fix is confirmed first, logged with before/after, one-click
  undoable via Time Machine.
- **Background repair queue** — diagnostics run in the background;
  safe fixes apply live. Anything needing a restart is queued and
  the app says so honestly (“this fix needs a restart — Windows
  requires it for some driver installs; I'll do everything else now
  and restart when you say”). A restart is never claimed
  unnecessary when Windows requires it.
- **No virtual machines/sandboxes** — driver repair goes through
  Windows' own driver stack (`pnputil`, Device Manager APIs, the
  driver store). A VM cannot touch the host's drivers, so building
  one would be theatre.
- **The motivating case** — a Bluetooth mouse that lights up but
  won't connect by dongle or Bluetooth after an update: the Repair
  Centre diagnoses it as a missing/failed driver, a stopped
  Bluetooth service, or a failed device, and walks the user through
  the fix in that order.

### Auto-updater (Settings) — one click, v1.2.2

- **“Check for updates” + opt-in automatic check on launch**
  (off by default). Updates come from GitHub Releases
  (Brody42069/bamboost) via electron-updater. When a newer version
  is found, an **Update** button appears: one press downloads the
  new setup, installs it silently, and restarts BamBoost on the new
  version. Nothing ever installs without you pressing Update.
- **Installed app, not portable** — v1.2.2 switched the build from
  a portable exe to an NSIS installer (per-user, no admin needed).
  A portable exe cannot replace itself while running, which is why
  the old updater could only point at the website. The installed
  app keeps the same data folder (`%APPDATA%\bamboost`), so your
  account and settings carry over from the portable build.
- **Honest limits** — the feed is dark until the GitHub repo has
  releases: while it does, checks fail quietly and the UI says so
  in plain words, never an error popup. There is no in-app rollback
  any more (an NSIS install replaces the app files) — a bad update
  is undone by installing the previous setup exe from GitHub
  Releases. The installer is unsigned, so Windows SmartScreen warns
  once on the first install (“More info” → “Run anyway”). A release
  needs the installer AND its `latest.yml` in GitHub Releases
  (electron-builder generates both on `npm run dist`).
- **Publishing** — build with `npm run dist`, then upload
  `dist\BamBoost-Setup-<version>.exe` and `dist\latest.yml` to a
  GitHub Release tagged `v<version>`. The app checks that release.

### System tray — context menu fix, v1.2.2

- **The bug** — closing the window sends BamBoost to the system tray
  as designed, but right-clicking the tray icon showed NO context
  menu at all (no Open, no Quit), so the only way to quit was Task
  Manager. The menu code looked correct on its face; the root cause
  was never reproduced headlessly, so the fix is defensive on every
  layer rather than a single-line guess.
- **What changed** — the menu now lives in `src/lib/tray-menu.js`
  (`buildTrayMenu` + `loadTrayIcon`), main.js keeps a module-level
  reference to it, the icon is loaded from bytes (`.ico` on Windows,
  32px PNG elsewhere) with fallbacks instead of a bare path, and the
  menu is attached two ways: `tray.setContextMenu(menu)` (the
  standard path — on Windows the native code shows it on right-click)
  plus a `right-click` → `tray.popUpContextMenu(menu)` fallback,
  which per Electron's own Windows source can never double-show when
  a menu is set. Quit sets `isQuitting` and calls `app.quit()`, so
  it fully exits. A read-only `tray:status` IPC
  (`window.bam.trayStatus()`) reports whether the tray exists and
  which menu labels are attached.
- **Verification** — `npm run test-tray` (11 checks: icon loading,
  menu shape, each click fires, real Tray accepts the menu, the
  right-click fallback pops it) and the headless harness
  (`scripts/verify-v123.mjs`, 22 checks) confirms the live app
  reports the tray present with Open / Scan / Quit attached. A real
  native right-click on a Windows tray icon cannot be synthesised
  headlessly — the final proof is right-clicking the icon on the PC
  and seeing Open BamBoost / Run ThreatDNA Scan / Quit BamBoost.

## Batch 4 — install on next launch, rollback, default feed, local-first accounts (2026-11-24)

After this one install, updates are automatic — Brody never
downloads a zip manually again. What changed:

- **Install on next launch + rollback** (`src/lib/updater.js`:
  `installStaged()` / `restoreRollback()`, wired in `src/main.js`
  before the window opens). A staged update is installed only after
  the user confirms “Install on next launch?”; the install backs up
  exactly the files it will overwrite, verifies every file landed,
  and restores the backup on any failure. The previous version stays
  available as a one-click rollback in Settings.
- **Default update feed** — `https://raw.githubusercontent.com/Brody42069/bamboost/main/updates.json`
  (constant `DEFAULT_FEED_URL` in `updater.js`). Fresh installs and
  pre-batch-4 stores that never had a user feed choice get it
  automatically; a feed the user changed or cleared is never
  overwritten (`updateFeedUserSet`).
- **Local-first accounts** (Account page) — a name and email stored
  only on this PC, with a local random id and creation date, plan
  `free` | `pro` | `family`. No account is needed: core protection
  works fully without one. Pro/Family upgrade buttons say “Pricing
  being set — coming soon” and do nothing that charges, opens a
  checkout, or fakes a purchase. No network calls, no trackers,
  nothing leaves the PC.
- **Version 1.1.0** (`package.json`).
- **Honest limits, unchanged** — portable-exe installs are not
  automatic (the exe cannot replace itself); updates never install
  without confirmation; the staged rollout still applies; an update
  needing a new dependency is refused in favour of a fresh install.
- **Verification** — `node scripts/test-updater.js` runs the
  end-to-end updater test against a local mock feed and zip
  (check → stage → install → rollback, dependency-guard refusal,
  packaged-build refusal, feed migration, and the real
  pending-install startup path in a copied app).

> **Superseded in v1.2.2 (2026-11-25)** — the custom updates.json
> updater above (`src/lib/updater.js`) was replaced by
> electron-updater + GitHub Releases, and the build switched from
> portable exe to an NSIS installer, so updates are now truly
> one-click (Check for updates → Update → install + restart). No
> staged install and no in-app rollback any more; see
> “Auto-updater (Settings)” above.

### What was deliberately NOT built (batch 3)

- **Audio/video deepfake detection** — no shippable on-device
  model, and the GTX 1650 has no NPU. Text/link checks only;
  revisit 2027.
- **A deals feed for the game launcher** — no honest free source.
- **In-house VPN, password-manager vault, mobile companion,
  cloud-only detection, auto-quarantine without asking, an AI
  chatbot that explains by guessing** — same reasons as the vision
  report (partner-only / defer / not shippable / never).
- **The website** — a separate later task, not this batch.
  (Account creation itself landed in batch 5: mandatory sign-in,
  local scrypt auth, recovery key, and the deploy-ready server.)

## Batch 5 — mandatory sign-in, cloud-ready auth, public-repo hardening (2026-11-24)

The repo is going public, downloads are locked down, and an account
login is now **fully required** — no page opens without signing in.

- **Next-level sign-in / sign-up screen** — Nebula Dark glass card,
  CSS-only motion, no new dependencies. Sign-up: full name, date of
  birth, email, password + confirm, show/hide toggle, honest
  strength meter (length + character variety — never claims anything
  is "uncrackable"). Sign-in: email + password. Sign out returns to
  the lock screen.
- **The gate** — on launch the app shows the auth screen first
  (full-screen overlay covering the whole shell; nav hidden until
  authed). The session persists across restarts via a secure
  30-day token. Background protection (Downloads watcher, folder
  guard) keeps running while locked — that is the point of
  protection — but no UI page is reachable. The batch-4
  pending-install flow still runs before the window opens and is
  untouched. A batch-4 account (name/email, no password) does NOT
  auto-login: the auth screen offers to complete sign-up with the
  old name/email prefilled.
- **Passwords done right** (`src/lib/auth.js`, `src/lib/authStore.js`)
  — scrypt (N=16384, r=8, p=1, 64-byte key, per-user random salt),
  timing-safe verification, 5-failed-attempts-per-minute rate
  limiting. Passwords are never stored in plain text, never logged,
  never sent to the renderer: `account:get` returns the public
  profile only, and data export strips hashes and the session token.
  Forgot-password in the UI says plainly that reset-by-email is
  coming once the server is live (no email provider exists — nothing
  is faked) and offers the honest fallback: a recovery key shown
  ONCE at sign-up (copy button + "I saved my recovery key" checkbox
  gating continue), usable to reset the password locally; a used key
  is replaced and the old one stops working. Google/GitHub buttons
  honestly say "coming soon" — no fake OAuth flow.
- **Cloud-ready, honest about where data goes**
  (`src/lib/authClient.js`, `server/`) — the auth client has a
  configurable base URL from Settings → Account (`authServerUrl`,
  empty by default). Endpoints: `POST /auth/register`,
  `POST /auth/login`, `POST /auth/verify`, `GET /account/me`,
  `GET /account/plan`. With no server configured the app uses LOCAL
  auth and the auth screen says so in plain words: "Accounts are
  stored on this PC for now — cloud backup comes when the server is
  live." With a server configured, the session is verified against
  it and the plan comes from the server, never from a local file.
  The backend in `server/` is ready to deploy: Express +
  Node's built-in `node:sqlite` (no native modules), passwords
  hashed server-side with scrypt, random-token sessions with
  expiry, in-memory login rate limiting, and a README with deploy
  steps (Railway / Render / VPS), env vars (`PORT`, `DB_PATH`) and
  a daily-backup note (SQLite file copy).
- **Public-repo hardening** — `.gitignore` created (`node_modules`,
  `dist`, `*.log`, `.env`, `server/*.db`, `server/.env`, userData,
  `.DS_Store`). No API keys, passwords or tokens anywhere in the
  repo: the MalwareBazaar/VirusTotal keys are user-entered in
  Settings and live only in the local data file (verified by grep —
  see Security below). Version **1.2.2**. `package.json` keeps
  `"private": true` (it only blocks accidental npm publish).
- **Verification** — `npm run test-auth` (`scripts/test-auth.js`):
  55 checks covering sign-up → locked → sign-in → wrong-password
  rejection → sign-out relocks → session persistence across a
  simulated restart → expired-session rejection → recovery-key
  reset (and wrong-key rejection) → legacy batch-4 migration →
  rate limiting → server endpoints against a temp instance.
  All pass. `node --check` passes on every touched JS file; the
  app launches headless with no errors.

### Honest limit — read this before trusting the gate

**With a public repo, local-only auth can be bypassed by editing the
source.** Anyone with the code can remove the gate, because the gate
and the data both live on the same PC the user controls. That is not
a bug in the implementation — it is the nature of local-only auth in
open source. The gate becomes truly enforceable only once the
BamBoost server is live and entitlement is checked there (the plan
already comes from the server whenever one is configured; the app
just does not refuse to run without one yet, because no server
exists). Until then, the lock screen keeps honest users and
passers-by out of the UI — it is not a security boundary against
the PC's owner.

## Security

**Threat model, stated honestly.** This source is public and
editable, so anything enforced only in this code can be changed by
anyone who has the code. That is why:

- **Payment / Pro enforcement lives server-side by design.** The
  app never decides what you paid for from a local file: when a
  BamBoost server is configured, the plan comes from
  `GET /account/plan` on that server. Locally the plan is just a
  label in the app's own data file.
- **The download is the built app, not the source.** Download
  BamBoost only from the official download page. A build from a
  random fork is that fork's code, not BamBoost's — check the
  publisher before running any installer.
- **Secrets are never in the repo.** API keys (MalwareBazaar,
  VirusTotal, HIBP) are typed in by the user in Settings and stored
  only in the app's local data file on their PC. A grep of the whole
  repo for keys, passwords and tokens finds none — endpoint URLs
  and provider names are fine, key *values* are not, and there are
  none. If you ever find one, treat it as a bug and report it.
- **Passwords** are scrypt-hashed (per-user salt) in the app and on
  the server, never stored or logged in plain text, and never sent
  to the renderer. The recovery key is shown once and hashed the
  same way.
- **Local-only auth is not a security boundary** against the PC's
  owner (see the honest limit in Batch 5 above). It locks the UI;
  it does not — and cannot, in open source — lock the owner out of
  their own files.

## What is Windows-only vs tested on Linux

This app was built and smoke-tested on a Linux VM (telemetry verified
with real values; the window launches with no console errors). Windows
features can't run on Linux, so on Linux the app honestly reports "Not
available" for: Defender/firewall status, registry startup entries,
installed programs (Uninstall keys), Authenticode signatures, Controlled
Folder Access, event-log boot times, driver/Windows Update status,
winget, Appx debloat, UserAssist/Prefetch usage, shadow copies,
OneDrive status, power plans, CDP relaunch of Windows browsers, and the
idle/fullscreen checks. Everything those features need on Windows is
implemented with the real Windows APIs (PowerShell, `reg`, WMI,
`powercfg`, `vssadmin`/`Win32_ShadowCopy`, `winget`).

**Also Windows-only** (same "Not available" behaviour on Linux):
crash logs (Event Viewer), SSD SMART wear (`Get-StorageReliabilityCounter`),
driver capsules (`pnputil`), hard-fault counters, mic/camera access
history, Wi-Fi scans (`netsh wlan`), battery report (`powercfg`), USB
enumeration, standby purge (`NtSetSystemInformation`), hiberfil/pagefile
management, VRAM (`nvidia-smi` — also unavailable on non-NVIDIA PCs),
context-menu handlers (registry), and the BamShield Engine's
Authenticode checks. The engine's hash + PE-heuristic checks run on any
OS (verified on Linux with the EICAR test file and a synthetic PE).

**Control Centre + 2026-11-24 batch — what is Windows-only:**
Sleep Mode and the responsiveness guard use `NtSuspendProcess` /
priority changes via PowerShell on Windows (on Linux they use `SIGSTOP`
/ `SIGCONT` / `nice`, which is how they were smoke-tested here). Real
Backup uses `robocopy` on Windows and plain copy elsewhere. Safe Banking
Mode needs Chrome or Edge installed; on Linux it falls back to a Chrome
session if one exists, otherwise "not available". The game settings
optimiser reads config files from the standard Windows paths
(`%USERPROFILE%\Documents`, `%LOCALAPPDATA%`, `%APPDATA%`); on Linux
those paths don't exist, so no games are offered. Cloud reputation and
email breach checks are network calls — they work on any OS once a feed
or key is configured, and honestly report "no feed/key configured yet"
until then. Tamper Protection's integrity check runs on any OS (file
hash comparison); the honest limit is that full self-defence needs a
signed Windows ELAM driver, which BamBoost doesn't have. The Control
Centre itself (toggles, modes, profiles, schedules, import/export) runs
everywhere — it's just settings over the store.

**Batch 3 — what is Windows-only:** the Model Intake Scanner's pickle
scan and hash checks run on any OS (verified on Linux with synthetic
models); the Downloads watcher only watches on Windows (the folder is
a Windows path). Agent Guard's port inventory uses `netstat`/`ss`
(both work on Linux); the installed-tools check reads Windows paths.
Recall, hardware trust, the Repair Centre, the parental-controls
enforcement (process ending) and the router scan's gateway detection
are Windows reads and report "Not available on this platform" on
Linux — the router scan itself (port probes) works anywhere there is
a network. The updater's feed check is a plain HTTPS GET and works
on any OS; the install step is Windows-only (NSIS).
The desktop widget window opens on any OS; its numbers come from the
same telemetry as the main app.

**Review fix (2026-11-24):** sub-scores (Performance / Security /
Health / Gaming / Network) now return "unknown" when their data is
unavailable — e.g. Defender status unreadable, no temperature sensor,
no ping reading — instead of a made-up default (the old code showed
security 80 / health 85 / network 80). The Dashboard shows "Not
available" with the reason for those chips. A missing reading is never a
number. The same pass fixed one other stand-in: BamCoach no longer
prints "0% CPU" for a process whose CPU reading is unavailable.

## Files

```
src/main.js            Electron main process, IPC, tray, watchers
src/preload.js         The only bridge to the renderer (window.bam)
src/renderer/          index.html, styles.css, app.js (the UI)
src/lib/store.js       Local JSON store (userData/bamboost-data.json)
src/lib/telemetry.js   systeminformation wrappers (real values or null+reason)
src/lib/process-info.js  "Why is this running?" dictionary + protection list
src/lib/startup.js     Windows Run keys + Startup folder
src/lib/coach.js       BamCoach rules engine
src/lib/security.js    Defender, firewall, ThreatDNA scan
src/lib/programs.js    Installed programs (Uninstall keys)
src/lib/gaming.js      Boost Mode (suspend / deprioritise / restore)
src/lib/score.js       PC Score + Mood
src/lib/watcher.js     Downloads watcher, quarantine, folder-guard bursts
src/lib/cleanup.js     Honest disk cleanup (real sizes, confirm first)
src/lib/filescan.js    Big-file + duplicate finder
src/lib/updates.js     Drivers, Windows Update, boot time, Controlled Folder Access
src/lib/idle.js        Idle / fullscreen / battery gate for scheduled scans
src/lib/health-report.js  First-run Health Report
src/lib/undo.js        Time Machine one-click undo
src/lib/autopilot.js   Weekly digest + idle cleanup prompts
src/lib/family.js      Family Shield profiles + plain-English status
src/lib/games.js       Game detection (foreground + Steam/Epic libraries)
src/lib/battery.js     Battery Brain + powercfg plans
src/lib/privacy.js     Mic/camera/location consent + telemetry notes
src/lib/winget.js      winget upgrade list + per-item upgrade
src/lib/rescue.js      Event-log + Reliability diagnostics, plain English
src/lib/debloat.js     Preinstalled-app list + safe-removal dictionary
src/lib/extensions.js  Browser extension audit + disable
src/lib/usage.js       UserAssist + Prefetch usage data
src/lib/breach.js      Have I Been Pwned k-anonymity password check
src/lib/lan.js         ARP + ping sweep + Wi-Fi security
src/lib/backup.js      OneDrive / File History backup evidence
src/lib/staging.js     Startup staging (delayed launcher)
src/lib/tabs.js        Tab Intelligence (grouping, CDP, sleep/wake)
src/lib/selfheal.js    Self-healing watcher (leak / disk / CPU trends)
src/lib/behavioral.js  Ransomware scoring, suspect ID, shadow-copy rollback
src/lib/canary.js      Canary tripwire files
src/lib/crash.js       Crash Translator (stop codes, plain English)
src/lib/ssd.js         SSD Health Forecaster (SMART wear projection)
src/lib/capsule.js     Driver Time Capsule (pnputil export/restore)
src/lib/ram.js         RAM Upgrade Advisor (hard-fault sampling + verdict)
src/lib/reputation.js  Download Reputation Check (local SHA-256 lookup)
src/lib/gamedoctor.js  Game Library Doctor (VC++/DirectX + library scan)
src/lib/miccam.js      Mic/Camera Guard (access history)
src/lib/wifi.js        Wi-Fi Optimizer (netsh scan + channel advice)
src/lib/photos.js      Duplicate Photo Finder (perceptual hash)
src/lib/recovery.js    File Recovery Helper (Recycle Bin $I parsing)
src/lib/report.js      Exportable Health Report (one-page PDF HTML)
src/lib/clipboard.js   Clipboard Guardian (wallet-address detection)
src/lib/hibernate.js   Smart Hibernation (availability + learn night hour)
src/lib/fan.js         Fan Curve Tuner (WMI/vendor probe + temp watch)
src/lib/installers.js  Old Installer Cleaner (Downloads/Desktop scan)
src/lib/contextmenu.js Context Menu Cleaner (registry handlers + backup)
src/lib/profiledoctor.js  Browser Profile Doctor (profile sizes, cache clear)
src/lib/energy.js      Energy Report (powercfg battery report parsing)
src/lib/powerprofiles.js  Per-App Power Profiles (powercfg plans)
src/lib/rollback.js    Update Staging (restore points via Checkpoint-Computer)
src/lib/focus.js       Focus Mode (Focus Assist toggle)
src/lib/threatdigest.js  Threat Intel Digest (own detections + curated intel)
src/lib/ports.js       Port & Firewall Auditor (netstat + process join)
src/lib/usb.js         USB Device Guardian (CIM list + storage blocking)
src/lib/aimode.js      AI Mode (standby purge, tab sleep, priority mgmt)
src/lib/vram.js        VRAM monitor (nvidia-smi parsing)
src/lib/models.js      Model library manager (scan, hash dupes, move+verify)
src/lib/standby.js     Standby memory reclaimer (NtSetSystemInformation)
src/lib/mempressure.js Memory pressure dashboard (hard faults, compression)
src/lib/governor.js    Browser memory governor (AI/Focus/Max presets)
src/lib/storage.js     Deeper storage help (hiberfil, OneDrive, forecast)
src/lib/engine.js      BamShield Engine (hash DB + PE heuristics + scans)
src/lib/controlcentre.js  Control Centre (catalogue, modes, profiles, schedules, footprint)
src/lib/cloudrep.js    Cloud reputation (MalwareBazaar / VirusTotal / generic JSON, hash-only)
src/lib/realbackup.js  Real backup (robocopy, verified restore, last-good date)
src/lib/sleepmode.js   Sleep Mode for background apps (persistent sleep list)
src/lib/respguard.js   ProBalance-style responsiveness guard (1.5s CPU watcher)
src/lib/remediation.js Ransomware auto-remediation copies (vault, rolling cap)
src/lib/banking.js     Safe Banking Mode (hardened throwaway browser session)
src/lib/breachmail.js  Email breach monitoring (HIBP breached-account API)
src/lib/gameopt.js     Game settings optimiser (10-title config-file map)
src/lib/shredder.js    File shredder (3-pass overwrite delete)
src/lib/tamper.js      Tamper Protection (settings integrity + restore)
src/lib/modelintake.js Model Intake Scanner (format, pickle opcodes, hash list, typosquat)
src/lib/agentguard.js  Agent Guard (local AI inventory, Allow/Ask/Deny, injection watch)
src/lib/scamcheck.js   Scam & Deepfake Check, text/link only (likelihood + signs)
src/lib/recall.js      Recall & AI-privacy audit (store size, delete, disable)
src/lib/hardware.js    Hardware trust check (TPM, Secure Boot, HVCI, VBS, firmware)
src/lib/predictive.js  Predictive health timeline (drive/battery/fan date ranges)
src/lib/gamelauncher.js  Unified game launcher (Steam + Epic, launch boosted)
src/lib/parental.js    Parental controls (screen time, allowed hours, app blocking)
src/lib/routerscan.js  Router vulnerability scan (Telnet, HTTP admin, UPnP, devices)
src/lib/app-updater.js  One-click updates (electron-updater + GitHub Releases + NSIS)
src/lib/tray-menu.js  System-tray icon + context menu (Open / Scan / Quit)
src/lib/auth.js        Batch 5 auth: scrypt hashing, recovery keys, sessions, validation
src/lib/authStore.js   Batch 5 local auth flow (sign-up / sign-in / sign-out / recovery)
src/lib/authClient.js  Batch 5 auth API client (configurable server URL, empty by default)
server/index.js        Batch 5 account server (Express + node:sqlite, 5 endpoints)
server/README.md       Batch 5 server deploy steps (Railway / Render / VPS) + backups
server/package.json    Batch 5 server deps (Express only)
scripts/test-auth.js   Batch 5 auth tests (55 checks: local flow + server endpoints)
src/lib/widget.js      Desktop widget snapshot (CPU/RAM/net/battery)
src/lib/repair.js      Repair Centre (device diagnostics + snapshot-first fixes)
scripts/test-telemetry.js   Telemetry smoke test (no Electron needed)
scripts/make-icon.js        Generates the app icons (Node only, no tools)
assets/icon.ico, icon-256.png, icon-32.png, icon-16.png
```

## Privacy

BamBoost makes no network requests except the ones you explicitly ask
for: the opt-in Have I Been Pwned password check (only 5 characters of
a hash are sent), the BamShield Engine signature-feed update (only
when you configure a feed URL and press Update), the opt-in cloud
reputation hash lookup (hash only, never the file), the opt-in
BamBoost update check (only when you configure a feed URL and press
Check — or enable automatic checks), and — only if you paste a server
URL in Settings → Account — sign-in against that BamBoost server.
With no server configured, your account is stored on this PC only.
No analytics, no trackers, and BamBoost never phones home on its own.
