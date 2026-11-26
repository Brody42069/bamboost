# BamBoost vs the Market — Competitor Research & Settings Overhaul Design

*Researched 2026-11-24. Sources: vendor pages + independent lab results (AV-TEST, AV-Comparatives Feb–May & Sep 2026) + 2026 reviews. Lab numbers are cited where they matter; marketing claims (e.g. "300% faster internet") are flagged as marketing, not fact.*

## Method

- **Antivirus / protection suites researched:** Bitdefender Total Security, Norton 360 Deluxe, Kaspersky Plus / Premium, Malwarebytes Premium Security, Avast One (2026 relaunch), ESET HOME Security Premium, Windows Defender (built-in).
- **Boost / tune-up programs researched:** CCleaner Professional, Advanced SystemCare 19/20 Pro, AVG TuneUp, Avast Cleanup Premium, Glary Utilities Pro, Ashampoo WinOptimizer, Wise Care 365, Microsoft PC Manager, Razer Cortex, Process Lasso 19, System Mechanic.
- **BamBoost baseline:** `README.md` in this repo (58 approved features + AI Mode + BamShield Engine), `~/workspace/your_files/bamboost-25-ideas.md`, build completed 2026-11-24 (66 lib modules, ~11,800 lines). Coverage judgements below are honest — "Partial" means a real piece exists but not the full capability; "Missing" means it is not in the app at all.

---

## 1. Per-product best features (what each one is actually praised for)

### Antivirus / protection

| Product | Best features (the ones reviewers & users actually praise) | Price signal (2026) | Lab standing (AV-Comparatives / AV-TEST) |
|---|---|---|---|
| **Bitdefender Total Security** | Best-in-class engine (signature + behavioural + ML); **Ransomware Remediation** (keeps backup copies of common file types, auto-restores after an attack); **Safe Files** protected folders; **Profiles** (Work / Movie / Game / Battery / Public Wi-Fi) that change behaviour automatically; **Autopilot** (set-and-forget); OneClick Optimizer; vulnerability assessment; Safepay hardened banking browser; anti-tracker; customisable dashboard quick actions; file shredder | ~$60/yr first year, 5 devices | 99.5% real-world (Feb–May 2026); 2 of 10,000 missed (Sep 2026); 1 false alarm; impact 8.7–9.6 |
| **Norton 360 Deluxe** | Biggest bundle: **unlimited VPN**, **50 GB cloud backup** (the ransomware-proof copy), **dark web monitoring (LifeLock)**, **SafeCam** webcam protection, password manager, Privacy Monitor (data-broker opt-outs), **Genie AI scam protection** + Deepfake Protection, 100% Virus Protection Promise, parental controls | $49.99 first yr → $124.99 renewal, 5 devices | 99.3% real-world; 4 of 10,000 missed; impact 4.9–5.3 |
| **Kaspersky Plus / Premium** | Top detection; **System Watcher** (behavioural monitor with rollback of malicious actions); **Safe Money** (isolated banking browser, blocks keyloggers/screen capture); **unlimited VPN included** (the one Bitdefender charges extra for); password manager; **Data Leak Checker**; webcam/mic protection; HDD health monitor; Smart Home Monitor; Premium adds App Cleaner + Identity Wallet | Plus ~€40/yr first yr, 5 devices | 99.8% real-world (best in test); 3 of 10,000 missed; impact 3.3–3.5 (lightest of the top engines) |
| **Malwarebytes Premium Security** | Anomaly-detection-first engine (catches post-execution payloads others miss); 4 always-on layers (Web / Exploit / Malware / Ransomware) + **Brute Force Protection**; ransomware rollback; **Browser Guard** (ad/scam blocker); Scam Guard; Play mode; best-in-class cleanup of an already-infected PC | Standard from ~$60/yr, 3 devices | 98.8% real-world; **35 of 10,000 missed** (Sep 2026, only product outside the top cluster); highest false alarms (39/32); impact 17.6–19.1 (heaviest) |
| **Avast One (2026 relaunch)** | **À la carte modular model** — free core (real-time AV, AI scam protection, VPN trial, breach monitoring, cleanup) + pay only for the modules you want; **AI Agent Protection** (vets AI plugins, blocks prompt-injection in AI workflows — genuinely new in 2026); Bank Mode (isolated banking desktop); Email Guardian; Network Inspector; Online Safety Score; Ransomware Shield; Smart Scan | Free core; modules from ~$2.79–2.99/mo | 99.3% real-world; 4 of 10,000 missed; impact 5.2–5.5 |
| **ESET HOME Security Premium** | Lightest-feeling top suite; **LiveGuard** cloud sandbox (unknown files analysed before they run); **Folder Guard**; **Safe Banking & Browsing** (secure browser + keyboard-input encryption vs keyloggers); **Network Inspector** (router vulnerability scan + smart-device scan); Secure Data file encryption; Brute Force Attack Protection; SysInspector deep diagnostics; **Gamer Mode**; anti-theft; famously deep **Advanced Setup tree** (every module configurable) | ~$50–60/yr | 98.5% real-world; 11 of 10,000 missed; only 2–3 false alarms (lowest); impact 4.2–9.5 |
| **Windows Defender (built-in)** | Free, no install, **0 false positives** in the Feb–May 2026 real-world test; 99.0% detection; Controlled Folder Access (BamBoost already surfaces this); SmartScreen | Free | 99.0% real-world; 11 of 10,000 missed; **impact 12.9–13.5 (slowest of the top group)**; no VPN / password manager / backup bundle |

### Boost / tune-up

| Product | Best features (the ones reviewers & users actually praise) | Notes |
|---|---|---|
| **CCleaner Professional** | **Health Check** (Privacy / Space / Speed / Security in one guided pass); **Custom Clean** (granular per-category checkboxes — the customisation standard); **Performance Optimizer / Sleep Mode** (patented: puts background apps to sleep, claims up to 34% speed / 30% battery); Driver Updater (25M-driver DB); Software Updater; Smart Cleaning (automatic); cloud-drive cleanup (OneDrive / Google Drive large files) | Registry cleaner still shipped (debunked — see §5). Data-collection / bundled-offer history. |
| **Advanced SystemCare 19/20 Pro** | **AI Mode scan** (personalised plan that learns usage) vs **Manual Mode** (pick your modules — the one-click vs control switch); **Turbo Boost** (Work Mode / Game Mode: stops services, frees RAM); Real-Time TuneUp (reallocates resources to the active app); Startup Optimizer; **Performance Monitor widget** (always-on CPU/RAM/disk/net); Safe Folder (ransomware); 30+ toolbox modules | "Internet Booster up to 300% faster" is marketing, not measurement. Heavy upsell of sibling IObit products. Ultimate tier bundles a Bitdefender engine. |
| **AVG TuneUp** | **Sleep Mode** (hibernates background apps until you open them — wakes on demand; reviewers call it the standout laptop feature); **Automatic Maintenance 24/7** (weekly scheduled pass, no input); Disk/Browser Cleaner; duplicate finder; software updater; bloatware-removing uninstaller; startup optimizer | Same engine as Avast Cleanup (both Gen Digital). Registry cleaner included. |
| **Avast Cleanup Premium** | Same Sleep Mode + automatic maintenance as AVG TuneUp; duplicate & **photo** finder; app uninstaller; disk defrag | Effectively AVG TuneUp under another brand. |
| **Glary Utilities Pro** | **20+ tools in one free package** (the toolbox model); 1-click maintenance; disk cleaner, registry repair, startup manager, file shredder, duplicate finder, disk-space analyser, file recovery, uninstaller, defrag | Best free breadth; UI is dated; Pro gates automatic maintenance. |
| **Ashampoo WinOptimizer** | Deep system cleaning, privacy management, SSD/HDD tools, **benchmark modules**, Live-Tuner, Auto-Clean | German-engineering thoroughness; smaller community, fewer reviews. |
| **Wise Care 365** | Budget-friendly; registry + startup + **services** control (deeper than most); system monitoring | Tinkerer-oriented; less polish. |
| **Microsoft PC Manager** | **Free, official, zero third-party risk**; one-click **Boost**; **Smart Boost** (auto-triggers at 1 GB temp files or high memory pressure); Deep Cleanup (incl. app caches like Slack/Discord); Health Check (unused apps, startup suggestions); duplicate finder; large-file manager; **Deep Uninstall** (removes leftovers); Storage Sense integration | Conservative by design; cleaning is basic vs paid tools; no real AV engine of its own (links to Windows Security). |
| **Razer Cortex** | **Game Booster** (auto-boost on game launch, disables CPU sleep, dedicates a CPU core, per-game profiles, auto-restore); **Booster Prime** (AI game-settings optimiser: target-FPS slider, predictive FPS check, writes game config files, one-click revert); **in-game overlay** (real FPS + CPU/GPU/RAM); unified **Game Launcher** (Steam/Epic/GOG/Battle.net…); Game Deals + price alerts; Game Clips instant replay + highlight detection | Free. FPS gains are real but small on a clean PC (single-digit % in CPU-bound titles, ~0 in GPU-bound ones) — honest reviewers say so. No overclocking. |
| **Process Lasso 19** | **ProBalance** (real-time priority rebalancing of CPU hogs — the responsiveness feature); **persistent per-process rules** (CPU affinity, priority, CPU Sets, I/O + memory priority, Efficiency Mode, disable SMT per-process); **CPU Limiter**; **IdleSaver** + per-app power profiles + Keep Awake; watchdog "if, then" rules; disallowed processes; keep-running auto-restart; instance limits/balancing; **responsiveness metric**; native C++ (tiny footprint); config profile switcher; multi-GPU support; LatencyTest | The customisation gold standard for process control. UI is dense/power-user. Free core, Pro is a one-time lifetime licence. |
| **System Mechanic (iolo)** | Deep repair of system errors; LiveBoost (real-time CPU/RAM optimisation); startup optimiser; privacy tools | Solid but less reviewed in 2026; similar ground to ASC/AVG. |

### UI / usability / customisation wins worth stealing

- **Bitdefender Profiles** — the app changes its own behaviour by situation (Work / Movie / Game / Battery / Public Wi-Fi). Closest thing on the market to Brody's "profiles per situation" ask.
- **Bitdefender customisable quick actions** — dashboard buttons the user picks.
- **ESET Advanced Setup tree** — every module, every threshold, configurable in one tree. The power-user benchmark.
- **Avast One (2026) à la carte** — add only the modules you want; nothing forced on. The "only pay for what you use" model.
- **CCleaner Custom Clean** — granular checkboxes per cleaning category; the user sees exactly what will be removed.
- **Advanced SystemCare AI Mode ↔ Manual Mode switch** — one click for beginners, pick-your-modules for everyone else. One toggle, two audiences.
- **Process Lasso right-click → "always" rules** — set a rule from the exact place you see the problem; config profile switcher swaps whole rule sets.
- **Razer Cortex per-game profiles + target-FPS slider** — a goal ("I want 120 FPS") instead of a setting ("set priority High").
- **Microsoft PC Manager Health Check** — a prioritised recommendation list with granular toggles per item; conservative, review-before-you-delete.
- **Malwarebytes four protection layers as four visible switches** — the user sees exactly which layers are on. (But note: rootkit scan, Tamper Protection and Brute Force Protection ship OFF by default — the opposite of BamBoost's "protection on from the first minute" stance.)

---

## 2. Ranked features — the best of the best, vs BamBoost

Ranked by real user value (protection that actually saves you, time saved, money saved), not marketing. Status: **Have** / **Partial** / **Missing**.

| # | Feature (best-in-class source) | Why it matters | BamBoost status | BamBoost module / page |
|---|---|---|---|---|
| 1 | **Cloud-backed real-time malware engine (~99.9%, near-zero false positives)** — Bitdefender / Kaspersky | The one thing that decides whether malware gets in. Local signatures alone cannot match a cloud engine fed by millions of endpoints. | **Partial** | BamShield Engine (`lib/engine.js`): local hash DB + PE heuristics + Downloads watcher. Leans on Defender (99.0%, slowest impact 13.5) as real-time primary. No cloud signatures, no all-file real-time scanning. |
| 2 | **Ransomware protection WITH automatic file restore** — Bitdefender Ransomware Remediation / Kaspersky System Watcher rollback | Stopping the attack is half the job; getting your files back without a backup is the other half. | **Partial** | Behavioural shield (`lib/behavioral.js`) + shadow-copy rollback + canary files (`lib/canary.js`) + Controlled Folder Access surfacing. **Gap:** rollback depends on shadow copies existing; no automatic pre-encryption backup copies of protected files. |
| 3 | **Real backup of important files (the 4th ransomware layer)** — Norton 50 GB cloud backup | The only recovery that works when shadow copies are deleted by the ransomware itself (which modern ransomware does first). | **Missing** | Backup Guardian (`lib/backup.js`) only *checks* for backup evidence (OneDrive / File History). BamBoost cannot back anything up. |
| 4 | **Password manager + breach monitoring** — Bitdefender / Norton / Kaspersky | Password reuse is how most accounts actually get taken. A vault + breach alerts close it. | **Partial** | Password & breach check (`lib/breach.js`): HIBP k-anonymity password check only. No vault, no autofill, no email breach alerts (needs paid HIBP key — already noted in README). |
| 5 | **Safe banking / hardened browser session** — Kaspersky Safe Money / Bitdefender Safepay / ESET Safe Banking | Banking is the highest-stakes 5 minutes of a user's week; an isolated session defeats keyloggers, screen grabbers and fake sites at once. | **Missing** | Browser guardian (`lib/extensions.js`) audits extensions only. No isolated banking session, no keyboard-input encryption. |
| 6 | **Unlimited VPN** — Kaspersky Plus / Norton 360 | Public Wi-Fi + ISP-level privacy; the single most-requested bundle extra after backup. | **Missing** | Nothing. (Cannot be built in-house honestly — needs a VPN service partner or WireGuard config import. See §4.) |
| 7 | **Dark web / email breach monitoring** — Norton LifeLock / Bitdefender Digital Identity / Kaspersky Data Leak Checker | Tells you your email/password leaked *before* someone uses it. | **Partial** | Password-only HIBP check. No email monitoring, no identity monitoring, no alerts. |
| 8 | **Sleep Mode for background apps (hibernate until opened)** — AVG TuneUp / Avast Cleanup / CCleaner Performance Optimizer | The single best laptop trick on the market: updaters and tray apps stop eating CPU/RAM until you actually need them, then wake on demand. | **Partial** | Tab Intelligence (`lib/tabs.js`) sleeps *browser tabs*; Gaming Boost (`lib/gaming.js`) suspends apps *during a game session only*. No persistent sleep list for arbitrary background apps. |
| 9 | **ProBalance-style real-time responsiveness guard** — Process Lasso | A runaway background process can freeze a PC for seconds; lowering its priority the instant it hogs the CPU is the fix, and it works while you do nothing. | **Partial** | Self-healing (`lib/selfheal.js`) samples every 5 min and acts only under approved rules; Gaming Boost suspends during games. No continuous real-time priority rebalancing. |
| 10 | **Network Inspector / router vulnerability scan** — ESET / Avast | Your router is the front door; weak admin passwords and old firmware are how home networks actually get owned. | **Partial** | Network guardian (`lib/lan.js`): ARP + ping sweep, unknown-device labelling, WPA2/WPA3 check. **Gap:** no router firmware / admin-password / smart-device vulnerability checks. |
| 11 | **LiveGuard-style cloud file reputation / sandbox** — ESET LiveGuard / Bitdefender cloud | A file nobody has seen before is the most dangerous file. A cloud verdict (or sandbox run) answers it in seconds. | **Partial** | Download Reputation Check (`lib/reputation.js`): local SHA-256 list only, "unknown means unknown". No opt-in cloud lookup. (Privacy trade-off is deliberate — but it should be an *opt-in choice*, not a missing capability.) |
| 12 | **Booster Prime-style per-game settings optimiser** — Razer Cortex | Writes better graphics settings into the game's own config files (target FPS slider, one-click revert). No game hooking needed — genuinely buildable. | **Partial** | Per-game intelligence (`lib/games.js`): per-game boost profiles + overlay (CPU/RAM/ping, no FPS — deliberate, no hooking). **Gap:** no automatic in-game graphics settings tuning, no FPS measurement. |
| 13 | **Unified situation profiles (Work / Game / Movie / Battery / Public Wi-Fi)** — Bitdefender Profiles | One switch changes dozens of behaviours at once; the user never touches individual settings. | **Partial** | The pieces exist (AI Mode, Gaming Boost, Focus Mode, Per-App Power Profiles, Battery Brain) but there is **no unified profile system** and no automatic switching. This is the settings overhaul (§6). |
| 14 | **One-click AI/personalised fix-all (with per-item review)** — Advanced SystemCare AI Mode | Beginners want one button; BamBoost's honesty rules forbid one-click magic *without* review — but a guided fix-all where every item is listed and ticked first is the honest version, and it does not exist yet. | **Partial** | BamCoach (`lib/coach.js`) lists recommendations one by one with actions; First-run Health Report (`lib/health-report.js`) is a one-off. No "scan everything, show me the list, fix all I ticked" flow. |
| 15 | **Parental controls / family content & time limits** — Bitdefender / Norton / ESET | Family Shield's stated audience (Grandma + family PCs) will ask for this the moment the tier exists. | **Missing** | Family Shield (`lib/family.js`) is status/monitoring only. No content filtering, no screen-time limits, no app blocking for kids. (Needs verification: Windows Family Safety APIs exist; a full filter needs a browser/DNS layer.) |
| 16 | **File shredder (secure delete)** — Bitdefender / Malwarebytes / Glary | Deleting a file does not erase it. Shredding is a small, cheap, honest feature. | **Missing** | Deletion is normal delete everywhere (cleanup, quarantine is move-not-delete). No secure overwrite. Easy win. |
| 17 | **Always-on performance widget / mini overlay** — ASC Performance Monitor / Razer overlay | Live CPU/RAM/net on the desktop without opening the app. | **Partial** | Tray mode + in-game overlay (gaming only). No desktop widget. |
| 18 | **Webcam/mic protection with real-time alerts** — Norton SafeCam / Kaspersky / ESET | A popup the instant something accesses your camera is worth more than a log you read later. | **Partial** | Mic/Camera Guard (`lib/miccam.js`): access history + one-click block via Windows permission. **Gap:** no real-time access alert; Windows does not log every access (already stated honestly in README). |

### Where BamBoost already WINS (features the market mostly does not have)

- **Crash Translator** (`lib/crash.js`) — nobody explains blue screens in plain English with one fix to try. Market: nothing comparable.
- **SSD Health Forecaster** (`lib/ssd.js`) — plain-English remaining life from SMART + write rate. Market: Kaspersky has a basic HDD health monitor; nobody projects life in words.
- **Driver Time Capsule** (`lib/capsule.js`) — automatic driver snapshot + one-click rollback. Market: nobody ships this properly.
- **RAM Upgrade Advisor** (`lib/ram.js`) — an optimiser that sometimes tells you *not* to spend money, with hard-faults/sec evidence. Market: nobody.
- **Time Machine one-click undo** (`lib/undo.js`) — undo for system changes with an honest "no safe reversal" where none exists. Market: essentially nobody (Bitdefender's "Time Machine" is Mac-only ransomware recovery).
- **AI Mode + VRAM monitor + Model library manager** (`lib/aimode.js`, `lib/vram.js`, `lib/models.js`) — local-AI optimisation for Fooocus/Stable Diffusion users, incl. C:→D: model moves with byte verification. Market: nobody. This is BamBoost's unique wedge.
- **Memory pressure honesty** — hard faults/sec, compression, pagefile, standby vs free. Market tools show "RAM %" and stop.
- **Startup staging + real boot seconds from the event log** (`lib/staging.js`, `lib/updates.js`). Market: enable/disable only; nobody shows measured boot time honestly.
- **Canary files** (`lib/canary.js`) — tripwire files as ransomware detection. Market: nobody in consumer suites.
- **Update-everything-in-one-place** (drivers + Windows Update + winget, one button per item, nothing auto-installed). Market: CCleaner/ASC have updaters, but they upsell; BamBoost's is honest and complete.
- **Proof on everything + Impact with measured before/after.** Market: claims like "up to 34% faster" / "300% faster internet" with no measurement behind them.
- **No scareware, no registry cleaner, no upsell, core protection free forever.** The whole market (except Microsoft PC Manager) monetises fear or upsells. This is a product-level win, not a feature.

---

## 3. Verdict — are we winning the race?

**Overall: roughly tied on breadth, winning on honesty and on the features nobody else has, behind on raw protection depth and on customisation.**

| Area | Verdict | One-line reason |
|---|---|---|
| **Protection (raw engine)** | **Behind** | No cloud signatures, no all-file real-time scanning, no VPN, no banking browser, no real backup. Defender as primary is 99.0% with the heaviest slowdown (13.5). The engine is a genuine second opinion, not a top-tier primary. |
| **Protection (behaviour / ransomware layers)** | **Ahead** | Behavioural shield + canary files + shadow-copy rollback + Controlled Folder Access is 3.5 of the 4 ransomware layers, on by default. Malwarebytes ships rootkit scan, Tamper Protection and Brute Force Protection OFF by default — BamBoost's stance is the opposite, and better. |
| **Performance / optimisation** | **Ahead, with two gaps** | Startup, cleanup honesty, tab sleeping, AI-mode optimisation, memory-pressure truth and driver capsules beat the market. Gaps: no Sleep Mode for arbitrary apps, no ProBalance-style real-time guard. |
| **UI / usability** | **Ahead on clarity, behind on control** | Plain-English explanations, proof-on-everything and zero scareware beat every upsell-heavy competitor UI. But there is no unified settings control centre, no profiles, no customisable dashboard, no always-on widget. |
| **Customisation** | **Behind** | ESET's Advanced Setup tree and Process Lasso's per-process rules are the standard. BamBoost has toggles scattered across pages and no per-feature footprint visibility. **This is the settings overhaul (§6) — the single biggest UI gap.** |
| **Unique / nobody-else-has-it** | **Winning clearly** | Crash Translator, SSD Forecaster, Driver Capsule, RAM Advisor, Time Machine undo, AI Mode + model manager, canary files. No competitor has this set. |

**The honest summary for Brody:** BamBoost already beats the market where the market lies or oversells — and it owns a set of features nobody else has. It loses where the market spends real money: a cloud-backed detection engine, a VPN, a banking browser, and a real backup. Those four are all *partnership or infrastructure* problems, not cleverness problems — they cannot be coded into existence for free. Everything else on the missing list is buildable in this codebase.

---

## 4. Top missing features, ranked (the build list)

Build in this order — highest real user value first, easiest wins flagged.

| Rank | Missing / partial feature | Why first | Buildable? |
|---|---|---|---|
| 1 | **Opt-in cloud reputation for BamShield Engine** — hash lookup against a real cloud verdict feed (e.g. a public hash-intel feed), plus optional file sandbox verdict. Unknown files get an answer in seconds instead of "unknown". | Closes the single biggest protection gap without abandoning the privacy stance — it stays opt-in, hash-only, nothing uploaded. | **Yes.** Feed URL already configurable in Settings; wire a real provider (needs a chosen feed/API key — Brody picks). Label "needs a feed" until configured. |
| 2 | **Real backup — the 4th ransomware layer** — scheduled backup of Documents/Pictures/Desktop to an external drive (and/or OneDrive), with verified restores and a "last good backup" date. | The only recovery that survives ransomware deleting shadow copies. Turns Backup Guardian from a checker into a protector. | **Yes.** Windows Backup / robocopy-based, local first; cloud later. Restore test = restore one file and verify the hash. |
| 3 | **Sleep Mode for background apps** — a persistent sleep list: pick any background app, BamBoost suspends it until you open it, then wakes it. Shows RAM/CPU freed per app. | The best laptop trick on the market (AVG/CCleaner/Avast all lead with it). BamBoost has the suspend machinery already (Gaming Boost) — this makes it permanent and per-app. | **Yes.** Suspend via the same mechanism as Gaming Boost; wake on process launch detection. |
| 4 | **ProBalance-style responsiveness guard** — always-on watcher that lowers the priority of a background process the instant it hogs the CPU, restores it when it calms down. On by default, logged, one toggle. | The difference between "PC froze for 10 seconds" and "PC stayed smooth". Process Lasso proves it works; BamBoost's 5-minute self-heal sampling is too slow for this. | **Yes.** 1–2 s sampling loop on CPU per process (already have the telemetry); priority change via existing process controls. |
| 5 | **Ransomware auto-remediation copies** — BamBoost keeps its own backup copies of files in protected folders (Documents/Pictures/Desktop), so an attack can be rolled back even with no shadow copy. | Removes the shadow-copy dependency from the behavioural shield's rollback. This is exactly Bitdefender's Ransomware Remediation, and it is the piece that makes the shield a complete answer. | **Yes.** Copy-on-first-write for protected folders (needs care: disk-space cap, e.g. 2 GB rolling, user-set). |
| 6 | **Safe Banking Mode** — one click: opens the bank in a hardened browser session (extensions off except the password manager, clipboard guarded, screenshot/keylogger-sensitive apps warned), closes it cleanly after. | Highest-stakes 5 minutes of the week; Kaspersky/Bitdefender/ESET all ship a version. The full isolated-desktop version is heavy; a hardened-session version is buildable. | **Mostly yes.** Hardened Edge/Chrome launch flags + extension kill-switch are real; full isolated virtual desktop **needs verification on Windows**. |
| 7 | **Email breach monitoring + alerts** — opt-in email check (HIBP paid key route, or a free breach-feed), alert the moment an address appears in a new breach, with "change this password now" guidance. | Closes the identity loop the password check started. Norton/Bitdefender/Kaspersky all treat this as a headline feature. | **Yes, with a key.** HIBP email API needs a paid key (already noted); Brody decides the key. |
| 8 | **Booster Prime-style game settings optimiser** — pick a game + target FPS, BamBoost writes better graphics settings into the game's own config files, shows what changed, one-click revert. | Razer Cortex's most-loved feature; needs no game hooking (BamBoost's no-hook rule stays intact) — it edits config files, which is honest, visible work. | **Yes.** Per-game config-file map (start with the top 10 most-played titles); revert via Time Machine record. |
| 9 | **File shredder** — secure overwrite delete for sensitive files, from the cleanup and quarantine flows. | Small, cheap, obviously honest. Every major suite has one; BamBoost has none. | **Yes.** Multi-pass overwrite + delete; show bytes shredded. |
| 10 | **Unified game launcher + deals watch** — all libraries in one list, launch boosted, optional price-drop alerts. | Razer Cortex proves users love it; low protection value, high delight value. Build after the protection gaps. | **Yes.** Library scan already exists (`lib/games.js`); deals need a price feed (e.g. IsThereAnyDeal API — needs a key). |

**Deliberately NOT on the list (things the market has that BamBoost should never copy):** registry cleaners (debunked by Microsoft — real gains are startup/disk/malware); scareware scan results; fake "% faster" claims; renewal-price traps (Norton $49.99 → $124.99); upsell pop-ups for sibling products (IObit); protections that ship OFF by default (Malwarebytes rootkit/tamper/brute-force); "Internet Booster up to 300% faster" style marketing numbers.

---

## 5. The Settings Overhaul — design

### 5.1 What it is

Settings stops being a page of checkboxes and becomes **BamBoost Control Centre**: one place where every feature in the app can be turned on or off, where each toggle shows what it costs and what it saves *measured on this PC*, and where whole situations (AI session, gaming, battery, work) are one switch. It is designed to beat ESET's Advanced Setup tree (the power-user standard), Bitdefender's Profiles (the situation standard) and Avast One's à la carte model (the choice standard) — by doing all three at once, with measured numbers instead of marketing.

### 5.2 Structure

```
Settings / Control Centre
├── 🔍 Search settings…            (Ctrl+K — type "camera" → Mic/Camera Guard)
├── ⚡ Power Mode                   (Featherweight / Balanced / Full Power / Custom)
├── 🎭 Profiles                     (AI Session · Gaming · Work · Battery Saver · Night)
├── 🛡 Protection                   (every protection feature, each with a toggle)
├── 🚀 Performance                  (every optimisation feature, each with a toggle)
├── 🔒 Privacy                      (mic/camera/location/clipboard/browser)
├── 🔋 Power & Battery              (plans, hibernation, fan, energy)
├── 🔔 Notifications & Digests      (what BamBoost may tell you, and when)
├── 🗓 Schedules                    (per-feature schedules in plain English)
├── 🧪 Advanced                     (per-process rules, disallowed apps, keep-running)
├── 📜 What changed & why           (every settings change, with one-click revert)
└── 💾 Profiles: import / export    (share a setup as a file)
```

A persistent **footprint meter** sits at the top of Settings at all times: *BamBoost is using 84 MB RAM · 0.4% CPU right now* with a tiny sparkline, and a line under it: *"Your last 3 changes freed 126 MB."*

### 5.3 Every feature toggleable — the catalogue

Every row is: **[toggle] Name — one-line explanation — live cost chip**. The full catalogue (grouped; every item below must exist as a real toggle):

**Protection** — Downloads watcher · BamShield Engine scheduled scans (Quick / Full) · Behavioural shield · Canary files (+ auto-kill sub-toggle) · Ransomware folder guard (burst monitor) · Controlled Folder Access prompt · ThreatDNA scan on launch · Download Reputation Check · Clipboard Guardian · USB Device Guardian · Mic/Camera Guard (+ real-time alert sub-toggle) · Browser guardian (extension audit) · Port & Firewall Auditor (scheduled) · Threat Intel Digest (weekly) · Password & breach check (opt-in) · Network guardian (ARP sweep schedule) · Self-healing rules (each rule its own toggle) · Tamper protection for BamBoost itself *(new — see §5.9)*

**Performance** — Telemetry polling rate (2 s / 5 s / 30 s) · Startup staging · Sleep Mode for background apps *(new, §4 #3)* · Responsiveness guard *(new, §4 #4)* · Tab auto-sleep rules (each rule its own toggle) · Standby memory reclaimer (manual / in AI Mode only / automatic) · Memory pressure sampling (hard-fault recording) · Disk history recording (for the storage forecast) · Score history recording · Driver capsule auto-snapshot before updates · Update checks (Windows Update / winget / drivers — each own toggle) · AI Mode components (tab sleep / standby purge / priority boost — each own toggle) · Gaming Boost · Per-game profiles · Focus Mode · Smart Hibernation learning · Fan monitoring · Wi-Fi Optimizer scans · Energy Report (weekly) · Game Library Doctor (scheduled scan) · Browser memory governor presets

**Privacy** — Mic access log · Camera access log · Location access log · Telemetry-heavy app list · Browser Profile Doctor (scheduled) · Context Menu Cleaner (manual only — never automatic)

**Power & Battery** — Per-app power profiles (each rule its own toggle) · Battery Brain guidance · Power-plan switching · Hibernation availability check

**Notifications** — Autopilot master toggle · Weekly digest · Idle-only cleanup prompts · Threat-quarantine prompts (ask-first vs auto-quarantine — auto is OFF and says so) · First-run Health Report

**Advanced (Process Lasso-style rules)** — Per-process priority / affinity rules ("always run X at High") · Disallowed processes (terminate on sight) · Keep-running (auto-restart X if it exits) · Instance limits · CPU limiter per process

### 5.4 Live stats next to every toggle — how it works (honestly)

This is the feature no competitor has. The rule: **never show an estimate as a fact.**

- **CPU cost per feature is measured for real.** Each watcher records its own CPU time: the app samples `process.cpuUsage()` around each watcher's work and attributes the delta to that watcher. Displayed as *"uses 0.3% CPU on this PC (measured over the last hour)"*.
- **Memory per feature is measured by delta, not guessed.** A single Node process cannot honestly attribute RAM to one module. So BamBoost measures the *whole app's* footprint and shows the delta when a feature changes: turn a watcher off, wait 10 seconds, show *"BamBoost RAM: 142 MB → 118 MB (freed 24 MB, measured just now)"*. The toggle row shows the last measured delta for that feature, with a timestamp. If no measurement exists yet, the chip says *"not measured yet — flip it and I'll measure"* instead of inventing a number.
- **Beyond next level (buildable): per-feature worker threads.** Move each watcher into its own worker thread; a worker's memory *is* measurable per thread. Then every toggle can show a true per-feature RAM number, live. This is real engineering, not a UI trick — and it also means a crashing watcher cannot take the app down.
- **Power/battery cost** is shown only where measurable: *"this watcher woke the disk 12 times in the last hour"* (real count) — never a fake "saves 30% battery" claim. Per-feature battery drain via the Windows Energy Estimation Engine **needs verification on Windows** — until verified, show wake counts and polling frequency, which are real.
- **The toggle row also shows what turning it OFF costs you** — not just resources: *"Off: downloads aren't checked until you scan them yourself."* Both sides of the trade, in one line each.

### 5.5 Power modes — Featherweight to Full Power

| Mode | What it is | What stays on (never off) | Typical footprint* |
|---|---|---|---|
| **🪶 Featherweight** | Smallest possible footprint. Core protection only. | Defender status watch, Downloads watcher, behavioural shield, canary files | App RAM ~40–60 MB, CPU ~0.1% |
| **⚖ Balanced** (default) | Everything most people need, nothing noisy. | All of Featherweight + scheduled scans (idle-only), tab auto-sleep, update checks, backup guardian | App RAM ~90–130 MB, CPU ~0.3% |
| **💪 Full Power** | Everything on, maximum protection and optimisation. | All features, shortest polling (2 s), responsiveness guard, Sleep Mode, all watchers | App RAM ~150–220 MB, CPU ~0.8% |
| **🎛 Custom** | Your own mix. Any mode you edit becomes Custom automatically. | Whatever you chose; the app warns if you turn off a protection layer | Shown live as you toggle |

\* *Footprint numbers are illustrative ranges for the design doc — the app must display the user's own measured numbers on their PC, never these.*

**Switching modes shows the change before confirming:** a preview card — *"Switching to Featherweight will free ~180 MB and stop 9 background watchers. Protection stays on: Defender watch, Downloads watcher, behavioural shield, canary files. 3 optimisation features will stop: tab auto-sleep, Sleep Mode, responsiveness guard."* — with **Confirm** / **Cancel**. Nothing changes until confirmed.

### 5.6 Profiles per situation (automatic switching)

A profile is a full toggle preset + a power plan + tab rules, switched automatically by a trigger the user picks:

| Profile | Trigger (user picks) | What it does |
|---|---|---|
| **🤖 AI Session** | Fooocus / Stable Diffusion launches (or one click) | AI Mode: standby purge, sleep all tabs except localhost:7865, AI process to High, updaters paused |
| **🎮 Gaming** | A game goes fullscreen (or one click) | Boost Mode: suspend background apps, per-game profile, overlay on, notifications silenced |
| **💼 Work** | Weekdays 9–5, or a chosen Wi-Fi network | Focus Mode light: notifications batched, updaters deferred, Balanced power |
| **🔋 Battery Saver** | Unplugged, or battery < 30% | Featherweight + power-saver plan, polling to 30 s, Sleep Mode aggressive |
| **🌙 Night** | Time of day (e.g. 23:00–07:00) | Full scan + cleanup scheduled (idle-only), digest suppressed until morning |
| **✈ Public Wi-Fi** | Joins an untrusted network | Strictest network posture: firewall check, VPN reminder, unknown-device sweep |

Each profile row shows its trigger, what changes, and a **"try it now"** button. Conflicts resolve by priority order the user drags (Gaming beats Work, Battery Saver beats everything except Gaming — user decides).

### 5.7 Schedules (per feature, in plain English)

Not cron syntax — sentences: *"Full scan: every Sunday at 2 AM, only if I'm not using the PC."* *"Disk cleanup reminder: first Friday of the month."* *"Threat digest: every Monday morning."* Each schedule shows its next run time (real, computed) and a **Run now** button. All schedules respect the idle/fullscreen/battery gate and say so.

### 5.8 The rest — what makes it beyond next level

- **Settings search (Ctrl+K).** Every setting indexed by name, synonym and plain description. Type *"camera"* → Mic/Camera Guard. Type *"slow"* → Startup staging, Sleep Mode, responsiveness guard. Type *"battery"* → everything that touches power.
- **"Explain this setting" on every row.** A `?` expands: what it does (1 line), what happens if you turn it off (1 line), who should turn it off (1 line, e.g. *"Only turn this off if you run another antivirus"*). No paragraphs, ever.
- **"Try it for a day."** Any toggle can be switched off *temporarily* — 24 hours, then it restores itself and asks *"Did that feel better? Keep it off / turn it back on."* Removes the fear of breaking something.
- **"What changed and why" log.** Every settings change lands in Time Machine: what changed, when, and why (you / a profile switch / Autopilot / a mode change), with one-click revert to the previous value. A mode change is one log entry listing all toggles it flipped.
- **Import / export profiles.** A setup is a JSON file: export it, send it to Grandma, import it on her PC (Family Shield tie-in). Community presets later ("the streamer setup", "the laptop setup") — curated, labelled, never auto-applied.
- **Reset to recommended, per section.** One button per section restores BamBoost's recommended defaults for that section only — never a global nuke.
- **"Recommended for you" badges.** Based on real telemetry: *"Your PC has 8 GB RAM — Sleep Mode is recommended for you"* / *"You run Fooocus — AI Session profile is recommended"*. Recommendations cite the measurement behind them.
- **Safe defaults with reasons.** Every default states why it is the default (*"On: ransomware protection fails if it's off"*). Nothing protective is off by default — ever. This is the direct opposite of Malwarebytes shipping rootkit/tamper/brute-force protection off.
- **Footprint history.** The footprint meter keeps a 7-day graph: BamBoost's own RAM/CPU over time, annotated with the settings changes that moved it. Proof that the toggles do what they say.
- **Accessibility built in, not bolted on.** Text size, high contrast, reduce motion (already exists as the Animations toggle), full keyboard navigation, every toggle labelled for screen readers.
- **Tamper protection for BamBoost itself *(new)*.** If something tries to change BamBoost's settings, kill its process or delete its quarantine, BamBoost blocks it and says so. Every serious suite has this; BamBoost does not yet. **Needs verification:** self-defence on Windows is real (protected-process / ACL techniques exist) but must be implemented carefully and labelled honestly about its limits.

### 5.9 Example one-liners (the explanation style)

One or two lines. What it does + what off means. No paragraphs.

| Setting | One-liner |
|---|---|
| Downloads watcher | Checks every file you download for known malware. Off: downloads aren't checked until you scan them yourself. |
| Behavioural shield | Watches for mass file changes — the calling card of ransomware. Off: BamBoost won't spot an attack while it's happening. |
| Canary files | Tripwire files that scream if anything touches them. Off: no early warning if ransomware starts encrypting. |
| Tab auto-sleep | Puts tabs you haven't touched in 30 minutes to sleep to free RAM. Off: tabs stay awake and keep using memory. |
| Standby memory reclaimer | Frees cached memory Windows is holding "just in case". Off: AI apps and games get less free RAM to work with. |
| Sleep Mode (background apps) | Hibernates apps you're not using until you open them. Off: updaters and tray apps keep eating CPU in the background. |
| Responsiveness guard | Instantly calms any background app that hogs the CPU. Off: a runaway app can freeze your PC for seconds. |
| Self-healing | Fixes small problems on its own, using rules you approved. Off: it will only suggest fixes, never act. |
| Autopilot | Lets BamBoost handle routine cleanups quietly. Off: it asks you about everything. |
| Mic / Camera Guard | Logs which apps used your mic or camera, and when. Off: no record of who accessed them. |
| Smart Hibernation | Learns when you stop for the night and hibernates to save battery. Off: your laptop sleeps and slowly drains instead. |
| Telemetry polling | How often BamBoost checks your PC's health. Slower = less CPU, but numbers update less often. |

---

## 6. What BamBoost should NOT copy (the anti-list)

- Registry cleaners (debunked — Microsoft: real gains are startup, disk, malware).
- Scareware: red warnings for non-problems, inflated issue counts, "X critical issues" for a dusty temp folder.
- Fake precision: "300% faster internet", "up to 34% speed boost" with no measurement.
- Renewal traps: $49.99 first year → $124.99 on renewal (Norton); prices that triple quietly.
- Upsell pop-ups for sibling products (IObit); bundled offers in installers (CCleaner history).
- Protections that ship OFF by default (Malwarebytes: rootkit scan, Tamper Protection, Brute Force Protection off).
- Paywalling the safety net: core protection must stay free forever — already BamBoost's rule.
- Collecting user data to sell or "improve the product" (CCleaner's data-collection criticism; Kaspersky's jurisdiction question). BamBoost phones home for nothing except the two opt-in lookups.

---

## Sources (checked 2026-11-24)

- AV-Comparatives Real-World Protection Test Feb–May 2026 & Malware Protection Test Sep 2026; AV-TEST Jul–Aug 2026 (via antivirus-review.com/compare, cyberbasics.io, techwench.com).
- Bitdefender Total Security reviews: lightbook.org, cyberpicks.org, vpnpro.com, moosoft.com.
- Norton 360 Deluxe: safetydetective.com, allaboutcookies.org, reviewedbypro.com.
- Kaspersky Plus/Premium: kaspersky.ca, lightbook.org, antivirus-review.com.
- Malwarebytes Premium Security: hearsmart.org, 2-spyware.com, gizmodo.com, antivirus-review.com.
- Avast One (2026 relaunch): newsroom.gendigital.com (19 May 2026), en.wikipedia.org/wiki/Avast_One, macworld.com.
- ESET HOME Security Premium: eset.com, antivirus-review.com.
- CCleaner Professional: ccleaner.io, techbre.com, licendi.com.
- Advanced SystemCare 19/20: codegenes.net, dealarius.com, bestcomputercleaner.com.
- AVG TuneUp / Avast Cleanup: filehorse.com, thehightechsociety.com, gizmodo.com.
- Microsoft PC Manager: windowsforum.com, tutorialpedia.org, techspot.com, codegenes.net.
- Razer Cortex: razer.com/ca-en/cortex/booster, filecroco.com, moosoft.com.
- Process Lasso 19: bitsum.com, legacy.bitsum.com/automation, techspot.com.
- Optimizer roundups: iobit.com, rankite.com (4 roundups, Oct 2026).
