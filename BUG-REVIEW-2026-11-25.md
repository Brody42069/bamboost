# BamBoost v1.2.2 — Bug Review List

**Date:** 2026-11-25 (reviewed while Brody was away)
**Scope:** `~/workspace/bamboost-app/` — Electron 33.4.11, v1.2.2 in `package.json`, ~21,500 lines (`src/main.js` 3,392 lines, renderer `app.js` 3,477 lines, ~90 `src/lib/` modules), plus README feature claims.
**Method:** READ-ONLY. No app file was changed. Five reviewers: one core pass (main/preload/auth/updater/tray/store/score/gaming) + one renderer pass + three `src/lib/` batch passes (security core, system/performance, misc/privacy). Existing test suites re-run (see below). Cross-checked call sites in `main.js` wherever a finding depended on them.
**Rule for this review:** list first, fix only after Brody confirms the list. Nothing in here has been fixed.

## Summary

| Severity | Count |
|---|---|
| Critical | 14 |
| Important | 63 |
| Minor | 72 |
| **Total** | **149** |

**Test results (all pass — which is itself part of the story):**

| Suite | Result |
|---|---|
| `test-auth` | 55/55 pass |
| `test-updater` | 23/23 pass on re-run (builder's run reported 27/27 — count mismatch, tests differ or were trimmed; worth a look, not counted as a finding) |
| `test-tray` | 11/11 pass |
| `verify-v122.mjs` | 22/22 pass |
| `test-telemetry` | clean |

All `src/lib/*.js` modules load under plain node except the three that require Electron at top level (`clipboard.js`, `photos.js`, `tray-menu.js` — expected).

**Overall verdict: v1.2.2 runs and its headline new work (NSIS installer, one-click updater, tray-menu fix, sign-up fix, auth) is sound — but it is not solid yet.** The tests pass because they don't cover the broken paths. Fourteen criticals include whole features that are dead on arrival (Threat Intel Digest, Autopilot digest, canary toggle, fan vendor detection, telemetry notes), an antivirus engine that can never match a signature on any file over 32 MB, a tab-sleep system that suspends tabs but never records it (so AI Mode can never wake them), a RAM advisor that says "starved for RAM" when it measured nothing, a model scanner that can OOM an 8 GB laptop by loading whole 6.5 GB files, secrets stored in plaintext JSON, a shredder that follows symlinks, and a banking "End" that kills all of the user's Edge windows. On top of that, a long tail of honesty-rule violations (freed MB claimed for merely suspending, cleanup bytes counted before deleting, backups reported successful when killed, fixes reported as working when `pnputil` failed) and dead UI promises (quarantine restore after restart, "ask before quarantining", four Control Centre switches that do nothing).

**Suggested fix order:** Criticals first (C5 programs.list and C1 extensions are one-liners with wide blast radius; C2 plaintext secrets and C3 shredder are the safety items). None of the Criticals needs a Brody product decision. Items that *do* need his call are flagged **Brody decision: YES** (6 items, listed again at the bottom).

**Duplicates merged:** `programs.list()` not existing was found independently in three passes (fan detection + telemetry-notes handler) — listed once as C5. The null-score "Protected" mood was found twice — listed once as M20.

---

## CRITICAL (14)

### C1 — `src/lib/extensions.js:33-36` — KNOWN_BAD flags the *real* uBlock Origin and AdBlock as malicious
**What's wrong:** The known-bad list contains `gighmmpiobklfepjocnamgkkbiglidom` (genuine AdBlock) and `cjpalhdlnbpafiamejdnhcphjbkeiagm` (genuine uBlock Origin), verified against the Chrome Web Store / gorhill releases. The note even contradicts itself ("The real uBlock Origin is safe… clones using this ID have been reported") — a clone cannot share the real extension's ID. Effect: Brody's own legitimate blockers are labelled data-stealing/malicious, and disable may be offered for them.
**Fix:** Delete both entries (keep only `noondiphcddnnabmjcihcjfbhfkjmnnp`, unverified here, and only if a real source is cited). A known-bad list must match on ID *and* name/publisher, never ID alone.
**Brody decision:** No.
**Fix applied:** `src/lib/extensions.js` — all three IDs removed from `KNOWN_BAD` (the list is now intentionally empty). The two real ones were verified genuine; the third had no cited source and no Chrome Web Store listing could be found for it, so it failed the review's own "only if a real source is cited" condition. Added an `isKnownBad(id, name)` matcher that requires an ID match *and* a name match when the entry names one, used by both the Chromium and Firefox audits. List date updated to 2026-11-25 with a comment stating the bar for future entries (cited public source + expected name).
**Verified:** Node check `/tmp/check-c1.js` — built a fake Chrome extensions tree with real manifests for uBlock Origin (`cjpalhdlnbpafiamejdnhcphjbkeiagm`), AdBlock (`gighmmpiobklfepjocnamgkkbiglidom`) and the third ID, pointed `LOCALAPPDATA` at it, ran `audit()` — all three come back `knownBad: null`. Result: PASS. (The three IDs still appear once each in a comment explaining why they were removed — not in the list.)
**Status:** fixed

### C2 — `src/lib/store.js:81,85,95-96` — Secrets/tokens stored unencrypted in plaintext JSON
**What's wrong:** `breachMail.apiKey`, `cloudRep.apiKey`, `account.passwordHash/salt/recoveryKeyHash/recoverySalt`, and `session.token` all live in `%APPDATA%\BamBoost\bamboost-data.json`, written with default ACLs, no encryption/DPAPI, no file-permission tightening. Any local process/user that can read the file gets the session token, API keys, and password/recovery hashes (offline-crackable). The export handler in `main.js:3352+` already strips these, proving the authors knew they were sensitive — the at-rest copy was not protected. Same file also holds `clipboardLog` (full wallet addresses, see I47) and `banking.url`.
**Fix:** Encrypt the store (or at least the secret fields) with Windows DPAPI (`CryptProtectData` via a small native/PowerShell bridge) or move secrets to the OS credential store; tighten the file ACL as defence-in-depth.
**Brody decision:** No (security fix; only the method choice is engineering).
**Fix applied:** New `src/lib/secrets.js` + `src/lib/store.js` changes. Electron's built-in `safeStorage` is used — it IS Windows DPAPI (no native dependency, no key to manage). The 7 secret fields (`breachMail.apiKey`, `cloudRep.apiKey`, `account.passwordHash/salt/recoveryKeyHash/recoverySalt`, `session.token`) are decrypted into memory on load and encrypted again on every save, stored as `dpapi:` + base64. Legacy plaintext values load as-is and are migrated to encrypted form on the next save; a value that cannot be decrypted is kept as its ciphertext (never destroyed) and auth fails closed. When DPAPI is unavailable (plain node / no keychain) the file keeps the old format honestly and `store.secretsProtected` reports false. Defence in depth: the userData directory ACL is tightened once per process (Windows only, best-effort) so only the current user can read BamBoost's files — the grant is applied first and inheritance is only stripped if the grant succeeded, so a failed grant can never lock the owner out.
**Verified:** Two node checks. `/tmp/check-c2a.js` (plain node, no DPAPI): `secretsProtected` false, legacy round-trip of all 5 tested secrets intact — PASS. `/tmp/check-c2b.js` (fake safeStorage via AES-GCM stand-in for DPAPI injected through the module cache): all 7 secrets stored as `dpapi:` markers, zero plaintext secrets in the file on disk, full round-trip on reload, and a hand-written legacy plaintext file loads correctly then migrates to encrypted on save — PASS. Existing suite `scripts/test-auth.js` still 55/55 (it loads the real Store).
**Status:** fixed — with a Windows-only caveat: real DPAPI end-to-end (a save on Brody's PC producing a file whose secrets are unreadable without his Windows login) cannot be proven on this Linux VM; the encryption path was proven with a stand-in cipher. Needs Brody's PC to confirm the real DPAPI path works and `secretsProtected` reports true there.

### C3 — `src/lib/shredder.js:26-28,51-62` — Shredder follows symlinks and shreds any path, incl. system files
**What's wrong:** `shredFile` uses `fs.statSync` (follows symlinks) and `fs.openSync(filePath, 'r+')` — a symlink to a document gets its *target's* bytes overwritten with random data, the link is deleted, and the (now destroyed) target file remains; the log claims a clean shred. `shred(store, paths)` has no validation at all: no check the path is user-picked, inside an allowed folder, not a system/Windows path, not a directory. The header claims "it never touches system files" — nothing in the lib enforces that; `main.js:3090` (`shredder:shred`) passes renderer-supplied `paths` straight through after only a count dialog. Also `passes=0` → `passes || PASSES` reports 3 passes while the loop runs 0 times and just deletes.
**Fix:** `lstatSync` + refuse symlinks (or shred the link target only with explicit confirmation); allowlist/denylist (refuse Windows dir, `%APPDATA%\BamBoost`, drive roots); validate `passes` is a positive integer, defaulting explicitly.
**Brody decision:** No.
**Fix applied:** `src/lib/shredder.js` — `shredFile` now uses `lstatSync` and refuses symlinks outright (target bytes are never touched through a link); refuses directories; refuses the Windows folder, drive roots, and BamBoost's own data folder (with one carve-out: the `quarantine` subfolder, which the vault-shred feature legitimately empties). Pass count is validated by `validPasses()` — only a positive integer is believed, anything else falls back to 3, and the log/event record the passes that actually ran.
**Verified:** Node check `/tmp/check-c3.js`, 9/9: real file shreds and disappears; symlink refused with the target file byte-identical afterwards; `passes=0` and `passes=-2` both run 3 passes and the log records 3; directory refused; the store's own data file refused; a file inside the quarantine vault shreds fine; drive root refused. Result: PASS.
**Status:** fixed

### C4 — `src/lib/banking.js:73-91` — "End" kills *all* of the user's Edge windows, and may not kill Chrome at all
**What's wrong:** `end()` always taskkills every `msedge.exe` owned by the user — including unrelated personal Edge windows with unsaved work — even when the banking session used Chrome; and it never taskkills `chrome.exe`, so a Chrome banking session's child processes survive, the throwaway profile dir is still locked, and the `rmSync(profileDir, {recursive:true})` silently fails (caught, "best-effort") — contradicting the header's "Nothing lingers" and the success event "Browser session closed and the throwaway profile was deleted." Also `start()` (`banking.js:59-60`) uses `spawn(browser.exe, args)` with no `error` listener: if the exe is gone, the async `error` event is unhandled and can crash the main process; and `new Promise(async (resolve)=>…)` (line 50) means a rejection inside is unhandled.
**Fix:** Kill only processes whose command line contains this session's `profileDir` (WMI/CIM query), per-browser (`msedge.exe` *or* `chrome.exe` matching the session); verify the profile dir is actually gone before reporting success; add `child.on('error', …)` and drop the `async` executor.
**Brody decision:** No.
**Fix applied:** `src/lib/banking.js` — `start()` is now a plain async function (no `new Promise(async …)` executor); spawn failure is caught via `child.once('error', …)` and returns `{ ok: false, error: 'Could not start …' }` after cleaning up the throwaway profile, instead of crashing the main process. `end()` is now async: it kills only the browser processes whose command line contains this session's profile dir, via a CIM query built by the new exported `profileKillCommand(exe, profileDir)` (per-browser exe from the session — `msedge.exe` or `chrome.exe`), waits for the kill, then deletes the profile and checks it is actually gone. If the profile survives, it returns `{ ok: true, profileRemoved: false, warning }` and logs a warning event instead of claiming deletion. The blanket `taskkill /IM msedge.exe` for every Edge window is gone.
**Verified:** Node check `/tmp/check-c4.js`, 7/7: `start()` on Linux honestly reports the Windows-only limit without crashing; the CIM commands for Edge and Chrome contain the right exe name and the profile-dir `-like` pattern with `Stop-Process` and no `taskkill`; `end()` deletes a real throwaway profile and reports `profileRemoved: true`; `end()` with an undeletable profile (`/proc` entry) reports `profileRemoved: false` with the warning and the dir still there; source contains no async Promise executor and no blanket taskkill. Result: PASS.
**Status:** fixed — with a Windows-only caveat: the CIM kill and the spawn-error path run PowerShell/Edge/Chrome, which do not exist on this Linux VM; the command construction and the profile-verification logic were proven here, but the live kill on a real banking session needs Brody's PC to confirm.

### C5 — `src/lib/programs.js:89` (exports) + `src/lib/fan.js:55` + `src/main.js:1677` — `programs.list()` does not exist; fan vendor detection dead, one handler throws
**What's wrong:** `programs.js` exports only `{ listPrograms }` — there is no `list`. Both callers do `await programs.list()`: in `fan.js` the `TypeError` is swallowed by try/catch, so vendor fan tools (Dell Power Manager, Lenovo Vantage, etc.) are never detected and `controllable` is understated; in `main.js:1677` (`privacy:telemetry-notes` handler) there is no try/catch, so the handler rejects and the telemetry-notes section fails. Compounding it, both callers read `p.name` but entries carry `DisplayName` — even with the export fixed, matches would still fail.
**Fix:** Export a `list` alias (or change callers to `listPrograms()`) AND use `DisplayName` (or normalise to `{name: DisplayName, …}` in `programs.js`).
**Brody decision:** No.
**Fix applied:** `src/lib/programs.js` — `parseUninstallDump` now sets `current.name = current.DisplayName` on every entry (DisplayName kept for the renderer and Time Machine baseline diff); exports now include `list` (alias of `listPrograms`) and `parseUninstallDump` (exported for testing). No caller changes needed — `fan.js:55` and `main.js:1677` already call `programs.list()` and read `p.name`.
**Verified:** Node check `/tmp/check-c5.js` — `programs.list` is a function identical to `listPrograms`; a realistic `reg query` dump parses to 2 entries (system component excluded), each with `name === DisplayName`; fan vendor match on `p.name` finds "Dell Power Manager". Result: PASS.
**Status:** fixed

### C6 — `src/lib/threatdigest.js:45-47` — `digest()` calls a `store.get()` method that does not exist; every digest crashes
**What's wrong:** `const incidents = (store.get('shieldIncidents') || []).slice(-20); const quarantine = (store.get('quarantine') || []);` — `Store` (`src/lib/store.js`) has no `get` method (only `constructor/save/addEvent/eventsInWindow/addImpact/...`). Every call to `threatdigest.digest(store)` throws `TypeError: store.get is not a function`, including the `threatdigest:get` IPC handler (`main.js:2241`). The Threat Intel Digest feature is completely dead.
**Fix:** Use `store.data.shieldIncidents`, `store.data.quarantine` (note: there is no `quarantine` key in store defaults — decide the real source), `store.data.canaryTrips`.
**Brody decision:** No.
**Fix applied:** `src/lib/threatdigest.js` — `digest(store, quarantinedCount)` now reads `store.data.shieldIncidents` and `store.data.canaryTrips` directly. There is no `quarantine` list in the store, so the real source was decided as the vault directory itself: `main.js` gained a `quarantineVaultCount()` helper (counts files in `<userData>/quarantine`) and the `threatdigest:get` handler passes it in; without a count the digest falls back to the engine threat log's quarantine actions minus restores (documented in the code). Also fixed `lastIncident`, which read `.at` — incidents carry `.ts`, so it was always null.
**Verified:** Node check `/tmp/check-c6.js`, 8/8: digest no longer throws; counts correct (2 incidents, 1 canary trip); lastIncident returns the real timestamp; fallback count is 2 quarantined − 1 restored = 1; an explicit vault count of 5 wins; an empty store gives the honest "Nothing has attacked" verdict with no crash; the main.js handler passes the vault count; no `store.get(` call remains in the module. Result: PASS.
**Status:** fixed

### C7 — `src/lib/canary.js:102` (exports) + `src/main.js:583` — Control Centre canary toggle calls a function that doesn't exist
**What's wrong:** `canary.js` exports only `{ plant, disarm, status, isCanary, CANARY_NAME, canaryDirs }` — there is no `arm`. `main.js:583` does `canary.arm().catch(() => {})` when the toggle is enabled, which throws synchronously (`canary.arm is not a function`; `.catch` never runs because no promise is returned). Enabling canaries from Control Centre plants nothing and throws inside profile/toggle application, which is not wrapped in try/catch. The disable branch is also broken: `canary.disarm().catch(...)` — `disarm()` returns a plain object, not a promise, so `.catch` throws `TypeError` (after disarming, so the file removal happens but the handler still errors).
**Fix:** Export an `arm()` (alias for `plant()` returning a promise, or returning `{planted, failed}`), and drop the `.catch` on the sync `disarm()` call in main.
**Brody decision:** No.
**Fix applied:** `src/lib/canary.js` — added async `arm()` (returns `plant()`'s `{ planted, failed }` as a promise) and exported it. `src/main.js` `applyToggle` — the disable branch now calls plain `canary.disarm()` with no `.catch` (it returns a sync object, so `.catch` threw `TypeError` after the files were already removed).
**Verified:** Node check `/tmp/check-c7.js` — `canary.arm` exists and returns a promise; awaiting it plants all 3 tripwire files in a fake home (Documents/Pictures/Desktop); `disarm()` returns a plain object (no `.then`) and removes all 3 files; `main.js` no longer contains `canary.disarm().catch`. Result: PASS.
**Status:** fixed

### C8 — `src/lib/tamper.js:76-78,54` — Tamper Protection never checks the on-disk file or its own baseline hash, so disk tampering is invisible
**What's wrong:** `check()` compares the **in-memory** `store.data.settings` against the backup — never the settings file on disk, and never the `baselineHash` computed in `writeBackup()` (`tamper.js:54`), which is written but never read anywhere. Malware editing `%APPDATA%\BamBoost\bamboost-data.json` directly is undetected until a restart reloads it; conversely any legitimate in-memory change made outside `writeBackup()` is misread as tampering and silently reverted. Related: if the backup JSON is corrupt/missing fields, `backup.settings` can be `undefined` and `check()` restores `store.data.settings = undefined`, breaking the app; and `JSON.parse` of a tampered backup is only caught by the generic catch, with no restore attempted.
**Fix:** Hash the live settings file from disk and compare against `tamper.baselineHash`; validate the parsed backup shape before restoring; treat a corrupt backup as "cannot verify", not as a restore.
**Brody decision:** No.
**Fix applied:** `src/lib/tamper.js` — `check()` now reads `bamboost-data.json` fresh from disk and compares it to the backup with a key-order-insensitive deep comparison (settings + power mode). It verifies the backup file's SHA-256 against the recorded `baselineHash` before trusting it, validates the backup shape, and on a corrupt/edited backup returns "could not be verified" and changes NOTHING (it can no longer restore `settings = undefined`). The engine signature database is deliberately NOT compared or restored — a feed update legitimately rewrites it without refreshing the backup, and restoring it would undo a signature update. `backupPath` is now exported. `src/main.js` — launch now baselines ONLY if no backup exists yet (a re-baseline on every launch would bless a file edited while the app was closed). The backup is also refreshed after every other settings-changing path, so the 30s check can't mistake a legitimate change for tampering: profile apply/clear, temp-toggle set + expiry, power-mode change, import, reset-section, revert-change, agent-guard default mode, and widget close (10 new call sites, 14 total).
**Verified:** Node check `/tmp/check-c8.js`, 11/11: clean check passes; editing only the disk file is detected, restored, and the disk file healed; reordered keys do not false-positive; a corrupt backup and an edited backup both refuse with a clear error and change nothing; the launch gate and all 14 backup-refresh sites are present in `main.js`. Result: PASS.
**Status:** fixed — with an honest limit recorded in the code: the baseline hash lives in the same data file it protects, so it cannot stop someone who deliberately edits the data file, the backup AND the hash together. Detecting that would need a trust anchor outside the data file (e.g. the OS credential store), which is a bigger change.

### C9 — `src/main.js:701` — Scheduled weekly digest calls `threatdigest.get()`, which doesn't exist
**What's wrong:** `threatdigest.js:60` exports `{ digest, CURATED }` only. The `sched-digest` handler calls `threatdigest.get()` and reads `d.headline` (which `digest()` doesn't return either). The surrounding try/catch swallows the error, so the weekly digest silently never fires.
**Fix:** Call `threatdigest.digest(store)` and use its `verdict` field.
**Brody decision:** No.
**Fix applied:** `src/main.js` `sched-digest` handler — now calls `threatdigest.digest(store, quarantineVaultCount())` (the real sync builder, with the real vault count, as fixed in C6), stores the result as `store.data.threatDigest` and saves it, and announces the digest with its real `verdict` text. The dead `get()` call and the nonexistent `headline` field are gone. The on-demand UI path ("This week's digest" button → `threatdigest:get`) was already wired and is untouched.
**Verified:** Node check `/tmp/check-c9.js`, 7/7: the handler's exact code path builds a digest with 3 curated items and the real verdict; `myActivity` counts are correct (1 incident, 3 quarantined); the digest persists to disk; the announcement text is the real verdict; no dead call remains in `main.js`; the UI handler is still wired. Result: PASS.
**Status:** fixed — with one caveat: the Monday 08:00 run itself is schedule-driven, so it can only be proven live on a Monday morning on Brody's PC; the code it runs is proven here.

### C10 — `src/lib/gaming.js:138,149` + `src/lib/tabs.js:155,159` + `src/lib/governor.js:97` + `src/main.js:883,1859,2307` — `suspendOne`/`resumeOne` return a boolean on Windows, but every caller checks `.ok`; sleeps are never recorded
**What's wrong:** `gaming.js:138` — `if (process.platform === 'win32') return suspendWindows(pid);` where `suspendWindows` (L52) returns `!err` (a boolean). The Linux path returns `{ ok: true, method: 'SIGSTOP' }`, and the docstring promises `{ ok, method }`. `governor.js:97` — `if (res.ok) { slept += 1; ... }` — `true.ok` is `undefined`, so **AI Mode / governor presets always report 0 tabs slept and 0 MB freed even though the tabs really were suspended**, `sleptPids` stays empty so AI Mode can never wake them, and the "0 MB freed" proof gets recorded. Same failure in `main.js:883` (auto-sleep loop never records `suspendedRenderers`, never logs the event, and re-suspends the same PIDs every 5 min), `main.js:1859` (`tabs:sleep` handler), and `main.js:2307` (AI Mode stop: `woken` stays 0). Only `sleepmode.js` handles both shapes (`res === true || res.ok`).
**Fix:** Make `suspendWindows`/`resumeWindows` return `{ ok, method }` like the Linux path, or normalise in `tabs.sleepRenderer`/`wakeRenderer`.
**Brody decision:** No.
**Fix applied:** `src/lib/gaming.js` — `suspendWindows`/`resumeWindows` now return `{ ok: true, method: 'NtSuspendProcess'/'NtResumeProcess' }` on success and `{ ok: false, error }` on failure, the same shape as the Linux path (the doc comment on `suspendOne` already promised this). `startBoost` and `stopBoost` were updated to check `.ok` on those results (they previously relied on the bare boolean — an object is always truthy, so without this change every boost would have claimed "suspended" even on failure). `lowerPriority`/`restorePriority` still return plain booleans, as their callers already treat them that way. No caller changes were needed: governor, the auto-sleep loop, `tabs:sleep`/`tabs:wake`, and AI Mode stop all check `.ok`, which now works.
**Verified:** Node check `/tmp/check-c10.js`, 10/10, against a real process: `suspendOne` on a live `sleep` process returned `{ ok: true, method: 'SIGSTOP' }` and the process state really became T (stopped); `resumeOne` returned `{ ok: true, method: 'SIGCONT' }` and it resumed; the same shapes flow through `tabs.sleepRenderer`/`wakeRenderer`; suspending a dead pid honestly returns `{ ok: false, error }`; the Windows helpers contain no bare-boolean return; `startBoost`/`stopBoost` check `.ok`. Result: PASS.
**Status:** fixed — with a Windows-only caveat: the NtSuspendProcess path itself runs PowerShell on Windows, which does not exist here; the object shape and the Linux path were proven live, but the PowerShell call needs Brody's PC to confirm.

### C11 — `src/lib/autopilot.js:33-34,51` — Autopilot digest + cleanup prompt always throw; they read fields that don't exist
**What's wrong:** `const lowDisk = disks.list.find((d) => d.freePct != null && d.freePct < 10);` and `` PC Score ${overview.score != null ? overview.score : ''} ``. `telemetry.getDisks()` returns `{ filesystems, devices, smartAvailable, smart }` — there is no `.list`, and filesystem entries have `available`/`usePct`, not `free`/`freePct`. So `generateDigest()` throws `TypeError` on every call. `getOverview()` has no `score` either, so the digest line would read "PC Score — …" even if it got that far. The two IPC handlers in `main.js:1513,1517` call it with no try/catch (the Sunday interval at `main.js:1065` is caught), so opening the digest rejects. `cleanupPromptDue()` has no caller anywhere (dead export) and throws the same way.
**Fix:** Use `disks.filesystems`, compute free% from `available/size`; compute the score via `score.computeScore()` or drop it.
**Brody decision:** No.
**Fix applied:** `src/lib/autopilot.js` — added `freePctOf()` (free % from the real `available`/`size` fields, falling back to `100 - usePct`); `generateDigest()` now reads `disks.filesystems` and computes the score with `score.computeScore({ overview, disks, defender, startup })` — if nothing could be measured it honestly says "PC Score unknown" instead of printing a blank. `cleanupPromptDue()` uses the same real fields (its returned `disk` is now a real filesystem entry). No IPC-handler changes were needed: the handlers call `generateDigest()`, which no longer throws.
**Verified:** Node check `/tmp/check-c11.js`, 9/9, against real telemetry on this VM: `generateDigest()` builds a digest with "PC Score 78 — 57% CPU, 86% memory." and correct counts (1 threat, 1 action, 2 events in the last 7 days; an old January threat excluded); `cleanupPromptDue()` returns `{ due: false, reason: 'Disk space is fine.' }` without throwing; autopilot-off short-circuits; no dead field reads remain in the module. Result: PASS.
**Status:** fixed

### C12 — `src/lib/ram.js:83` (else branch), gate at `:64` — RAM Advisor says "Your PC is starved for RAM" when it has zero hard-fault data
**What's wrong:** When `withFaults` is empty (`avg === null` — always the case on non-Windows, or if the perf counter fails), both guarded branches are skipped and the else branch fires: a ready verdict of "starved for RAM" with an 'unknown' average. This is the exact opposite of the honesty rule.
**Fix:** If `avg == null`, return `{ ready: false, reason: 'No hard-fault samples were recorded…' }`.
**Brody decision:** No.
**Fix applied:** `src/lib/ram.js` `verdict()` — when `avg == null` (no hard-fault samples at all, always the case off Windows or when the counter fails), it now returns `{ ready: false, reason: 'No hard-fault samples were recorded in N samples over about X days — the Windows memory counter was not available, so RAM pressure cannot be judged. Memory use averaged Y% over the same period.' }` instead of falling through to "starved for RAM" with an 'unknown' average. No fallback verdict was invented from memory % — that would be a guess dressed as a verdict.
**Verified:** Node check `/tmp/check-c12.js`, 4/4: 60 samples with zero hard-fault data → `ready: false` with the no-samples reason and no "starved" text; 60 samples at 2 faults/s → "You don't need more RAM."; 60 samples at 30 faults/s → "starved" with the real average (30, not 'unknown'); 10 samples → the existing day-one not-ready path, unchanged. Result: PASS.
**Status:** fixed

### C13 — `src/lib/modelintake.js:544,551,573` — Model Intake Scanner loads entire multi-GB model files into RAM
**What's wrong:** `const buf = fs.readFileSync(filePath).slice(0, 8 + 1024 * 1024);` (safetensors) and `const full = fs.readFileSync(filePath);` (`.pt` ZIP branch). The point of this feature is 6.5 GB models on an 8 GB laptop at ~90% memory use. `readFileSync` of a whole 6.5 GB file can OOM the app (and the raw-pickle branch right next to it correctly uses bounded `fs.openSync`/`fs.readSync`). The safetensors branch only needs the first bytes anyway.
**Fix:** Read the 8-byte header length first, then read exactly `8 + headerLen` bytes via fd; for ZIPs, read the central directory / stream the pickle member instead of slurping the file.
**Brody decision:** No.
**Fix applied:** `src/lib/modelintake.js` — added bounded fd readers (`readFully` loops on short reads, `readHead`, `readSafetensorsHead`, `extractPickleFromZipFile`) and replaced all three whole-file reads: safetensors now reads the 8-byte length prefix then exactly `8 + headerLen` bytes (up to the 100 MB limit `checkSafetensors` itself enforces — a strict improvement over the old 1 MB slice, which failed legit headers over 1 MB); GGUF reads 4 bytes; the `.pt` ZIP branch walks local headers on disk and reads/inflates ONLY the pickle member, capped at 64 MB compressed and 32 MB inflated (`zlib.inflateRawSync` with `maxOutputLength`). Oversized members are refused honestly ("cannot scan it fully in memory" → unknown, not safe). The old buffer-based `extractPickleFromZip` is kept (exported, still correct for small buffers); the hash (`sha256File`) already streamed. `readFileSync(filePath)` no longer appears anywhere in the module.
**Verified:** Node check `/tmp/check-c13.js`, 9/9, with fixtures built in the check itself: a sparse 6.5 GB safetensors scans `formatOk: true`; a sparse 1 GB GGUF scans `formatOk: true`; a 200 MB header length is refused as invalid; a deflated `.pt` with an `os.system` pickle is flagged `dangerous`; a clean stored `.pt` has 0 dangerous pickle calls; a header claiming a 100 MB compressed member is refused at the 64 MB cap without reading; inflating 40 MB of zeros with a 32 MB cap throws instead of allocating. Peak RSS across all scans: 140 MB (start 61 MB) — the old code would have tried to load 6.5 GB. Result: PASS.
**Status:** fixed — with one note: the "suspicious" level on the big test files came from the provenance check (file sits in a temp folder), not the format check; format verdicts are correct.

### C14 — `src/lib/governor.js:54-55` — Governor's AI-UI detection matches the *server* side of the connection, so AI Mode sleeps the Fooocus tab it promises to keep awake
**What's wrong:** `new RegExp('127\\.0\\.0\\.1:${port}\\s+\\S+\\s+\\S+\\s+(\\d+)').exec(line)` on `netstat -ano` output. A browser→Fooocus line is `TCP 127.0.0.1:52344  127.0.0.1:7865  ESTABLISHED  18244` — the AI port is the *foreign* address, so after it there is only `ESTABLISHED <pid>`, and the regex (which expects two tokens then a PID) never matches the browser's PID. What it *does* match is the server-side line (`TCP 127.0.0.1:7865 … ESTABLISHED <python-pid>`), so `ai.pids` contains the Fooocus Python PID — which is never a renderer. Result: `applyPreset('ai')` sleeps **all** renderers including the AI UI tab, then reports "1 renderer(s) kept awake". The deterministic mechanism described in the header does the opposite of what it claims.
**Fix:** Match the AI port as the foreign (second) address and capture that line's PID.
**Brody decision:** No.
**Fix applied:** `src/lib/governor.js` `aiUiPids()` — both platforms now match the AI port as the FOREIGN (peer) address: Windows `netstat -ano` pattern is `^\s*TCP\s+\S+\s+(127.0.0.1|[::1]):port\s+\S+\s+(\d+)\s*$`, and the Linux `ss -tnp` pattern anchors the port in the 5th (peer) column. The old patterns matched the port as the local address, which is the Fooocus server's own line (Python PID, never a renderer). The server PID is now excluded on both platforms, and so are LISTEN lines and other ports.
**Verified:** Node check `/tmp/check-c14.js`, 13/13 — LIVE: a real fake Fooocus server on 127.0.0.1:7865 plus a real client process holding a connection to it; `aiUiPids()` returned exactly the client (renderer-side) PID and not the server (Python) PID. The shipped Windows pattern (extracted from source and compiled) matches the browser netstat line (captures 18244) and excludes the server line, the LISTEN line, and a line on another port; the shipped ss pattern matches the client line and excludes the server and LISTEN lines. The old pattern was also run against the same lines to confirm the bug it had (matched the server, missed the browser). Result: PASS.
**Status:** fixed — with a Windows-only caveat: the netstat branch itself runs on Windows only; its pattern was proven against real-shaped netstat lines here, but the live `netstat -ano` parse needs Brody's PC to confirm.

---

## IMPORTANT (63)

### I1 — `src/lib/engine.js:225-227` — Files over 32 MB are hashed truncated, so signature matching silently fails on large files
**What's wrong:** `analyzeFile()` reads at most the first 32 MB (`Math.min(st.size, 32*1024*1024)`) then computes SHA-256 over that truncated buffer. Any file >32 MB can never match a signature (hash of a prefix ≠ hash of the file), and the reported `size` is the truncated size. A large malicious file evades the only signature check. Also, if `readSync` throws, the fd is never closed (no `finally`).
**Fix:** Stream the full file for the hash (as `reputation.sha256File` does) and only cap the buffer used for PE/entropy heuristics; close the fd in `finally`.
**Brody decision:** No.
**Fix applied:** `src/lib/engine.js` — `analyzeWithContext` now streams the whole file's SHA-256 via `reputation.sha256File` and passes it (plus the full size) to `analyzeFile` as optional `fullHash`/`fullSize` params; only the PE/entropy buffer stays capped at 32 MB; the fd is closed in a `finally`.
**Verified:** /tmp test vs a reverted pre-fix copy of engine.js — a 33 MB file with a known hash: old code hashed only the first 32 MB and missed the signature (old size 33,554,432); new code matches the signature, reports the full hash and full size 34,603,008. Small-file EICAR check still flags (no regression).
**Status:** fixed

### I2 — `src/lib/engine.js:90-93` — `parsePE()` does unguarded reads that throw on a malformed PE, crashing the whole scan
**What's wrong:** Only `e_lfanew + 24 > buf.length` is checked, then `buf.readUInt16LE(opt)`, `readUInt32LE(opt+16)`, `readUInt32LE(opt+108/92)` run unchecked. A 64-byte `MZ` file with `e_lfanew=40` makes `opt=64`, and `readUInt16LE(64)` throws `RangeError`. `analyzeFile`/`analyzeWithContext` have no try/catch, so one crafted file aborts `quickScan`/`fullScan`.
**Fix:** Wrap `parsePE` in try/catch (return `null` on malformed headers) or bounds-check every read.
**Brody decision:** No.
**Fix applied:** `src/lib/engine.js` — `parsePE` now wraps the parser (renamed inner `parsePEInner`) in try/catch and returns `null` on any malformed header, so `analyzeFile`/`analyzeWithContext` treat the file as not-a-real-executable instead of throwing.
**Verified:** /tmp test vs a reverted pre-fix copy — two crafted malformed PEs (64-byte MZ with e_lfanew=40 and 'PE' present; 128-byte file with truncated optional header): old `parsePE` threw RangeError and old `analyzeWithContext` threw; new `parsePE` returns null and new `analyzeWithContext` returns a result flagging 'not-a-real-executable'. Note: the review's literal I2 example (64-byte MZ, e_lfanew=40, no PE signature) does NOT throw even in old code — the PE-signature check returns null first; the crash needs 'PE\0\0' present, as tested.
**Status:** fixed

### I3 — `src/lib/engine.js:179,322` — Feed hashes are case-sensitive-compared but the feed filter allows uppercase, so fed signatures may never match
**What's wrong:** `updateSignatures` keeps hashes matching `/^[0-9a-f]{64}$/i` (uppercase allowed) and stores them verbatim; `analyzeFile` does `signatures.find((s) => s.sha256 === hash)` where `hash` is always lowercase hex. An uppercase hash from a feed never matches.
**Fix:** Lowercase hashes on ingest in `updateSignatures`.
**Brody decision:** No.
**Fix applied:** `src/lib/engine.js` — `updateSignatures` now maps ingested hashes to lowercase (`{ ...h, sha256: h.sha256.toLowerCase() }`) after the format filter.
**Verified:** /tmp test with a local HTTPS feed serving an uppercase hash, vs a reverted pre-fix copy — old ingest kept the uppercase hash and `analyzeFile` never matched it; new ingest lowercases it and the same file matches the signature.
**Status:** fixed

### I4 — `src/lib/watcher.js:111,~130-145` — Downloads watcher misses files three ways
**What's wrong:** (a) `seen` set is never cleared or expired: a file re-downloaded to the same path after being dismissed is never scanned again. (b) Executable check has **no size-stability check** (unlike models): after a fixed 1.5 s wait it hashes whatever has arrived, so a slow download is hashed partial — partial hash ≠ known-bad hash, and a slow EICAR/malware download is missed. (c) Model check: if the file is still growing after one 3 s re-check it returns with the comment "the next rename event will catch it" — but a download that finishes after that fires no further rename event, so the model is never scanned.
**Fix:** Stability-check executables too (size unchanged across two samples); retry still-growing files on a timer instead of returning; expire `seen` entries (or key them by size+mtime).
**Brody decision:** No.
**Fix applied:** `src/lib/watcher.js` — `seen` is now a Map keyed by `size:mtimeMs` with a 24 h expiry (a re-downloaded file has a new mtime/size, so it is scanned again instead of ignored forever); both executables and models now wait for size+mtime stability across two samples via `_waitStable()` before any scan (executables: 2 s samples, up to ~20 s; models: 3 s samples, up to ~30 s), so a slow download is never hashed partial; a file still growing after the stability window is re-checked on a 30 s timer (`_scheduleRecheck`, one timer per path) instead of being dropped with "the next rename event will catch it". In-flight checks are deduped with a `_pending` set.
**Verified:** Node check `/tmp/check-i4-i5.js` (27/27 incl. I5): a file written in 4 KB chunks every 1 s for ~6 s was scanned only at its full 20,002-byte size with the SHA-256 of the complete file; the same path re-downloaded with new content produced a second finding with the new size/hash; a `.safetensors` file still growing past the old single 3 s re-check was eventually scanned at full size via the retry path. Result: PASS.
**Status:** fixed

### I5 — `src/lib/watcher.js:196-200,210-218` — "Quarantine" doesn't isolate, and restore can clobber
**What's wrong:** Quarantine is a plain `renameSync` into the vault with the original `.exe` extension — the file remains fully executable from the vault folder. Restore does `renameSync(quarantinePath, f.path)` with no check that something now exists at `f.path` (on POSIX it silently overwrites; e.g. a clean re-download with the same name is replaced by the quarantined malware). Same-basename collisions in the vault also collide with no uniqueness handling.
**Fix:** Strip/neutralise the extension on quarantine (e.g. `.quarantined`) and refuse/rename on restore if the destination exists.
**Brody decision:** YES — quarantine format and restore UX are product decisions.
**Brody's decision followed:** quarantine now renames to `.QUARANTINE` (Brody's decided ending, replacing the executable extension where it was), moves the file into a proper vault like real AVs — AES-256-GCM encrypted bytes, metadata in a separate `.json` sidecar, per-item review — and restore never overwrites an existing file. Researched how real AV vaults work (Defender / Avast Virus Chest / Malwarebytes) and matched that standard: renamed so it cannot run, encrypted, metadata kept separately.
**Fix applied:** `src/lib/watcher.js` `quarantine()`/`restore()`/`listQuarantine()` + new `restoreByVaultPath()` — quarantine encrypts the file (AES-256-GCM, fresh IV per file, chunked so big files never load into RAM) into `<userData>/quarantine/<base>.QUARANTINE` with a sidecar holding original path/name, size, SHA-256, finding id, time and issues, then removes the original; the vault key is sealed with Windows DPAPI via Electron `safeStorage` when available, otherwise a local `.vault-key` file (documented honestly in the code as isolation, not a guarantee against a determined local attacker); same-basename collisions get unique names (`evil (2).QUARANTINE`); restore decrypts (verifying the auth tag — a tampered vault file fails and leaves no partial file), verifies the restored size against the sidecar, and REFUSES when a file already exists at the destination; legacy plaintext vault entries still restore via plain move; `listQuarantine()` now returns original path, finding id, hash and encrypted flag per entry and hides sidecars/key files.
**Verified:** Node check `/tmp/check-i4-i5.js` (27/27 incl. I4): a real `.exe` fixture quarantined as `evil.QUARANTINE` with ciphertext bytes (no MZ, not equal to the original), sidecar with correct original/size/SHA-256/finding id; restore over an existing clean re-download refused and left it untouched; restore after the destination was freed returned byte-identical content; same-basename re-quarantine got `evil (2).QUARANTINE`; a vault file with one flipped byte failed restore with no partial file left; `restoreByVaultPath()` restored from the sidecar with the in-memory findings list wiped (post-restart case). Result: PASS.
**Status:** fixed — with a Windows-only caveat: the DPAPI key path runs in the Electron app on Brody's PC; on this Linux VM the fallback local key file was proven. Needs Brody's PC to confirm the DPAPI path seals/unseals the key there.

### I6 — `src/lib/remediation.js:133-139` — `restoreAll()` blindly trusts vault sidecars and overwrites current files
**What's wrong:** It restores **every** vault file to whatever path its `.json` sidecar claims, with no validation that the target is inside Documents/Pictures/Desktop and no backup of the current version. A planted/modified sidecar (or a stale copy) writes an arbitrary file to an arbitrary path, and a file the user has since legitimately recovered is silently overwritten with the older vault copy — including a copy the header admits may itself be post-encryption. No per-file selection, no newer-file check.
**Fix:** Validate `meta.original` is inside a protected folder, skip/confirm when the current file is newer, and back up the current version before overwriting.
**Brody decision:** No for the validation; YES if the restore UX (confirm per file vs all) is changed.
**Brody's decision followed:** restore is now per file, one-by-one — `restoreOne` / `deleteOne` / `keepOne` + `listVault()` for the review UI — not restore-all. `restoreAll()` is kept for compatibility but now runs the same per-file checks and SKIPS anything unsafe or unconfirmed instead of restoring it.
**Fix applied:** `src/lib/remediation.js` — new per-file API: `listVault(store, userDataDir)` (per entry: vault name, original path, quarantine date, size, SHA-256 of the vault copy, current-file exists/size/mtime, `currentNewer` flag, `originalValid`, `hasMeta`), `restoreOne(store, userDataDir, vaultName, { force })` (refuses when the sidecar is missing or names a path outside Documents/Pictures/Desktop; returns `{ needsConfirm: true }` instead of overwriting when the current file is newer than the vault copy; backs the current version up into `<userData>/remediation-backups/` before any overwrite), `deleteOne()` (removes vault copy + sidecar), `keepOne()` (records the keep decision in the store so the UI can show it as reviewed). Vault names are validated against traversal. The AI-searched-answer UI is NOT built here — only the file info it needs is exposed.
**Verified:** Node check `/tmp/check-i6.js` (19/19): `listVault` returned full info incl. correct hash and `currentNewer: true`; `restoreOne` without force returned `needsConfirm` and left the newer file untouched; forced restore backed the current version up first and put the vault copy back; a tampered sidecar pointing at `Windows/System32` was refused and wrote nothing; `restoreAll` skipped the unsafe entry; `deleteOne`/`keepOne`/traversal-refusal/`isInsideProtected` (Documents/Pictures/Desktop yes, Downloads/home-root no) all passed. Result: PASS.
**Status:** fixed

### I7 — `src/lib/recovery.js:116-124,42` — Recycle Bin restore trusts `$I` metadata as an arbitrary-write primitive
**What's wrong:** `parseIFile` takes `originalPath` straight from the `$I` file and `restore()` does `mkdirSync(dirname(dest))` + `renameSync(recyclePath, dest)` with no path validation. A crafted `$I`/`$R` pair planted in `$Recycle.Bin` (any process can write there) makes one-click restore write an attacker file to any path (e.g. Startup folder, System32). Also the collision suffix is only tried once — if `"<name> (restored)<ext>"` also exists, restore overwrites/fails.
**Fix:** Validate the original path (reject system/startup locations, or confirm when outside user folders); loop the suffix until free.
**Brody decision:** No.
**Fix applied:** `src/lib/recovery.js` — new exported `classifyRestorePath(originalPath, ctx)`: inside the user's home folder restores straight away; Windows folder / Program Files trees / user + common Startup folders / the Recycle Bin itself are refused outright; anything else outside home returns `needsConfirm` (the caller must confirm — `restore(item, { confirm: true })`). `restore()` now classifies first, refuses a `$R` path that is not inside a Recycle Bin/Trash folder, and loops the collision suffix (` (restored)`, ` (restored 2)`, … up to 100) instead of trying once.
**Verified:** Node check `/tmp/check-i7.js` (17/17): planted `$I` files pointing at the (fake) Startup folder, System32 and Program Files were all refused and nothing was written there; a planted `$I` outside home needed an explicit confirm and restored only with it; a normal Documents restore worked byte-identical with the `$I` cleaned up; with `dup.txt`, `dup (restored).txt` and `dup (restored 2).txt` all taken, restore landed on `dup (restored 3).txt` without overwriting anything; a crafted item whose `$R` path sat outside any bin was refused. Result: PASS — with a caveat: the Startup/System32 refusal was proven with fake Windows locations under env vars on this Linux VM (the classifier is platform-aware); the live Windows paths need Brody's PC to confirm.
**Status:** fixed
**Rework (2026-11-25 ~07:50 MST — re-review found the first fix incomplete, N18):** the classifier returned `{ok:true}` for anything under home BEFORE checking the dangerous list, and on real Windows Startup lives under home (`%APPDATA%` under `%USERPROFILE%`) — a planted `$I`/`$R` pair restored straight into Startup (proven live by the re-review).
**Fix applied (rework):** `src/lib/recovery.js` `classifyRestorePath` — the dangerous locations (Windows folder, Program Files trees, Startup folders, Recycle Bin itself) are now checked BEFORE the home allow-list. A path under home that is also under a dangerous location is refused. Home allow-list, outside-home `needsConfirm`, and the collision-suffix loop are unchanged; the doc comment now states the dangerous-first order and why.
**Verified (rework):** fresh check `/tmp/rework-i7-check.js` (+ child helper `/tmp/rework-i7-e2e.js`) against a realistic layout — fake home `/tmp/rework-i7/Users/Brody` with APPDATA inside it — 11/11 PASS: Startup/Windows-under-home/Program Files/Recycle-Bin paths refused; normal Documents path allowed; outside-home path needsConfirm; end-to-end planted `$I`/`$R` restore to Startup refused with nothing written to the fake Startup folder; normal Documents restore works byte-identical. `node --check` clean.
**Status (rework):** fixed — with the honest caveat that the live refusal on real Windows Startup/System32 paths still needs one run on Brody's PC.

### I8 — `src/lib/repair.js:197-198` — PowerShell injection via unescaped `fix.service` in `restart-service`
**What's wrong:** `const svc = fix.service || 'bthserv';` then `` `Restart-Service -Name '${svc}' -Force ...` `` — `svc` is interpolated with no escaping (unlike `deviceId`, which goes through `psFor()`, and `fix.name`, which is `'`-escaped in `remove-bt-device`). A `fix.service` containing `'` breaks out of the quoted string into arbitrary PowerShell. `fix` arrives from the renderer via IPC, unvalidated.
**Fix:** Escape `'` the same way (`svc.replace(/'/g, "''")`) or validate against `^[A-Za-z0-9_.-]+$`.
**Brody decision:** No.
**Fix applied:** `src/lib/repair.js` — new `restartServiceCommand()` validates the service name against `^[A-Za-z0-9_.-]+$` and refuses anything else (a name containing a quote is rejected, never interpolated); the command is also `'`-escaped via the shared `psEscape()` helper. `runFix` uses the builder.
**Verified:** Node check `/tmp/check-i8-i18.js` — `restartServiceCommand("bthserv'; Stop-Process -Name explorer -Force; #")` returns `ok: false`; a quote-only name and an empty name are rejected; `bthserv` builds `Restart-Service -Name 'bthserv'`; no unescaped `${svc}` interpolation remains in the file. Result: PASS (30/30 checks overall).
**Status:** fixed — with a Windows-only caveat: the PowerShell call itself runs on Windows only; the validation and command construction were proven here, but the live restart needs Brody's PC to confirm.

### I9 — `src/lib/repair.js:235` — `remove-bt-device` with an empty/missing name disables **all** Bluetooth devices
**What's wrong:** `fixesFor()` returns `{ kind: 'remove-bt-device', ... }` with no `name` field, and `runFix` builds `-like '*${fix.name || ''}*'` — i.e. `**`, matching every Bluetooth device — then disables all of them. The fix is also a disable, not a removal, despite its label.
**Fix:** Refuse when `fix.name` is empty; pass the device name through `fixesFor`; rename the fix to what it does.
**Brody decision:** No.
**Fix applied:** `src/lib/repair.js` — new `disableBtCommand()` refuses an empty/missing name (no more match-everything `**` pattern) and escapes `-like` wildcards (`*`, `?`, `[`, `]`) so a name can only match itself; it also reports failure when no device matches or none could be disabled, instead of always claiming success. `fixesFor()` now passes `name: problem.name` and offers kind `disable-bt-device`, labelled "Disable the Bluetooth device" with a note that it does NOT remove the pairing (Windows has no scriptable unpair — full removal is via Settings > Bluetooth & devices). `runFix` still accepts the old `remove-bt-device` kind as an alias for any saved fix object.
**Verified:** Node check `/tmp/check-i8-i18.js` — empty, blank and null names refused; `My Mouse` builds `-like '*My Mouse*'` with no `**`; `A*B[C?D` builds an escaped pattern (`[*]`, `[[]`, `[?]`); `fixesFor` returns the disable fix with the real name and no `remove-bt-device` entry; no `fix.name || ''` fallback remains. Result: PASS (30/30 checks overall).
**Status:** fixed — with a Windows-only caveat: the PowerShell disable itself runs on Windows only; the refusal, pattern construction and labelling were proven here, but the live disable needs Brody's PC to confirm.

### I10 — `src/lib/repair.js:176-185,219-223` — Snapshot failure doesn't stop destructive fixes, and `pnputil` failures are reported as success
**What's wrong:** `runFix` records a failed capsule snapshot in the log entry but proceeds anyway, breaking the "snapshot-first" promise for driver removal. Worse, `pnputil ... 2>&1 | Out-Null; 'ok'` (rollback-driver, reinstall-driver, reset-usb-hub, remove-bt-device) always prints `'ok'`, so `result.ok` is `true` even when `pnputil`/the disable did nothing. The user is told the fix worked when it didn't — an honesty violation. Related: `rollback-driver` doesn't roll back at all — it uninstalls the current driver and rescans, hoping a previous driver exists in the store; if none does, the device is left driverless. And `uninstall-rescan` only disables+re-enables, despite its name.
**Fix:** Abort (or require explicit override) when the snapshot fails; capture `pnputil` exit codes instead of piping to `Out-Null`; label fixes by what they actually do.
**Brody decision:** No for the error handling; YES if the "roll back" wording/behaviour is to change.
**Fix applied:** `src/lib/repair.js` — (1) `snapshotBlocksFix()` stops every destructive fix (rollback, uninstall-rescan, disable-BT, reset-USB-hub) when the capsule snapshot failed or was never taken, unless the fix carries an explicit `allowWithoutSnapshot: true` override; the log entry records the snapshot error. (2) All `2>&1 | Out-Null; 'ok'` success-masking is gone: reinstall-driver and the rollback steps check `$LASTEXITCODE` and throw on failure; reset-usb-hub counts disabled vs re-enabled hubs and fails if none succeeded or any stayed disabled; disable-BT fails when nothing matched. (3) Real rollback per Brody's 2026-11-25 decision: new `preScanRollback()` + `analyseRollbackStore()` + `parseEnumDrivers()` check the driver store (via `pnputil /enum-drivers` matched on the current driver's original .inf) for an older package of the same driver; if none exists the current driver is left untouched and the error names the closest option (a newer store version, else reinstalling the current driver); if one exists, `pnputil /delete-driver <current> /uninstall` + `/scan-devices` runs and the installed version is verified to have changed before success is claimed. `fixesFor(problem, rollbackInfo)` labels the rollback button from the pre-scan when it is passed in. `uninstall-rescan` is relabelled "Disable and re-enable device" (it never uninstalled anything).
**Verified:** Node check `/tmp/check-i8-i18.js` — snapshot gate blocks all 4 destructive kinds on a failed/null snapshot and blocks nothing on a good snapshot, a safe fix, or an explicit override; `parseEnumDrivers` reads real-shaped `pnputil /enum-drivers` output (4 entries); the pre-scan finds the older `oem45.inf` package for `oem12.inf` and reports no-previous + the correct closest option in both the newer-only and no-sibling cases; version comparison is numeric (`1.2.10 > 1.2.9`); no `Out-Null` success-masking remains in the file; the rollback command deletes the current package, rescans, checks `$LASTEXITCODE` and verifies the new version. Result: PASS (30/30 checks overall).
**Status:** fixed — with Windows-only caveats: `pnputil`/`PowerShell` run on Windows only, so the live delete/rescan/verify sequence and the real pre-scan against Brody's driver store need his PC to confirm. Capsule API gap (reported, not a blocker): `capsule.js` has no per-device API — `snapshot()` backs up the whole store and `restore()` reinstalls ALL of it, with no way to ask "which drivers does this device have in this capsule" — so the rollback pre-scan reads the live driver store, not the capsule. If a per-device capsule lookup is wanted, capsule.js (another worker's I51) would need to record the device→INF mapping at snapshot time.
**Wave-2 wiring (main.js):** `repair:fixes-for` is now async; for error codes 10/31/43 with a deviceId it awaits `repair.preScanRollback(problem.deviceId)` and passes the result to `repair.fixesFor(problem, rollbackInfo)`, falling back to plain `fixesFor(problem)` if the pre-scan throws — so the rollback answer is ready before Brody asks. Verified: `/tmp/verify-wave2.js` (62/62) — handler confirmed to call `preScanRollback`. The live `pnputil` pre-scan still needs Brody's PC.

### I11 — `src/lib/undo.js:96` — Quarantine undo matches by substring, and some quarantine events can never be undone
**What's wrong:** `const f = ctx.downloadsWatcher.findings.find((x) => x.status === 'quarantined' && event.title.includes(x.file));` — a substring match: undoing `Quarantined: app.exe` can match `myapp.exe` first (findings are newest-first) and restore the wrong file — potentially resurrecting malware while the user thinks they restored something else. Conversely, Downloads-watcher quarantines log the title `'File quarantined'` with no filename (`main.js:1371`), so `undoInfo` offers the restore but `performUndo` can never match it.
**Fix:** Store the finding id / quarantine path on the event instead of parsing the title.
**Brody decision:** No.
**Fix applied:** `src/lib/undo.js` — `undoInfo()` now passes `event.findingId` / `event.quarantinePath` through on quarantine events; `performUndo()` matches by finding id first, then by vault path, then — if the finding is gone from memory (e.g. after a restart) — restores straight from the vault via the new `DownloadsWatcher.restoreByVaultPath()` (sidecar-based). If the event names an exact file that cannot be found, it fails honestly instead of falling back to title matching; title-substring matching survives ONLY for legacy events that carry neither field. (Lib side only: `src/main.js` must store `findingId`/`quarantinePath` on the event when it logs a quarantine — see the main.js wiring note in the fix report.)
**Verified:** Node check `/tmp/check-i11.js` (12/12): with `myapp.exe` quarantined after `app.exe` (newest-first, the old substring bug), undoing the `app.exe` event by id restored exactly `app.exe` byte-identical and left `myapp.exe` in the vault; a `'File quarantined'` event carrying only a vault path restored with the findings list wiped (restart case); an unmatched id failed honestly with the file left in the vault; a bare event with no id/path failed honestly; a legacy title-only event still undid via the fallback. Result: PASS.
**Status:** fixed
**Wave-2 wiring (main.js):** `shield:quarantine` now does `ev.findingId = findingId; ev.quarantinePath = res.dest; store.save();` after `addEvent` (addEvent returns the event object); same at `engine:quarantine` with the engine threat-log id and dest — so undo works via `restoreByVaultPath` even for engine-quarantined files with no watcher finding. Verified: `/tmp/verify-wave2.js` (62/62).

### I12 — `src/lib/realbackup.js:71-72,85` — A killed/timed-out robocopy is reported as a successful backup
**What's wrong:** `const code = err ? err.code : 0; const ok = code <= 7;` — when robocopy is killed by the 30-minute timeout, `err.code` is `null` (killed, no exit code), and `null <= 7` is `true` — so `ok` is `true`, `cfg.lastGood = now` is set, and the user is told the backup completed. A backup that never finished becomes the "last good backup".
**Fix:** Treat `err.code == null` (or a timeout/signal) as failure; only accept a numeric 0–7.
**Brody decision:** No.
**Fix applied:** `src/lib/realbackup.js` `runBackup()` (robocopy branch) — success now requires `!killed && typeof code === 'number' && code >= 0 && code <= 7`, where `killed` is set when `err.code == null` or `err.killed`/`err.signal` is present. A killed/timed-out run records a plain-word error ("robocopy was stopped before it finished… cannot be trusted as complete") and never sets `lastGood`; the per-folder result carries `code: null` for a killed run.
**Verified:** `/tmp/check-i-cluster.js` — the exact rule was evaluated for a killed run (`{code: null, killed: true}` → failure), code 0/7 → success, code 8 → failure; and the old expression `null <= 7 === true` was confirmed as the bug mechanism. Live robocopy proof needs Brody's PC (Windows-only path).
**Status:** fixed

### I13 — `src/lib/realbackup.js:129` + verify logic — Verify stamps success-date on failure and fails on legitimately edited files
**What's wrong:** `cfg.lastVerified` is set **before** the match check, so a failed verify still records a "last verified" date. And verification compares the backed-up file's hash against the **current** original — a file legitimately edited after backup fails verification even though the backup is perfect ("VERIFY FAILED… backup may be damaged").
**Fix:** Only stamp `lastVerified` on a match; compare against the hash recorded at backup time (or compare restored copy to the backup file itself).
**Brody decision:** No.
**Fix applied:** `src/lib/realbackup.js` — new `recordFingerprints()` (bounded, 100 files) hashes a sample of the files just backed up into `cfg.backupFingerprints` (`"<folder>/<rel>" → SHA-256`) on every successful run; `verifyRestore()` now prefers fingerprinted files and compares the restored copy against the backup-time fingerprint (never the current original), stamps `lastVerified` ONLY on a match, and returns `verifiedAgainst: 'backup-time-fingerprint'`. Backups made before this fix have no fingerprints: they verify by restore integrity (restored copy hashes identically to the backed-up file), labelled `verifiedAgainst: 'backup-file-only'`, and a fingerprint is recorded for that file so the next verify is strict. A failed verify leaves `lastVerified` untouched.
**Verified:** `/tmp/check-i-cluster.js` end-to-end (Linux cp fallback, HOME redirected to a temp dir) — backup records fingerprints for every backed-up file; verify PASSES after the original is legitimately edited post-backup; verify FAILS after the backup file itself is corrupted and `lastVerified` does not move; legacy (no-fingerprint) backup verifies as `backup-file-only` and gains a fingerprint. Live robocopy-path proof needs Brody's PC.
**Status:** fixed

### I14 — `src/lib/rescue.js:61,90`, `src/lib/crash.js:97`, `src/lib/behavioral.js:89,129,202` — Empty results are misreported as "could not read"
**What's wrong:** All do bare `JSON.parse(stdout)`; when there are zero events / zero shadow copies, PowerShell's `ConvertTo-Json` emits an empty string and `JSON.parse('')` throws, so the catch returns `available: false, reason: '…unreadable'`. A clean PC with no recent errors or no shadow copies is told the logs couldn't be read instead of "nothing found". (`agentguard.js` already handles this correctly with `JSON.parse(stdout || '[]')`.)
**Fix:** Parse `stdout || '[]'` / `'null'` as appropriate in each.
**Brody decision:** No.
**Fix applied:** `src/lib/rescue.js` (both `recentErrors` and `reliability`), `src/lib/crash.js` (`recentCrashes`), `src/lib/behavioral.js` (`writeSnapshot`, `listShadowCopies`, `commandLinesFor`) — all five sites now parse `JSON.parse(stdout || '[]')`, following the `agentguard.js` pattern, so empty output (zero events / zero shadow copies) returns "nothing found" instead of throwing into the "unreadable" error path.
**Verified:** Node check `/tmp/check-i8-i18.js` — `JSON.parse('' || '[]')` yields `[]`; no bare `JSON.parse(stdout)` remains in any of the three files and `behavioral.js` has exactly 3 guarded parses. Result: PASS (30/30 checks overall).
**Status:** fixed — with a Windows-only caveat: the empty-output path only occurs on Windows (the functions return early off Windows), so seeing a clean PC report "nothing found" instead of "couldn't be read" needs Brody's PC to confirm live.

### I15 — `src/lib/rescue.js:54,84`, `src/lib/crash.js:74` — `days` is interpolated into PowerShell with no numeric validation
**What's wrong:** `$start = (Get-Date).AddDays(-${days || 7})` — `days` arrives from the renderer via IPC (`crash:recent`, rescue handlers) and is never coerced/validated — a non-numeric string is PowerShell injection.
**Fix:** `const d = Number(days); if (!Number.isFinite(d)) …` before interpolating.
**Brody decision:** No.
**Fix applied:** `src/lib/rescue.js` and `src/lib/crash.js` — new shared `validDays(days, fallback)` (exported for testing) coerces with `Number()`, rejects non-numbers, empty/blank strings, negatives and values over 3650, and returns the fallback for a missing value; invalid input returns an honest "must be a number between 0 and 3650" error instead of reaching PowerShell. No raw `${days}` interpolation remains in either file.
**Verified:** Node check `/tmp/check-i8-i18.js` — 10 crafted values rejected in both modules (`"7'); evil #"`, `abc`, `NaN`, `Infinity`, `-3`, `99999`, `1e999`, empty, blank, `7; Remove-Item`); legitimate values pass (`'7'` → 7, `30`, missing → fallback, `0` → 0). Result: PASS (30/30 checks overall). (The check itself caught one miss on the first run — `Number('')` is `0` — and the validator was tightened to reject empty/blank strings before re-running green.)
**Status:** fixed — with a Windows-only caveat: the PowerShell call itself runs on Windows only; the validation was proven here, but the live call with a validated value needs Brody's PC to confirm.

### I16 — `src/lib/selfheal.js:62,70` — Leak detection fires far earlier than documented, and auto-restart acts on it
**What's wrong:** Header says leak = "+50% over ≥2 hours, ending above 500 MB", but the code requires only `hours < 1` to skip and scales the threshold: `growth >= LEAK_GROWTH * (hours / LEAK_MIN_HOURS)` — at 1 hour, +25% growth flags a "leak". A browser legitimately growing 25% in an hour can trigger the auto-restart rule (`restartLeakingBrowser` in main).
**Fix:** Enforce `hours >= LEAK_MIN_HOURS` and unscaled `growth >= LEAK_GROWTH`.
**Brody decision:** No.
**Fix applied:** `src/lib/selfheal.js` `detectLeaks()` — the window gate is now `hours < LEAK_MIN_HOURS` (2h, was 1h) and the threshold is the unscaled `growth >= LEAK_GROWTH` (50%, was scaled down with the window). The `perHour > 50` MB/h guard is unchanged.
**Verified:** Node check `/tmp/check-i8-i18.js` against synthetic 5-minute samples — +25% in 1h does NOT flag (the old code flagged it); +50% in 2h DOES flag (growthPct 50); +50% in 1.5h does NOT flag; +60% in 2h flags; flat memory does not. Result: PASS (30/30 checks overall).
**Status:** fixed

### I17 — `src/lib/health-report.js:20,52-57` — First-run report can fail outright, and its "fixed" list is asserted, not verified
**What's wrong:** `run()` does a bare `Promise.all([...10 telemetry calls])` with no fallback — one rejecting call fails the whole first-run report instead of showing "Not available" per metric. And `fixed` is a static list ("Started BamShield real-time Downloads monitoring…") — `run()` starts nothing and never checks the watchers actually started, so the report can claim protection that isn't running.
**Fix:** `Promise.allSettled` with per-metric fallbacks; only list actions actually verified as running.
**Brody decision:** No.
**Fix applied:** `src/lib/health-report.js` `run(store, verified)` — all 10 telemetry calls now run under `Promise.allSettled` with per-metric fallbacks (failed overview → null, failed lists → unavailable), so one failing call shows "Not available" for that metric instead of killing the report; score/mood/coach are each guarded too. The `fixed` list is no longer static: it only names protections verified as running — Downloads monitoring and folder-guard from the new optional `verified` parameter (main.js owns the watcher instances), plus an installed-programs baseline and a driver-capsule snapshot checked in the store where they are actually recorded. When nothing can be verified, `fixed` is empty and `fixedNote` says so plainly.
**Verified:** Node check `/tmp/check-i8-i18.js` (LIVE, real telemetry) — with `getOverview` stubbed to throw, the report still builds with 8+ findings, CPU and PC Score "Not available"; with nothing verified `fixed` is `[]` with the `fixedNote`; with `verified` + a programs baseline + a capsule record, `fixed` has exactly those 4 verified items; with only Downloads verified, exactly 1 item. Result: PASS (30/30 checks overall).
**Status:** fixed — with one wiring note: the `health-report:run` handler in `src/main.js` (another worker's file) currently calls `healthReport.run(store)` with no second argument, so until it passes `{ downloadsMonitoring: !!downloadsWatcher, folderGuard: !!folderGuard }`, the watcher items will honestly stay unlisted and `fixed` will only ever name the store-verified baseline/snapshot items.
**Wave-2 wiring (main.js):** done — `health-report:run` now passes `{ downloadsMonitoring: !!downloadsWatcher, folderGuard: !!folderGuard }`, so verified watcher protections can be listed. Verified: `/tmp/verify-wave2.js` (62/62).

### I18 — `src/lib/respguard.js:80-96` — Priority restore is lossy and mid-range CPU never decays the hog counter
**What's wrong:** (a) If `restorePriority` fails, `hot.delete(p.pid)` still runs — the process stays Below Normal forever with no retry and no log entry. (b) A process at 20–60% CPU (between `CALM_CPU` and `HOG_CPU`) neither increments nor resets `entry.count`, so two 60%+ spikes hours apart count as "2 consecutive samples" and trigger a downgrade, contrary to the documented rule. (c) Restore always sets Normal (32), even if the process was originally High/Above Normal — a legitimate priority is silently lost.
**Fix:** Only delete the entry after a successful restore (retry otherwise); reset `count` on a below-threshold sample; record the original priority before lowering.
**Brody decision:** No.
**Fix applied:** `src/lib/respguard.js` — (a) on a failed restore the entry is KEPT (a `restore-failed` action is logged once, then retried on the next calm sample) instead of being deleted; (b) a mid-range sample (between `CALM_CPU` 20% and `HOG_CPU` 60%) now resets `entry.count` to 0, so two spikes hours apart no longer count as consecutive; (c) new `currentPriority()` reads the process's real priority before lowering (Windows priority number via wmic, Linux nice value via `ps`) and `restorePriority(pid, original)` puts that exact value back — Normal/nice 0 is only the fallback when the original could not be read, and the log entry says so (`restoredToFallback`).
**Verified:** Node check `/tmp/check-i8-i18.js` (LIVE, real `sleep` processes + `renice`/`ps`) — a nice-10 process lowered after 2 hog samples records `originalPriority: 10` and restores to 10 (not 0/Normal), with no action on the next calm tick; a 90% → 40% → 90% sequence does NOT act (streak broken), while 90% → 90% after the reset does; killing a lowered process makes the calm tick log `restore-failed`, and two further hog samples produce no fresh `lowered` action, proving the entry was retained for retry. Result: PASS (30/30 checks overall).
**Status:** fixed — with a Windows-only caveat: the wmic priority read/restore path runs on Windows only; the Linux `ps`/`renice` path and all three behaviours were proven live here, but the Windows priority numbers need Brody's PC to confirm.

### I19 — `src/lib/governor.js:97`, `src/lib/sleepmode.js:56,61`, `src/lib/aimode.js`, `src/main.js:2541,3014` — "Freed MB" is claimed for *suspending* a process; suspended memory is not freed
**What's wrong:** `freedMB += p.memMB` on suspend; `NtSuspendProcess`/`SIGSTOP` freezes a process, its RSS stays resident. The code reports the pre-suspend RSS as "MB freed" and banks it as measured impact via `addImpact('ramFreedMB', …)`. Only `aimode`'s `ramFreedMB` (before/after *available* memory) is a real measurement.
**Fix:** Report suspended RSS as "suspended (memory still held)" and only claim freed MB from a measured before/after available-memory delta.
**Brody decision:** No.
**Fix applied:** Libs only (main.js untouched, other worker owns it). `src/lib/governor.js` `applyPreset()` now returns `suspendedMB` (sum of slept renderers' RSS) plus `freedMB` = measured `max(0, afterAvailMB − beforeAvailMB)` via `si.mem()` (usually 0), with `beforeAvailMB`/`afterAvailMB` and a note spelling out that the paused memory is still held. `src/lib/sleepmode.js` `sleep()` returns the same pair (`suspendedMB`, measured `freedMB`); the stored entry keeps both. `src/lib/aimode.js` `start()` now sets `session.suspendedMB` from the governor and `session.freedMB` to the governor's measured delta only; its step text says "N tab(s) slept (X MB paused, still held in memory; Y MB freed, measured)". `session.ramFreedMB` (whole-session before/after available memory) is unchanged and remains the real freed figure.
**Verified:** `/tmp/check-i-cluster.js` against a real ~500 MB renderer process — governor: slept=1, suspendedMB=502, freedMB=0, process state really T (stopped) then woken; sleepmode with two 100 MB instances: suspendedMB=200, freedMB=0. No freed total anywhere now includes suspended RSS.
**Status:** fixed — main.js wiring still needed (see fix-worker's report): `governor:apply` handler (~line 2559) and `sleep:sleep` handler (~line 3037) still display `res.freedMB` as "MB freed" and call `addImpact('ramFreedMB', res.freedMB)`; they must use `res.suspendedMB` in the text and only bank `res.freedMB` when it is non-null (and not add suspendedMB to any freed total). The `aimode:start` handler already uses the real `session.ramFreedMB`.
**Wave-2 wiring (main.js):** done — `governor:apply` and `sleep:sleep` now report `${suspendedMB} MB paused (still held in memory)` and only `addImpact('ramFreedMB', res.freedMB)` when `freedMB != null`; suspended MB is never banked as freed. (`standby:purge` untouched — genuinely freed memory.) Verified: `/tmp/verify-wave2.js` (62/62).

### I20 — `src/lib/governor.js:76-97` — Governor's MB numbers are 1024× too small (KiB treated as bytes)
**What's wrong:** `groupBrowsers` divides `memRss` by 1024², assuming bytes. That is correct for `telemetry.getProcesses()` (which converts to bytes) but `governor` feeds it raw `si.processes()` output, where `memRss` is **KiB** (verified in the installed `systeminformation` source: Windows `memRss: Math.floor(WorkingSetSize / 1024)`; `ps` RSS is KiB on Linux/macOS). So a 500 MB renderer shows as ~0.5 MB and `freedMB` is ~1000× understated. (Note: `telemetry.js:165`'s own `× 1024` conversion is correct — the bug is only the mixed-unit call site.)
**Fix:** Have `applyPreset` use `telemetry.getProcesses()` like every other caller, or normalise units in `groupBrowsers`.
**Brody decision:** No.
**Fix applied:** `src/lib/governor.js` `applyPreset()` — normalises units at the call site instead of switching sources: raw `si.processes()` entries are mapped to `memRss * 1024` (KiB → bytes) before `groupBrowsers()`. Deliberately NOT switched to `telemetry.getProcesses()`: it strips the `params` field that `groupBrowsers` needs to recognise renderers (`--type=renderer`), so switching would have silently stopped the governor sleeping anything at all. The reason is recorded in a code comment.
**Verified:** `/tmp/check-i-cluster.js` — a real 500 MB renderer process (513,532 KiB RSS) slept by the governor reports suspendedMB=502 (the old code would have reported ~0.5). 
**Status:** fixed

### I21 — `src/lib/cleanup.js:149-150` (also `:130`, `:140`) — Cleanup reports bytes as "freed" *before* deleting; failed deletes still count
**What's wrong:** `else { freed += st.size; fs.rmSync(full, { force: true }); deletedFiles += 1; }` — and the directory branch adds `before.bytes` before `rmSync`. If `rmSync` throws (file in use, permission), the `catch` records an error but `freed`/`deletedFiles` were already incremented. The reported "freed" total overstates reality.
**Fix:** Only add to `freed` after a successful delete (or re-measure free space after).
**Brody decision:** No.
**Fix applied:** `src/lib/cleanup.js` `deleteItems()` — all three branches (Recycle Bin/Trash, Firefox cache, plain files/dirs) now call `rmSync` FIRST and only add to `freed`/`deletedFiles` after it succeeds; a failed delete records an error and counts nothing. The Recycle Bin branch is now per-entry try/catch (a failure no longer aborts the remaining locations), and the Firefox branch now records its errors instead of silently swallowing them.
**Verified:** `/tmp/check-i-cluster.js` (code-order checks) plus a behavioural test in a private mount namespace (`unshare -rm`, read-only bind mount): `deleteItems(['temp'])` on a folder with a deletable 1,024-byte file and a locked 2,048-byte file in a read-only directory returned `freed=1024, deletedFiles=1` with the locked file still present and an error recorded — the old code would have reported 3,072.
**Status:** fixed

### I22 — `src/lib/storage.js:41-42` — `hiberfil.sys` / `pagefile.sys` sizes are always "not present" (Windows drive-letter path bug)
**What's wrong:** `fileSizeMB(path.join(sysRoot, 'hiberfil.sys'))` with `sysRoot = process.env.SystemDrive || 'C:'`. `path.join('C:', 'hiberfil.sys')` is `'C:hiberfil.sys'` (drive-relative, no backslash) on Windows, so `statSync` fails and both sizes come back `null` — the UI then wrongly says "hiberfil.sys is not present — hibernation is already off."
**Fix:** `path.join(sysRoot + '\\', 'hiberfil.sys')` or `` `${sysRoot}\\hiberfil.sys` ``.
**Brody decision:** No.
**Fix applied:** `src/lib/storage.js` `systemFiles()` — the drive root is now normalised to end with a backslash (`sysRoot.endsWith('\\') ? sysRoot : sysRoot + '\\'`) before joining, so the paths built are `C:\hiberfil.sys` / `C:\pagefile.sys`.
**Verified:** `/tmp/check-i-cluster.js` — the fixed construction yields `C:\hiberfil.sys` and the source uses the backslash normalisation; `systemFiles()` honestly reports Windows-only off Windows. Honest caveat: on this VM's Node 24, `path.win32.join('C:', 'hiberfil.sys')` already yields `C:\hiberfil.sys`, so the defect as described could NOT be reproduced here (it may depend on the Node/Electron version) — the fix guarantees the correct path on every version, but the live read of real hiberfil/pagefile sizes still needs Brody's PC to confirm.
**Status:** fixed — with the live-confirmation caveat above

### I23 — `src/lib/hardware.js:133,141,145` — Hardware trust check crashes on the BIOS date; Baton Drop detection is dead
**What's wrong:** `const biosDate = info.BiosDate ? new Date(info.BiosDate) : null;` … `', released ' + biosDate.toISOString().slice(0, 10)`. `ConvertTo-Json` serialises the WMI `ReleaseDate` DateTime as `"/Date(…)/"`, which `new Date()` cannot parse (a raw WMI datetime string fails too). `biosDate` is an Invalid Date (truthy), so `toISOString()` throws `RangeError` and `check()` rejects — the whole screen fails. Even if it didn't throw, `getTime()` is `NaN`, so `batonOld` is always false.
**Fix:** Parse `/Date(ms)/` (or the WMI `yyyymmddhhmmss` form) into a real Date before comparing/formatting.
**Brody decision:** No.
**Fix applied:** `src/lib/hardware.js` — new exported `parseBiosDate()` handles `/Date(ms)/` (with optional offset), raw WMI `yyyymmddhhmmss…` strings, ISO strings and bare ms numbers, returning null (never an Invalid Date) when unparseable; `check()` uses it, so `toISOString()` can no longer throw and `batonOld` compares a real date.
**Verified:** Node check `/tmp/check-i23-i55a.js` (10 checks) — `/Date(1610716800000)/`, the offset form, raw WMI `20210115000000.000000+000` and ISO all parse to the right date; garbage/null/empty → null; a 2021 BIOS now gives batonOld=true (was always false), a 2024 BIOS false; the old `new Date("/Date(...)/").toISOString()` was shown to throw RangeError. Result: PASS.
**Status:** fixed — with a Windows-only caveat: the parser was proven against real-shaped WMI/ConvertTo-Json strings here; the live WMI value on Brody's PC still needs to be seen once to confirm which of the two shapes his BIOS date arrives in.

### I24 — `src/lib/startup.js:104` — Disabling a startup entry silently changes its registry type (REG_EXPAND_SZ → REG_SZ)
**What's wrong:** The rename always writes `REG_SZ`, even when the original was `REG_EXPAND_SZ` (e.g. `%ProgramFiles%\…` stops expanding) or `REG_DWORD`. Disable/enable corrupts the value's meaning. Related: `parseRegQuery` (`startup.js:48`) only recognises `REG_SZ|EXPAND_SZ|DWORD`, so `REG_MULTI_SZ`/`REG_BINARY` entries are silently invisible.
**Fix:** Capture the original type in `parseRegQuery` and pass it to `reg add /t`.
**Brody decision:** No.
**Fix applied:** `src/lib/startup.js` — `parseRegQuery` now recognises REG_SZ, REG_EXPAND_SZ, REG_DWORD, REG_MULTI_SZ, REG_BINARY, REG_QWORD and captures each entry's `type` (also surfaced in `list()` output and the disable backup); `setRegistryEnabled` writes the value back with its original type (`/t <type>`; REG_BINARY values are de-spaced for `reg add`); `parseRegQuery` exported for testing.
**Verified:** Node check `/tmp/check-i23-i55a.js` — a real-shaped `reg query` dump with all six types parses to 6 entries (was 3) with correct types; source confirms the `reg add` call uses the parsed type, not a hardcoded REG_SZ. Result: PASS.
**Status:** fixed — with a Windows-only caveat: the parse was proven here but `reg` itself does not exist on this VM, so the live disable/enable round-trip on a real REG_EXPAND_SZ entry needs Brody's PC to confirm.

### I25 — `src/lib/aimode.js:115,119`, `src/lib/gaming.js:93-95,129` — AI Mode / Boost Mode "restore" sets priority to Normal, not the original; nothing ever records the original
**What's wrong:** Both headers promise original priorities are recorded and restored. No code records them (there is no read of the current priority anywhere). A process that was High/AboveNormal before the session is permanently demoted to Normal afterwards.
**Fix:** Record each target's current priority class before changing it (e.g. `si.processes()` `priority` / `Get-Process PriorityClass`) and restore that value.
**Brody decision:** No.
**Fix applied:** New `src/lib/gaming.js` `getPriority(pid)` (Windows: `(Get-Process -Id …).PriorityClass`, validated against the six real class names; Linux: `ps -o ni=` nice value) and `restorePriority(pid, original)` (restores the recorded class/nice; falls back to Normal / nice 0 only for sessions saved before recording existed). `startBoost()` records `originalPriority` on every target before lowering it; `stopBoost()` restores it. `src/lib/aimode.js` records `originalPriority` via `gaming.getPriority()` for every lowered background process and every raised AI process, and `stop()` restores each to its recorded value (fallback Normal only when none was recorded), with the step text updated to say "restored to its original priority".
**Verified:** `/tmp/check-i-cluster.js` against real processes — `getPriority` reads the real nice value; `startBoost` records `originalPriority: 10` on its target and `stopBoost` restores it (final nice = 10). Sandbox limit, stated plainly: this container lacks CAP_SYS_NICE, so even as root a renice to a *lower* nice value is EPERM — a restore to nice 0 honestly returns false here; on Windows the PriorityClass restore (the real path, `Get-Process … .PriorityClass = 'High'`) has no such block, but the live Windows round-trip still needs Brody's PC to confirm.
**Status:** fixed — with the Windows live-confirmation caveat above

### I26 — `src/lib/sleepmode.js:71-88,89-95,61` — Sleep Mode wake/remove leave processes suspended with no record
**What's wrong:** `sleep()` suspends *all* instances of an exe but records only the first PID; `wake()` resumes only `entry.pid`, so the other instances stay frozen. `remove()` deletes the list entry without waking anything — the app stays suspended forever with no way back from the UI. `tick()` also re-sleeps fresh instances without ever adding their PIDs to the entry.
**Fix:** Store all suspended PIDs per entry; `wake()` and `remove()` must resume all of them (resume on remove, or refuse to remove while sleeping).
**Brody decision:** No.
**Fix applied:** `src/lib/sleepmode.js` — entries now store `pids: [...]` (all suspended PIDs; `pid` kept as the first one for backward compatibility). New shared `resumeAll(entry)` resumes every recorded pid (legacy single-`pid` entries still work). `wake()` resumes all of them and reports how many woke; `remove()` is now async and WAKES all copies before deleting the entry (it returns `wasSleeping` + `resumed` + a note when some copies had already exited); `tick()` adds freshly re-slept PIDs to `entry.pids` (and their memory to `suspendedMB`) instead of losing them.
**Verified:** `/tmp/check-i-cluster.js` with two real copies of one exe — sleep suspends both (both state T), entry holds both PIDs, wake resumes both (resumed=2, both state S), re-sleep + remove() wakes both and deletes the entry, and tick() adds a third instance's PID to the entry. Note for the main.js owner: `remove()` is now async (it must resume first); the `sleep:remove` handler already returns its value, so Electron resolves the promise — no handler change needed, but the UI should use the returned `resumed` count.
**Status:** fixed
**Wave-2 wiring (app.js):** done — the `sleep:remove` click handler now uses the returned `resumed` count (and `note` when present) in a toast, e.g. "2 sleeping copies of chrome.exe resumed." Verified: `/tmp/verify-wave2.js` (62/62) — renderer confirmed to read `r.resumed`.

### I27 — `src/lib/modelintake.js:210-216` (`case 0x81`) — Pickle scanner's NEWOBJ handler pops the operands in the wrong order; dangerous calls missed
**What's wrong:** `const cls = stack.pop(); stack.pop();` with the comment "pops class, args". NEWOBJ pops *args* first, then the class — so `cls` actually receives the args and the real class is discarded. A `NEWOBJ` invoking a dangerous callable is never flagged (and an args-string matching a dangerous name could false-positive). (NEWOBJ_EX at `:219` and REDUCE at the `0x52` case pop in the correct order.)
**Fix:** `stack.pop(); const cls = stack.pop();`
**Brody decision:** No.
**Fix applied:** `src/lib/modelintake.js` `case 0x81` (NEWOBJ) — now pops args first, then the class, matching NEWOBJ_EX/REDUCE and the pickle spec.
**Verified:** /tmp test vs a reverted pre-fix copy — crafted pickle (GLOBAL os.system, EMPTY_TUPLE args, NEWOBJ, STOP): old code flagged only GLOBAL and missed NEWOBJ; new code flags `NEWOBJ:os.system`. Benign NEWOBJ (collections.OrderedDict) stays clean (no false positive); REDUCE path still flags.
**Status:** fixed

### I28 — `src/lib/modelintake.js:436,544` — Legit safetensors files with headers over 1 MB are falsely flagged "not a real safetensors file"
**What's wrong:** `checkSafetensors` rejects when `8 + headerLen > buf.length`, but `scanModel` only reads `8 + 1024*1024` bytes. Any model whose header exceeds 1 MB (many-tensor models) fails validation even though it is perfectly valid — a false "suspicious" verdict on a clean file.
**Fix:** Read the 8-byte length first, then read exactly `8 + headerLen` bytes (see also C13).
**Brody decision:** No.
**Fix applied (2026-11-25, incidental to the C13 fix):** the C13 rewrite reads the 8-byte length first and then exactly the header (up to 100 MB) via `readSafetensorsHead`, so the 1 MB cap is gone and headers over 1 MB validate correctly.
**Verified:** re-review 2026-11-25 (RE-REVIEW-CRITICALS-2026-11-25.md) — safetensors headers up to 100 MB now read properly.
**Status:** fixed.

### I29 — `src/lib/gameopt.js:~196-208` — GTA V settings are never actually changed; the XML regex doesn't match the file's format
**What's wrong:** `applyXmlEdits` uses `new RegExp('(<${s.tag}>)([^<]*)(</${s.tag}>)', 'i')`. GTA V's `settings.xml` uses self-closing attribute form (`<ShadowQuality value="2" />`), not `<ShadowQuality>2</ShadowQuality>`, so the regex never matches, `changes` stays empty, and `apply()` reports "Your settings already match this target — nothing changed" when nothing was even attempted.
**Fix:** Handle the `value="…"` attribute form (and verify the Elden Ring XML shape the same way — its format was not verifiable from this code).
**Brody decision:** No.
**Fix applied:** `src/lib/gameopt.js` — `applyXmlEdits` now tries three forms per tag: GTA V's attribute form `<Tag value="2" />` (double- and single-quoted), then Elden Ring's element-text form `<Tag>LOW</Tag>`. Elden Ring's shape was verified from the web (Steam/Nexus posts of real GraphicsConfig.xml files: `<ShadowQuality>LOW</ShadowQuality>` etc., element text — the old regex already handled it). Also found while verifying: the real file is UTF-16 (its own declaration says so), so `apply()` now detects the UTF-16LE byte-order mark, decodes it, and writes it back UTF-16LE — without this, no Elden Ring edit could ever match. Replacement uses a function replacer so preset values can't be misread as `$` patterns.
**Verified:** Node check `/tmp/check-cluster-i29-i51.js` — a real-shaped GTA V settings.xml (all four tags `value="2"`) now changes to `value="0"` with 4 changes reported (was 0 + false "already match"); single-quoted attributes work; `ShadowQualityX` does not false-match; a real-shaped Elden Ring file changes `MAX` → `LOW`; end-to-end `apply()` on a UTF-16LE Elden Ring file changes it and writes it back still UTF-16LE with the BOM intact. Result: PASS (part of 100/100).
**Status:** fixed — with a Windows-only caveat: the regexes were proven against real-shaped files here, but the live edit on Brody's actual GTA V / Elden Ring files needs his PC to confirm.

### I30 — `src/lib/gameopt.js:63` — Minecraft "low" preset caps FPS at 120 while promising a 144 FPS target
**What's wrong:** `{ key: 'maxFps', low: '120', balanced: '120', gentle: '260' }` — `presetFor` picks `low` for target ≥ 144, then writes `maxFps=120` — the setting itself prevents reaching the target the user just picked.
**Fix:** `low` (and arguably `balanced`) should be `'260'` (unlimited) or ≥ the target.
**Brody decision:** No.
**Fix applied:** `src/lib/gameopt.js` — Minecraft `maxFps` is now `'260'` on low AND balanced (balanced picks targets 90–143, so its old 120 cap blocked those too); gentle was already 260. Companion correction, required to make this fix real: the old map's Minecraft keys were not the file's keys at all (`graphics`, `clouds`, words like `fast`/`minimal` that the game cannot parse), and the line editor only matched `=` while options.txt is colon-separated (`maxFps:120`) — so no Minecraft edit ever landed. The map now uses the real keys/values (Minecraft Wiki): `graphicsMode` 0=Fast/1=Fancy, `particles` 0=All/1=Decreased/2=Minimal, `renderClouds`/`entityShadows` true/false, and `applyLineEdits` matches `=` or `:` while keeping the separator the file used.
**Verified:** Node check `/tmp/check-cluster-i29-i51.js` — a real-shaped options.txt (`maxFps:120`, colon form) at target 144 now reads `maxFps:260`, `renderDistance:6`, `graphicsMode:0`, `particles:2`, with no `key=value` lines appended. Result: PASS (part of 100/100).
**Status:** fixed — with a Windows-only caveat: proven against a real-shaped options.txt here; the live edit on Brody's actual Minecraft file needs his PC to confirm. (Note: on Minecraft 1.21.11+ `graphicsMode` is replaced by `graphicsPreset`; the key is still written, but the newest client may ignore it — see N5.)

### I31 — `src/lib/gameopt.js:~160-180` — Game-optimiser appends missing keys at end-of-file, in the wrong INI section
**What's wrong:** A key not found anywhere is appended to the end of the file, landing in whatever section happens to be last. Fortnite's `sg.*` keys belong under `[ScalabilityGroups]`; appended elsewhere the game ignores them (or another section misreads them), while the UI reports them as changed.
**Fix:** Insert missing keys under the correct section header, or don't append keys the file doesn't already contain.
**Brody decision:** No.
**Fix applied:** `src/lib/gameopt.js` — both halves. `applyLineEdits` now (a) matches `key=value` and `key:value` lines, keeping the file's own separator; (b) inserts a missing key under its section heading when the map names one — Fortnite/Valorant `sg.*` under `[ScalabilityGroups]`, Rocket League keys under `[SystemSettings]` (both verified against real files); a missing section heading is created at the end of the file so the key still lands under its own heading; (c) a missing key with NO known section is reported in a new `skipped` list and never appended — `apply()` returns it in the record and says so plainly instead of claiming a change. Exported `applyLineEdits`/`applyXmlEdits` for testing.
**Verified:** Node check `/tmp/check-cluster-i29-i51.js` — a real-shaped Fortnite GameUserSettings.ini with a trailing `[OtherSection]` gets missing `sg.FoliageQuality=0` inserted under `[ScalabilityGroups]` (before `[OtherSection]`), existing keys edited in place; a section-less missing key (LoL `Shadows`) is skipped with the file byte-identical. Result: PASS (part of 100/100).
**Status:** fixed — with a Windows-only caveat: proven against real-shaped INI files here; the live Fortnite/Valorant/Rocket League edit needs Brody's PC to confirm.

### I32 — `src/lib/debloat.js:102-108` — Debloat's removal guard checks the *name* but deletes by *packageFullName*
**What's wrong:** The safety check validates `name`, but the destructive command uses `packageFullName` — a mismatched pair (renderer bug or tampered IPC arg) would remove a package that was never checked. The name is also interpolated into a PowerShell single-quoted string with no escaping.
**Fix:** Verify `packageFullName` belongs to `name` (e.g. starts with `name + '_'`) or re-derive it from `list()`; escape/parameterise the argument.
**Brody decision:** No.
**Fix applied:** `src/lib/debloat.js` — new exported `isMatchingPackage(name, packageFullName)`: the full name must be exactly the checked name or start with `name + '_'` (a real PackageFullName is `<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>`), and may only contain the characters a real PackageFullName can contain (`^[A-Za-z0-9][A-Za-z0-9._-]*$`). `remove()` runs the dictionary check and this check before the platform gate (so a bad pair is refused anywhere, not only once PowerShell runs), and still doubles any `'` before interpolating, as defence in depth.
**Verified:** Node check `/tmp/check-cluster-i29-i51.js` — matching pair passes; a Store full name passed with the BingNews name, a `BingNewsEvil` prefix-without-underscore, and a quote-injection full name are all refused; `remove()` with a mismatched pair returns the refusal. Result: PASS (part of 100/100).
**Status:** fixed — with a Windows-only caveat: the guard logic was proven here; the live `Remove-AppxPackage` call itself runs on Windows only and needs Brody's PC to confirm end to end.

### I33 — `src/lib/hibernate.js:36` — Hibernation-availability check passes even when hibernation is in the "not available" list
**What's wrong:** `const hibernateOk = /hibernate/i.test(out) && !/not available/i.test(out.split('\n').find((l) => /hibernate/i.test(l)) || '');` — `powercfg /a` puts "not available" in a *section header* line, not on the `Hibernate` line itself, so the second test never matches — `hibernateOk` is true whenever the word "hibernate" appears anywhere, including only under "not available".
**Fix:** Split the output at the "not available" header and test which section contains `Hibernate`.
**Brody decision:** No.
**Fix applied:** `src/lib/hibernate.js` — new exported `parseHibernateAvailable()` splits `powercfg /a` output at the "not available" section header and reports Hibernate available only if it sits in the available section (and not under "not available"); `availability()` uses it.
**Verified:** Node check `/tmp/check-i23-i55a.js` — real-shaped powercfg output with Hibernate under "not available" → false (the old logic said true on the same output, shown), Hibernate under available → true, no "not available" section → true, Hibernate absent → false. Result: PASS.
**Status:** fixed — with a Windows-only caveat: proven against real-shaped `powercfg /a` output here; the live output on Brody's PC needs one run to confirm.

### I34 — `src/lib/coach.js:177-189` — BamCoach says "Everything looks healthy" when it measured nothing
**What's wrong:** The all-good card fires whenever no rule matched — including when `overview`, `disks`, `startup`, etc. were all `null`/unavailable, so no rule *could* match. It also asserts "CPU, memory, disk and startup all look normal" in that case.
**Fix:** Track whether any input was actually measurable; when nothing was, return "couldn't check" instead of all-good.
**Brody decision:** No.
**Fix applied:** `src/lib/coach.js` `evaluate()` now builds a `measured` list (CPU, memory, disk, startup, processes, battery, temperature — each only when its input was actually present). When no rule matched and `measured` is empty, it returns a `could-not-check` card ("BamCoach couldn't check your PC right now — no telemetry was available…") instead of all-good. When something was measured, the all-good card names exactly what was checked ("CPU, memory, disk, startup, processes look normal").
**Verified:** `/tmp/check-i-cluster.js` — `evaluate({})` and `evaluate()` with all-null inputs both return the single `could-not-check` card (no "Everything looks healthy"); with real measurements present it still returns `all-good` naming the measured areas. Existing `test-telemetry` suite still passes (its Coach section shows all-good on real telemetry).
**Status:** fixed

### I35 — `src/lib/focus.js`, `src/main.js:2226-2240` — Focus Mode never ends automatically, despite saying "It ends automatically"
**What's wrong:** `focus:start` writes `store.data.focusState = { until, … }` and the event log says "It ends automatically" — but nothing anywhere checks `until` or calls `focusAssist(false)` on a timer (verified: `focusState` is only read by the `focus:status` handler). Notifications stay muted until Brody ends it by hand, including across restarts.
**Fix:** Add an interval (and a startup check) that calls `focusAssist(false)` once `Date.now() > until`.
**Brody decision:** No.
**Fix applied:** `src/main.js` — new `checkFocusExpiry()` (reads `store.data.focusState.until`; once passed it calls `focus.focusAssist(false)`, clears the state, saves, and logs an event), run every 60 seconds via `setInterval` and once at startup in `app.whenReady()` (catches a timer that already expired while the app was closed).
**Verified:** `/tmp/verify-wave2.js` (62/62) — code checks for the function, the 60 s interval and the startup call, plus a live drive of the expiry path with the real `focus` lib: an expired state is cleared and saved (on this Linux VM `focusAssist(false)` honestly returns `{ok:false, error:'Focus Assist is a Windows feature.'}` and the state is still cleared).
**Status:** fixed — the live Windows un-mute needs Brody's PC to prove.

### I36 — `src/lib/controlcentre.js:405` — "Disk cleanup is recommended" badge toggles the wrong feature
**What's wrong:** The badge's `id` is `startupStaging`, so acting on it flips startup staging, not cleanup.
**Fix:** Point the badge at a cleanup action/id.
**Brody decision:** No.
**Fix applied:** `src/lib/controlcentre.js` (`recommended()`) — the "Disk cleanup is recommended" badge now carries `id: 'diskCleanup', action: 'cleanup'` instead of `id: 'startupStaging'`; a comment records that disk cleanup is a manual Cleanup-page action with no Control Centre toggle to point at, which is why the badge previously borrowed the wrong id.
**Verified:** Node check `/tmp/check-i23-i55a.js` — `recommended()` with 10% disk free returns the disk badge with id `diskCleanup` and action `cleanup`, and no disk-cleanup badge carries `startupStaging` (that id now appears only on the catalogue entry and the real startup-staging badge). Result: PASS.
**Status:** fixed — note: the renderer currently renders recommended badges as text only and never acts on the badge id, so nothing in the UI flips a switch from a badge today; if the badge should take Brody to the Cleanup page, that is a renderer change (another worker's files).
**Wave-2 wiring (app.js):** done — `renderCcRecommended` now renders an "Open Disk Cleanup" button on badges with `action === 'cleanup'`, which does `showPage('performance'); loadCleanup();`. Verified: `/tmp/verify-wave2.js` (62/62).

### I37 — `src/lib/energy.js:55` — Energy report's battery max capacity is always undefined (typo)
**What's wrong:** `battery = { …, maxCapacity: b.maxcapacity, … }` — `systeminformation`'s field is `maxCapacity` (capital C; cf. `telemetry.js` and `battery.js`, which use it correctly).
**Fix:** `b.maxCapacity`.
**Brody decision:** No.
**Fix applied:** `src/lib/energy.js:55` — `b.maxcapacity` → `b.maxCapacity` (the field `systeminformation` actually returns, as `battery.js` already uses).
**Verified:** Node check `/tmp/check-i37.js` — end-to-end `batteryReport()` with a fake `powercfg` on PATH (writes a real-shaped XML report), platform forced to win32, and `systeminformation.battery` stubbed to return maxCapacity 50000: the report returns `battery.maxCapacity: 50000` (old code: undefined) and parses the app energy line. Result: PASS.
**Status:** fixed — with a Windows-only caveat: proven with a stubbed battery object; the live `si.battery()` value on Brody's PC still needs one run to confirm.

### I38 — `src/lib/aimode.js:58` — AI process "memMB" is computed from a percentage, so it's ~0
**What's wrong:** `memMB: Math.round((p.mem || 0) / 1024 / 1024)` — `si.processes()` `mem` is % of memory, not bytes — dividing a percentage by 1024² gives ~0 MB for every AI process found.
**Fix:** Use `p.memRss` (KiB → `/ 1024`).
**Brody decision:** No.
**Fix applied:** `src/lib/aimode.js` `findAiProcesses()` — `memMB` is now `Math.round((p.memRss || 0) / 1024)` (memRss is KiB, so /1024 gives MB).
**Verified:** `/tmp/check-i-cluster.js` — a real Fooocus process holding ~200 MB reports memMB=201 (the old formula would have reported ~0).
**Status:** fixed

### I39 — `src/lib/controlcentre.js` catalogue (`aiTabSleep`, `aiStandbyPurge`, `aiPriorityBoost`, `standbyReclaimer`); `src/lib/aimode.js:start()`; `src/main.js:2285-2300` — Four Control Centre switches are dead; nothing reads them
**What's wrong:** `aimode:start` calls `aimode.start()` unconditionally — it always purges standby, always sleeps tabs, always boosts priority — and no code anywhere reads `settings.aiTabSleep`, `settings.aiStandbyPurge`, `settings.aiPriorityBoost`, or `settings.standbyReclaimer` (verified: zero references outside the catalogue and the store default). Flipping them changes nothing, including "Automatic when RAM is tight", which has no consumer at all. (`main.js:582-591`'s `applyToggle` comment assumes "other toggles are read live from the store by their feature code" — false for these four.)
**Fix:** Gate each AI Mode step on its setting, and implement (or remove) the standby-reclaimer `auto` mode.
**Brody decision:** YES — wire them or remove them from the Control Centre is a product call.
**Fix applied:** All four wired up, per Brody's 2026-11-25 decision. `src/lib/aimode.js` — `start(settings)` now takes the settings object; each step is gated (`aiSettingOn()`: an explicit `false` is off, anything else on, matching the store defaults where all three ship on): standby purge skipped when `aiStandbyPurge` is off, tab sleep skipped when `aiTabSleep` is off, both priority steps skipped when `aiPriorityBoost` is off — each skipped step is recorded in the session with `skipped: true` and a plain-word reason, and `session.settingsApplied` records what was applied. With no settings object at all, every step runs exactly as before. `src/lib/standby.js` — new `maybeReclaimAuto(settings, store)` implements the auto mode: runs ONLY when `standbyReclaimer === 'auto'`, ONLY when RAM is actually tight (available < 15% of total or < 1 GB, via exported `isRamTight()`), at most once an hour (cool-down persisted on the store), and always returns an honest `{ran, skipped, reason, freedMB}` — never a silent purge. `src/lib/controlcentre.js` — new exported `aiModeSettings(store)` helper returning the four values (missing keys default to on / `'ai'`) for the callers to pass in.
**Verified:** `/tmp/check-i-cluster.js` — `aimode.start()` with all three switches off: all 4 steps skipped, 0 tabs slept, 0 processes lowered/raised; all on: all steps run; no settings: old behaviour preserved; `maybeReclaimAuto` never purges on 'manual'/'ai', reports "not tight" (1,975 MB / 25% available) on this VM, and `isRamTight` is tight at 500 MB of 8 GB and not tight at 4 GB of 8 GB; `aiModeSettings()` returns the four switches and defaults correctly.
**Status:** fixed — main.js wiring still needed (see fix-worker's report): `aimode:start` handler (~line 2312) must pass the settings (`aimode.start(controlcentre.aiModeSettings(store))`) and its confirm dialog should list only the steps that will actually run; the 5-minute background loop (~line 788, self-heal/RAM sampling) must call `standby.maybeReclaimAuto(store.data.settings, store)` when `standbyReclaimer === 'auto'` (and log/announce its result); the live Windows purge itself (PowerShell NtSetSystemInformation) still needs Brody's PC to prove.
**Wave-2 wiring (main.js):** done — `aimode:start` now passes `controlcentre.aiModeSettings(store)` to `aimode.start()` and its confirm dialog lists only the steps that will actually run (honest "will change nothing" text when all are off); the 5-minute background loop calls `standby.maybeReclaimAuto(store.data.settings, store)` when `standbyReclaimer === 'auto'`, logging an event + impact and announcing `standby:auto` when it runs. Verified: `/tmp/verify-wave2.js` (62/62). The live Windows purge itself still needs Brody's PC to prove.

### I40 — `src/lib/ram.js:64` + header comment — RAM Advisor claims to need "a week of data" but answers after ~4 hours
**What's wrong:** The verdict is ready at 50 samples; at the stated 5-minute sampling that is ~4 hours, while the user-facing reason text says "needs a week of real usage". The gate counts samples, never the time span.
**Fix:** Gate on the sample time span (≥ 7 days) or change the copy to match the real gate.
**Brody decision:** No.
**Fix applied:** `src/lib/ram.js` — the not-ready reason and the header comment now say the advisor needs "about 4 hours of samples (50 samples, one every 5 minutes)" instead of "a week of real usage". The gate itself (50 samples) is unchanged — the wording was fixed to match the real gate, not the other way round.
**Verified:** `/tmp/check-i-cluster.js` — `verdict()` on 10 samples returns not-ready with the new "about 4 hours of samples" reason, and no "needs a week" wording remains in ram.js.
**Status:** fixed

### I41 — `src/lib/storage.js:65-70` — OneDrive "Free up space" freed-bytes will read ~0 even when it worked
**What's wrong:** `freedBytes` is a before/after `dirSize()` delta, but `dirSize` sums *logical* file sizes, and a OneDrive placeholder still reports its full logical size after unpinning — so a successful unpin of gigabytes shows ~0 bytes freed. (Also capped silently at 20,000 files.)
**Fix:** Measure the drive's free-space delta before/after, or allocated size, instead of logical size.
**Brody decision:** No.
**Fix applied:** `src/lib/storage.js` — `freeUpSpace()` now measures the DRIVE's free space before vs after via new exported `driveFreeBytes()` (`fs.statfsSync().bavail * bsize`); `freedBytes = max(0, freeAfter − freeBefore)`, with `measuredBy: 'drive-free-space'` and `freeBeforeBytes`/`freeAfterBytes` in the result (`beforeBytes`/`afterBytes` kept as aliases of the same free-space numbers). File counting is now a separate `countFiles()` that returns `{files, truncated}` and the result flags `countTruncated` with a plain-word note when the walk stopped at the 20,000-file cap (the freed figure is unaffected — it comes from drive free space, not the walk). `dirSize()` (now only used internally) also returns its truncation flag instead of silently stopping.
**Verified:** `/tmp/check-i-cluster.js` — `driveFreeBytes('/tmp')` returns a real positive number; `countFiles` on a 20,005-file directory returns `{files: 20000, truncated: true}` and on a small directory `truncated: false`; the source no longer computes freed bytes from a logical dirSize delta; `freeUpSpace` honestly reports Windows-only off Windows. The live OneDrive unpin measurement still needs Brody's PC (attrib +U is Windows-only).
**Status:** fixed — with the live-OneDrive confirmation caveat above

### I42 — `src/lib/miccam.js:41-43` — PowerShell injection via `capability`
**What's wrong:** `const base = `HKCU\\…\\ConsentStore\\${capability}`;` then `$base = '${base}' …` — `capability` is interpolated inside a single-quoted PowerShell string with no escaping. A value containing `'` breaks out and executes arbitrary PowerShell (BamBoost runs with the user's privileges; admin if elevated). Today `main.js` only calls `allHistory()` (hardcoded `microphone`/`webcam`), so this is latent, not directly IPC-reachable — but `accessHistory()` is exported and one future caller away from a command-execution hole.
**Fix:** Allowlist `capability` to `microphone|webcam` (and `location` if ever added) and reject anything else before building the script.
**Brody decision:** No.
**Fix applied:** `src/lib/miccam.js` — new exported `ALLOWED_CAPABILITIES = ['microphone', 'webcam', 'location']` (location is a real ConsentStore capability too); `accessHistory()` rejects anything not on the list before the platform check or the PowerShell string is built, so no crafted value can ever reach the command.
**Verified:** Node check `/tmp/check-cluster-i29-i51.js` — `accessHistory("microphone'; Remove-Item C:\\ -Recurse -Force; '")` is rejected as an unknown capability; `microphone` and `location` pass the allowlist and fail only on the Windows platform gate. Result: PASS (part of 100/100).
**Status:** fixed — with a Windows-only caveat: the live registry read runs on Windows only and needs Brody's PC to confirm.

### I43 — `src/lib/privacy.js:65-72` — `setConsent()` has no allowlist; it *is* IPC-reachable
**What's wrong:** `main.js:1662` (`privacy:set-consent`) passes renderer-supplied `capability` straight through with no validation (the dialog shows it verbatim). A crafted `capability` containing `\..\` segments can write a `Value` to an arbitrary subkey under the ConsentStore tree. (`value` itself is correctly validated to `Allow|Deny`.)
**Fix:** Same allowlist as I42 (`CAPABILITIES` already exists at line ~20 — use it).
**Brody decision:** No.
**Fix applied:** `src/lib/privacy.js` — `setConsent()` and `readConsent()` both reject any capability not in the existing `CAPABILITIES` list (`microphone`, `webcam`, `location`) before building the registry path, so a crafted name with `..\` segments can no longer write (or read) outside the ConsentStore tree. The check runs before the platform gate.
**Verified:** Node check `/tmp/check-cluster-i29-i51.js` — `setConsent('microphone\\..\\webcam', 'Allow')` and `readConsent('webcam\\..\\..\\Run')` are both rejected as unknown capabilities; `setConsent('microphone', 'Allow')` passes the allowlist and fails only on the Windows platform gate. Result: PASS (part of 100/100).
**Status:** fixed — with a Windows-only caveat: the live registry write runs on Windows only and needs Brody's PC to confirm.

### I44 — `src/lib/photos.js:105-115` + `src/lib/installers.js:45-56` — Delete functions take any path, no checks
**What's wrong:** `const st = fs.statSync(p); fs.rmSync(p, { force: true });` — no check that `p` is an image/installer, was in the scanned folder (`Pictures` / `Downloads` / `Desktop`), is a file (not a directory/symlink), or is not a system file. `main.js:2051` (`photos:delete`) and `:2126` (`installers:delete`) pass renderer-supplied `paths` through after a count-only dialog. A tampered/compromised renderer (or a future caller) can permanently delete arbitrary files — these bypass the Recycle Bin by design.
**Fix:** In each lib, re-validate every path against the scan that produced it (extension + parent dir + `lstatSync().isFile()` + refuse symlinks), and return an error for anything else.
**Brody decision:** No.
**Fix applied:** `src/lib/photos.js` + `src/lib/installers.js` — each module now remembers its last scan (resolved path → size at scan time, plus the scanned root/folders). `deleteFiles()` refuses a path that was not found by that scan, has the wrong extension, sits outside the scanned folder(s), is a symlink or not a real file (`lstatSync`), or changed size since the scan (swapped in after the scan) — and with no scan in the session it refuses everything with "run the scan first". Legitimately scanned files still delete exactly as before.
**Verified:** Node check `/tmp/check-cluster-i29-i51.js` (photos driven with a stubbed Electron `nativeImage`) — delete with no scan refused; a same-content photo from outside the scanned folder refused and left intact; a symlink to a scanned file refused with the target intact; a file changed after the scan refused; a genuinely scanned duplicate still deletes. Same battery for installers (outside-scan exe, symlink, changed-size exe all refused; scanned installer still deletes). Result: PASS (part of 100/100).
**Status:** fixed.

### I45 — `src/lib/contextmenu.js:66-74,76-83` — Disable ignores its own Windows-own guard and backup is lossy
**What's wrong:** (a) `disable(key)` never checks `WINDOWS_OWN` (defined line 33, only used for *display* at line 59), despite the header "It never touches handlers belonging to Windows itself" — the Defender-scan handler (`{a2a9545d-…}`) can be disabled via `main.js:2143`. (b) Backup stores only the default value (`{key, defaultValue}`); `reg delete key /f` deletes the key *and all subkeys/other values*. `restore()` only recreates the default value, so a handler with extra values/subkeys is permanently degraded. (c) `list()` (line 53) parses handler names with `/^[A-Za-z0-9 _.'\-()+]+$/gm` — names containing `{}` (i.e. most CLSID-named handlers), `&`, `#`, `@`, or non-ASCII are silently missed, so the audit is incomplete. (d) The `Desktop` scope (`HKCR\DesktopBackground\Shell`) lists shell *verbs*, not ContextMenuHandlers — disabling one deletes a shell command (e.g. Display settings), not a handler.
**Fix:** Enforce `WINDOWS_OWN` in `disable()`; back up the full key (`reg export` or recursive read) and restore from that; parse `reg query` output by key paths, not a name allowlist; drop or correct the Desktop scope.
**Brody decision:** No.
**Fix applied:** `src/lib/contextmenu.js` — (a) `disable()` now enforces the Windows-own guard (new exported `isWindowsOwned(clsid, name)`, checked against the handler's default value and name) and refuses to disable the Defender-scan handler or any other Windows handler; it also refuses any key outside the known scopes (new exported `isInScope`). (b) Backup is now a full `reg export` of the whole key (every value and subkey) captured before the delete — no backup, no delete — and `restore()` puts it back with `reg import`; legacy default-value-only backups still restore via the old path. (c) `list()` parses `reg query` output by full `HKEY_…` key paths, so handlers named with `{}`, `&`, `#`, `@` or non-ASCII are no longer missed. (d) The Desktop scope is now `HKCR\DesktopBackground\shellex\ContextMenuHandlers` (real handlers) instead of `…\Shell` (shell verbs).
**Verified:** Node check `/tmp/check-cluster-i29-i51.js` — Defender CLSID and Defender handler name both test Windows-owned; out-of-scope keys refused by `disable()`/`restore()` before any registry access; the key-path parser finds CLSID-named, `&`/`#`/`@` handlers in a realistic `reg query` dump; a full-key backup survives the JSON round-trip main.js stores it in and `restore()` accepts its shape; source confirmed the guard and the `reg export` both run before `reg delete`, and the old name-pattern regex is gone. Result: PASS (part of 100/100).
**Status:** fixed — with a Windows-only caveat: the `reg query`/`export`/`delete`/`import` calls themselves run on Windows only; the live disable-and-restore round-trip (including that a restored handler comes back with its subkeys) needs Brody's PC to confirm, as does the corrected Desktop-background scope listing real handlers.
**Rework (2026-11-25 ~07:50 MST — re-review found the first fix incomplete, N23):** `WINDOWS_OWN` stored Previous Versions and `{90AA3A4E…}` in UPPERCASE while `isWindowsOwned()` lowercases the input before the Set lookup — those two could never match, so only the Defender CLSID was protected (proven live by the re-review with a stubbed reg.exe: disabling Previous Versions proceeded to reg export + delete).
**Fix applied (rework):** `src/lib/contextmenu.js` `WINDOWS_OWN` set — the two uppercase entries are now lowercase (`{596ab062-b4d2-4215-9f74-e9109b0a8153}`, `{90aa3a4e-1cba-4233-b8bb-1a8ce0b6d1e5}`), matching the existing lowercasing lookup. `isWindowsOwned()` itself unchanged.
**Verified (rework):** fresh check `/tmp/rework-i45-check.js` — 39/39 PASS: all 3 entries return true in UPPERCASE, lowercase, and mixed case, by CLSID and by handler name; non-Windows CLSID returns false; end-to-end with a stubbed `reg` on PATH (platform forced to win32), `disable()` on Previous Versions, `{90AA3A4E…}`, and Defender each refuses with zero `reg export`/`delete` calls; positive control (non-Windows CLSID) disables normally with exactly one export + one delete. `node --check` clean.
**Status (rework):** fixed — with the honest caveat that a live reg round-trip on real Windows registry keys still needs Brody's PC.

### I46 — `src/lib/extensions.js:44-70,124-145` — Disabled extensions still appear as active; disable has no path check
**What's wrong:** `disableChromium(dir)` renames `<id>\<version>` to `<version>.bamboost-disabled` *inside the same id folder*. On the next `audit()`, `chromiumExtensions()` re-reads that folder (`readdirSync(idDir)`, versions filtered only by `!v.startsWith('.')`) and reads its `manifest.json`, so the "disabled" extension is listed again as installed/active. Also `disableChromium`/`enableChromium` do `renameSync(dir, …)` with no containment check that `dir` is under a browser `Extensions` folder — any renderer-supplied path can be renamed.
**Fix:** Skip names ending `.bamboost-disabled` in the audit (and record disabled state from the suffix); validate `dir` is under the known Chrome/Edge Extensions roots.
**Brody decision:** No.
**Fix applied:** `src/lib/extensions.js` — the audit now reads `.bamboost-disabled` version folders and lists them with `disabled: true` (and `disabledPath`), with `dir` set to the original path so `enableChromium(dir)` can reverse it — instead of listing them as installed/active. New exported `isUnderExtensionsRoot(dir)` requires the path to be exactly `<User Data>\<Default|Profile N>\Extensions\<id>\<version>` under the Chrome or Edge roots (same roots the audit reads); `disableChromium`/`enableChromium` refuse anything else, refuse a folder with no `manifest.json`, and refuse an already-disabled path. `enableChromium` also accepts the disabled path itself.
**Verified:** Node check `/tmp/check-cluster-i29-i51.js` against a fake Chrome extensions tree — audit lists the extension active, disable renames the folder, re-audit lists it `disabled: true` (not active) with `dir` as the original path, enable restores it, re-audit lists it active again; disable/enable on a path outside the extensions folders and on a folder with no manifest are both refused. Result: PASS (part of 100/100).
**Status:** fixed.
**Rework (2026-11-25 ~07:50 MST — re-review found the first fix incomplete, N24):** `norm()` lowercases the path on win32, but the code then compared `parts[0] === 'Default'` and `parts[1] === 'Extensions'` (capitalised) — `'default' !== 'Default'`, so no path could ever pass and extension disable/enable was dead on Windows (fails closed; proven by the re-review under a win32 platform override).
**Fix applied (rework):** `src/lib/extensions.js` `isUnderExtensionsRoot()` — the profile/Extensions comparisons now lowercase the parts before comparing (`parts[0].toLowerCase() === 'default' || /^profile \d+$/.test(parts[0].toLowerCase())`, `parts[1].toLowerCase() === 'extensions'`). The 4-part shape check and roots check are unchanged.
**Verified (rework):** fresh check `/tmp/rework-i46-check.js` with win32 semantics forced and fake Chrome/Edge trees — 25/25 PASS: `isUnderExtensionsRoot()` true for Chrome `Default`, Chrome `Profile 1`, Edge `Default`, and mixed-case `PROFILE 2`; `disableChromium()` renames the version folder and `enableChromium()` renames it back (manifest intact; enable also works via the disabled path); out-of-root, 3-part, and 5-part paths still refused; second disable of an already-disabled folder refused. `node --check` clean.
**Status (rework):** fixed — with the honest caveat that disable/enable against Brody's real Chrome/Edge `User Data` folders still needs a live check on his PC (proof ran on Linux with a win32 platform override and fake trees; backslash separators on real Windows were not part of this proof).

### I47 — `src/lib/clipboard.js:28-29` + `src/main.js:764` — Wallet-address detector is over-broad, and full addresses are logged in plaintext
**What's wrong:** The Litecoin regex class contains a literal space, so `L <26 chars>` can match; the Solana regex `/\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/` matches ANY 32–44-char base58-like string. `main.js:764` then persists `{kind, address, text: addr.address}` to `store.data.clipboardLog` (plaintext JSON, see C2) and the full address is sent to the renderer. A copied password that happens to look base58 is mislabelled a wallet address and stored on disk.
**Fix:** Tighten Solana to a real address check (and Litecoin: remove the space); log only kind + timestamp + a truncated/first-last-chars fingerprint, never the full address.
**Brody decision:** No (logging less is a privacy fix). Open judgement call, not a bug: whether the clipboard log should keep *any* wallet-address record at all vs. kind+timestamp only — safe default is kind+timestamp only.
**Fix applied:** `src/lib/clipboard.js` — per Brody's decided answer (decisions section §6, 2026-11-25 ~04:28): NO wallet-address history is saved at all. On the lib side there was no persistence to remove — `clipboard.js` never wrote to the store (verified: no `clipboardLog`/`store.` reference in the file) — the persistence is the `main.js:764` watcher line, which belongs to the main.js owner (see the fix-run report). What the lib did change: Litecoin's pattern lost the literal space in its character class (`L <26 chars>` could match); every pattern is now anchored to the whole clipboard, so an address embedded in a longer string no longer matches; Solana must base58-decode to exactly 32 bytes (new exported `isSolanaAddress`/`base58Decode`) — a 32–44 char base58-like password no longer counts. The in-the-moment warning still fires (detectAddress still returns kind + address for the warning itself); nothing is stored.
**Verified:** Node check `/tmp/check-cluster-i29-i51.js` — a generated real Solana address (32 bytes, base58) still detects; a 30-char base58-only password decoding to 22 bytes does not; `L ` + 26 chars does not; a password with spaces, an address inside a longer string, and a short base58 string do not; the Bitcoin genesis address and a real Ethereum address still detect; the file contains no persistence code. Result: PASS (part of 100/100). NOTE for the main.js owner: `main.js:764-776` still pushes `{kind, address, text}` to `store.data.clipboardLog` and sends the full address to the renderer — that line must be removed/replaced (kind + timestamp only, or nothing) for Brody's "NO history saved" decision to actually hold.
**Status:** fixed on the lib side; the main.js:764 persistence line is NOT fixed here (another worker owns main.js) — see the note above.
**Wave-2 wiring (main.js):** done — the clipboard watcher now logs `{ts, kind}` only and sends `{kind}` to the renderer, so no address ever crosses IPC or touches disk; on launch, pre-existing `clipboardLog` entries are scrubbed to `{ts, kind}` (kind + timestamp survive, the address itself does not). The in-the-moment warning stays. Verified: `/tmp/verify-wave2.js` (62/62) — no `address`/`text` persistence remains in main.js, so `clipboard:status` can no longer return an address.

### I48 — `src/lib/updates.js:54-69` — `pendingUpdates()` crashes on exactly one pending update
**What's wrong:** When PowerShell's `ConvertTo-Json` serialises a single update, `Updates` is an *object*, not an array — `.slice` throws `TypeError`, caught by the surrounding `try` as "Windows Update returned unreadable data." So the one-update case (the most common) always reports unavailable. `drivers()` (line ~40) and `bootHistory()` handle the single-object case correctly with `if (!Array.isArray(arr)) arr = [arr];` — this function forgot to.
**Fix:** Normalise `j.Updates` to an array before slicing.
**Brody decision:** No.
**Fix applied:** `src/lib/updates.js` (`pendingUpdates()`) — `j.Updates` is normalised to an array before slicing (single object → one-item list, missing → empty), the same way `drivers()` and `bootHistory()` in the same file already do; `count` falls back to the list length when `Count` is absent.
**Verified:** Node check `/tmp/check-i48.js` — end-to-end `pendingUpdates()` with a fake `powershell` on PATH, platform forced to win32: exactly one pending update (bare object) returns available with count 1 and the title kept (used to crash on `.slice`); array of 2, zero updates, and a missing Updates key all behave correctly. Result: PASS.
**Status:** fixed — with a Windows-only caveat: proven against the exact JSON shape PowerShell's `ConvertTo-Json` produces; the live Windows Update search on Brody's PC still needs one run to confirm.

### I49 — `src/lib/routerscan.js:134,140-152` — UPnP check probes a UDP port over TCP; device scan can take ~6 minutes
**What's wrong:** Port 1900 (SSDP) is UDP — a TCP connect almost always fails, so the scan reports "No UPnP response" even when UPnP/SSDP is actually exposed: a false-negative on a security check. Separately, the per-device Telnet probe is sequential with a 1.5 s timeout and no concurrency or overall budget: on a /24 with many hosts this is minutes of blocking scan with no progress/timeout reporting.
**Fix:** Probe UPnP with a real SSDP UDP `M-SEARCH`; probe device ports concurrently (e.g. 16–32 at a time) with an overall scan deadline.
**Brody decision:** No.
**Fix applied:** `src/lib/routerscan.js` — new `buildSsdpSearch()` (M-SEARCH packet) and `probeUpnp()` (real SSDP over UDP: unicast M-SEARCH to the gateway plus multicast to 239.255.255.250; only a 200 reply *from the gateway* counts); `scan()` uses it for port 1900 and keeps the TCP probe of port 5000; new `scanDevicePorts()` probes Telnet concurrently (16 at a time, cap 32) with an overall 30 s deadline, racing each probe against the remaining budget and honestly reporting `timedOut` + scanned/total when the deadline hits. Two defects in the new code itself were caught by the checks and fixed: the probe timeout timer is not unref'd (an unref'd timer let the promise never settle in plain node) and `timedOut` is now set when the deadline wins a probe race, not only when targets remain unstarted.
**Verified:** Node check `/tmp/check-i49.js` (10 checks) — packet is well-formed (M-SEARCH line, HOST/MAN/MX/ST, CRLF); probeUpnp detects a gateway SSDP reply via a stubbed UDP socket, ignores a reply from another device and a non-200 reply, and returns false after its timeout with no reply; 10 devices × 200 ms probes finish in 202 ms concurrently (was ~2000 ms sequential); hanging probes return in 401 ms with timedOut=true; an open Telnet port is still reported. Result: PASS.
**Status:** fixed — with two caveats: (1) this sandbox blocks all UDP sends (EPERM) and all raw ICMP, so no live UDP round-trip or live device scan could run here — probeUpnp was proven with a stubbed socket and fails closed (false, no throw) when sends are blocked; a real router answer needs Brody's PC to confirm. (2) `scan()` still depends on `lan.sweep()`, whose own ping sweep is unchanged.

### I50 — `src/lib/staging.js:34-43,52` — Staged launch can crash the app at login; delay 0 is impossible
**What's wrong:** `execFile` without a callback emits an async `error` event if the exe is missing/moved — unhandled, crashing the main process at sign-in (this runs automatically via `main.js:1001` `runStaged`). `delaySec: 0` is falsy, so a user-set 0 s delay silently becomes 45 s (same in the `entry` record at line 56).
**Fix:** Attach `child.on('error', …)` (or use the callback form) and resolve `{ok:false}`; use `app.delaySec ?? 45` with validation.
**Brody decision:** No.
**Fix applied:** `src/lib/staging.js` — `launch()` now waits for the spawn itself: `child.once('spawn')` resolves `{ok:true}` (and unrefs), while a persistent `child.on('error')` resolves `{ok:false, error}` — so a missing/moved exe reports failure instead of crashing the app at login. (The first version of this fix resolved ok:true immediately after execFile returned, which was wrong: the spawn error only arrives on the next tick — caught by the check, reworked to the spawn/error form.) `stdio: 'ignore'` stops a chatty child blocking on a full pipe. `runStaged` uses a new exported `delaySecFor()` — 0 is a real delay, only a missing/invalid/negative value falls back to 45 — and the recorded entry keeps the resolved delay.
**Verified:** Node check `/tmp/check-cluster-i29-i51.js` — launching a missing exe resolves `{ok:false}` with no crash (the first attempt returned ok:true and was caught and re-fixed); launching a real exe resolves ok:true; `delaySecFor` gives 0→0, missing→45, `'soon'`→45, -5→45, 30→30; `runStaged` with two missing exes at delay 0 finishes in under 5 s with both entries ok:false and delaySec 0 recorded. Result: PASS (part of 100/100).
**Status:** fixed.

### I51 — `src/lib/capsule.js:37-62,78-88` — Restore takes an unsanitised id; snapshot can "succeed" empty
**What's wrong:** `function capsuleDir(userDataDir, id) { return path.join(userDataDir, 'driver-capsules', id); }` — `id` comes from `main.js:2014` (`capsule:restore`, renderer-supplied). `../..` traversal makes `pnputil /add-driver` install drivers from an arbitrary folder. `snapshot()` returns `{ok:true}` even when the export yields 0 `.inf` files (count 0, bytes maybe 0) — an empty capsule that "restores" nothing. Also the snapshot id is a 1-second-resolution timestamp, so two snapshots in the same second collide in the same folder.
**Fix:** Validate `id` against `/^[0-9T:-]+$/` (or the exact generated format) and that the resolved dir stays under `driver-capsules/`; fail the snapshot if `count === 0`; add a random suffix to the id.
**Brody decision:** No.
**Fix applied:** `src/lib/capsule.js` — new exact id formats: `2026-11-25T06-55-41-a1b2c3` (new `newCapsuleId()`: timestamp + 6 random hex chars, so two snapshots in the same second can't collide) and the old suffix-less format, still accepted so capsules made before this fix can be restored. `restore()` validates the id with `isValidCapsuleId()` and resolves it with `resolveCapsuleDir()` (resolved path must stay inside `driver-capsules/`) before the platform check — `../../x` is refused outright. `snapshot()` now fails (and removes the empty folder) when the export saved zero `.inf` files instead of reporting success. `list()` only returns folders with valid capsule names.
**Verified:** Node check `/tmp/check-cluster-i29-i51.js` — `../../x` and `..\\..\\Windows` rejected; both id formats accepted; 1,000 generated ids in the same second all unique and matching the exact format; `resolveCapsuleDir` refuses traversal and keeps a valid id inside the snapshots area; `restore('../../x')` refused; `list()` filters out a junk folder. The zero-file snapshot failure is source-verified only (the `pnputil` export itself runs on Windows). Result: PASS (part of 100/100).
**Status:** fixed — with a Windows-only caveat: the `pnputil` export/restore itself runs on Windows only; the live snapshot (including the zero-file failure) and restore need Brody's PC to confirm.

### I52 — `src/lib/profiledoctor.js:72,95-110` — "Clear cache only" also deletes Storage (site data); sizes undercount
**What's wrong:** `const cacheNames = ['Cache', 'Code Cache', 'GPUCache', 'Service Worker', 'Storage'];` — `clearCache()` recursively deletes `Storage`, which holds IndexedDB/local storage — not cache — despite the header, the `main.js:2172` dialog ("logins, history and bookmarks are kept"), and the recorded proof "Cache folders removed; logins and history kept." Also `dirSize()` (lines 29-40) silently stops at 20,000 files, so large profiles report a wrong (low) total with no "partial" flag, and `profileSummary()` re-walks the same tree per profile/per subfolder (quadratic cost on multi-GB profiles). And nothing in the lib checks the browser is closed, though the header says "the feature checks that" — deletion under a running browser races the browser's own writes.
**Fix:** Remove `Storage` from the cache list (separate, explicitly warned action if wanted); flag truncated sizes; check the browser process is not running before deleting.
**Brody decision:** No (removing `Storage` from a cache clear is a correctness fix).
**Fix applied:** `src/lib/profiledoctor.js` — `Storage` removed from every cache list (profileSummary's cache-part list; `clearCache` already had no Storage, now documented as deliberate — Storage is site data, not cache, and no separate Storage-deleting action was added); `dirSize()` now returns `partial: true` when the walk stops early (cap now enforced per file, not just per directory — a single folder with 20,001 files used to count them all anyway) and the flag is surfaced as `totalPartial`/per-profile `partial` and in `clearCache`'s result; `clearCache()` now refuses (deleting nothing) while the browser is running — checked synchronously via tasklist (Windows) or pgrep/ps (other platforms), failing closed when the check itself cannot run — and returns `ok` + `browserRunning`.
**Verified:** Node check `/tmp/check-i52.js` (5 checks) — fake Chrome profile: cache folders deleted (freed 3072), Storage file and Bookmarks byte-identical afterwards; a 20,001-file dir reports files=20000 with partial=true; with a live process named `chrome`, clearCache refuses with "still running" and deletes nothing, then succeeds once it is closed; no cache list in the module contains Storage. Result: PASS.
**Status:** fixed — with a Windows-only caveat: the running-browser check was proven here via pgrep; the tasklist path on Brody's PC needs one run to confirm (same logic, different command).
**Wave-2 wiring (main.js + app.js):** done — `profiledoctor:clear-cache` now passes the refusal reason (`errors[0]`) and the `partial` flag through to the renderer; the renderer shows the refusal reason on failure and the partial-size note on success ("Only part of the cache could be counted… so the freed amount is a lower bound"). Verified: `/tmp/verify-wave2.js` (62/62).

### I53 — `src/lib/predictive.js:48-153` — One failed data source kills the whole timeline
**What's wrong:** `timeline()` awaits `ssd.forecast()` (54), `storage.forecast()` (89), `battery.batteryInfo()` (110), `fan.probe()` (153) with no `try/catch` around any of them. A single rejection (e.g. a WMI/PS failure) propagates out of `predictive:timeline` (`main.js:2437`) and the user gets no timeline at all instead of the other three forecasts plus a "pending" entry.
**Fix:** Wrap each source in try/catch and push a `pending` entry with the reason on failure.
**Brody decision:** No.
**Fix applied:** `src/lib/predictive.js` (`timeline()`) — each of the four sources is wrapped in its own try/catch: a throwing source becomes an "unavailable" result that the existing branches turn into a `pending` entry with the reason (fan has its own pending push and the no-history branch is skipped when the probe threw), so the other three forecasts still render.
**Verified:** Node check `/tmp/check-i53.js` — with stubbed sources: ssd throwing → drive-full + battery items still render and drive-wear is pending with the WMI error text; all four throwing → no throw, 4 pending entries with reasons; happy path renders drive-wear, drive-full and battery items unchanged. Result: PASS.
**Status:** fixed

### I54 — `src/lib/parental.js:37-39,56,147-148` — UTC day boundary, colliding child ids, hourly warning spam
**What's wrong:** (a) `todayStr()` uses `toISOString()` (UTC). In Vancouver (UTC-7) a child's budget resets at 17:00 local, not midnight — minutes are booked to the wrong day around the boundary. (b) `addChild()` id is `'child-' + Date.now().toString(36)` (line 56): two children added in the same millisecond collide, and `updateChild`/`removeChild` then hit the wrong/both profiles. (c) The outside-hours warning (lines 147-148) has no `warned` guard, unlike the budget warning (line ~144, guarded by `usage.warned`): with `autoClose` off, `closedToday` is never set, so the same warning is pushed every 1-minute tick, all day.
**Fix:** Use local date (`getFullYear/getMonth/getDate`); add a random suffix to ids; add a per-day `hoursWarned` flag.
**Brody decision:** No.
**Fix applied:** `src/lib/parental.js` — `todayStr()` now builds YYYY-MM-DD from local `getFullYear/getMonth/getDate` (was `toISOString()`, UTC); `addChild()` ids are `'child-' + Date.now().toString(36) + '-' + random-6-chars` with a regenerate-while-colliding guard; the outside-hours warning sets a per-day `hoursWarned` flag on the usage record (which already resets daily by its `child:date` key) and only warns when it is unset; `todayStr` exported for testing; pre-existing usage records without the flag are defaulted.
**Verified:** Node check `/tmp/check-i23-i55a.js` (TZ=America/Vancouver) — 23:30 local on Nov 24 gives `2026-11-24` (toISOString gave `2026-11-25`); two children added with a frozen clock get distinct ids; three consecutive outside-hours ticks warn once, then never again, with `hoursWarned: true` on the record. Result: PASS.
**Status:** fixed — note: the per-day reset relies on the usage key changing with the local date (a new day creates a fresh record); the midnight rollover itself was not observed live, only the keying.

### I55 — `src/lib/lan.js:51-57` — Dead gateway line; sweep assumes a /24
**What's wrong:** `const gateway = active.ip4 === active.ip4 ? null : null;` — always null, unused (gatewayIp below is used). The sweep always pings `base.1`–`.254` regardless of the actual subnet mask, so on a /23, /16, or /25 network it scans the wrong range (misses real hosts / pings addresses that aren't local). It also picks the first non-internal interface, which may be a VPN/virtual adapter rather than the LAN.
**Fix:** Delete the dead line; derive the range from the interface's netmask (via `si.networkInterfaces()` `netmask`); prefer the interface holding the default gateway.
**Brody decision:** No.
**Fix applied:** `src/lib/lan.js` — dead `const gateway = active.ip4 === active.ip4 ? null : null;` deleted; new `subnetHosts(ip4, netmask)` derives the host range from the real mask (network/broadcast excluded; subnets over 1,024 hosts capped with `partial: true`); new `pickInterface()` prefers the interface whose subnet holds the default gateway, falling back to the first usable interface; `sweep()` uses both, reports the real CIDR (`subnet`), `sweptHosts`/`totalHosts`/`partial`, and a note when capped. Found while verifying: `systeminformation` 5.33.26 reports the mask as `ip4subnet`, not `netmask` — new `ifaceNetmask()` reads `ip4subnet` first with `netmask` as fallback, used everywhere the mask is read.
**Verified:** Node check `/tmp/check-i23-i55a.js` (50 checks incl. I55) — /25 → 126 hosts .1–.126, /23 → 510, /24 → 254, /16 → 1024 capped with partial=true, invalid mask → null; gateway-holding interface picked over the first-listed one, with both `netmask` and `ip4subnet` field shapes; live `sweep()` on this VM (198.19.0.2/30, gateway 198.19.0.1) returns subnet `198.19.0.0/30`, 2 hosts swept in 366 ms (old code would have pinged 254). Result: PASS.
**Status:** fixed — with an environment caveat: raw ICMP is blocked in this sandbox (`ping: socket: Operation not permitted`), so the live sweep found 0 devices — the range/gateway proof is real, but device discovery on a real LAN needs Brody's PC to confirm.

### I56 — `src/renderer/app.js:1404-1410` — Quarantine Restore is dead after an app restart (or >8 findings)
**What's wrong:** Restore looks the file up in the in-memory findings list, but findings live only in watcher memory (capped 50, never persisted) while the quarantine list is read from disk; the user gets "Use the finding entry above" with no entry. Contradicts "Restore any time / vault never deletes anything".
**Fix:** Restore-by-vault-name handler, or persist findings.
**Brody decision:** No.
**Fix applied:** New IPC handlers in `src/main.js` — `shield:restore-vault` (restores straight from the vault via `DownloadsWatcher.restoreByVaultPath()`, sidecar-based, so it works after a restart), `shield:delete-vault` (plain-filename validation, deletes the file + its `.json` sidecar), `shield:keep-vault` (records the decision in `store.data.quarantineReviewed`); `shield:quarantine-list` now includes the `reviewed` flags. `src/renderer/app.js` — the quarantine list is now a one-by-one review (Brody's I6 decision): per file, original name, type label from the extension, full original path, size, SHA-256 (short), quarantined date, why it was flagged (finding issues by findingId, or "Flagged by the BamShield Engine scan" for `engine-…` ids), and "purpose unknown" stated honestly where the app has no source — with Keep in quarantine / Restore / Delete for good buttons and a reviewed marker. The remediation "Restore all copies" button now opens a one-by-one review of the saved copies (`loadRemediationReview`, new `remediation:list` / `restore-one` / `delete-one` / `keep-one` handlers; `restore-one` honours `needsConfirm` with a user confirm + `{force:true}` retry). `src/preload.js` exposes the 7 new channels.
**Verified:** `/tmp/verify-wave2.js` (62/62) — real watcher lib against a temp vault: `restoreByVaultPath` restores a sidecar entry byte-identical after the in-memory findings are gone; a legacy no-sidecar entry is refused honestly; remediation `listVault`/`restoreOne`/`deleteOne`/`keepOne` driven end to end.
**Status:** fixed — the live restore of a real encrypted vault file (DPAPI key) still needs Brody's PC to prove.

### I57 — `src/renderer/app.js:72` (and `:66`) — `toast()` injects its body as raw HTML; crafted names can execute in the renderer
**What's wrong:** Only the title is escaped; the body is raw HTML. SSIDs, HIBP breach titles, filenames, process names, exe names, file paths, raw error strings all reach it unescaped; a crafted name could execute in the renderer, which holds full `window.bam` IPC. Same hole in `na()` (`app.js:66`).
**Fix:** Escape the body in `toast()`; add a `toastHtml()` only for static strings.
**Brody decision:** No.
**Fix applied:** `src/renderer/app.js` — `toast()` now escapes its body with `esc()` (the title was already escaped); new `toastHtml()` only for fixed markup the program itself writes; `na()` escapes its reason. The 9 call sites that pre-escaped with `esc()` now pass raw text (one Discovery toast switched to `toastHtml`); no `toast(..., esc(...))` remains.
**Verified:** `/tmp/verify-wave2.js` (62/62) — the real `esc()` extracted from app.js neutralises `<script>alert(1)</script>` and quotes; static checks that `toast` uses `${esc(body)}` and no call site pre-escapes.
**Status:** fixed

### I58 — `src/renderer/app.js:429-433,504-519,779-843,262-267,3394,3463` + loaders — No try/finally or rejection handling; failed IPC leaves buttons permanently disabled and screens stuck on "Scanning…"
**What's wrong:** `runScan`, `toggleBoost`, auth, coach restart, Repair fix buttons, `runUpdaterUpdate` disable buttons with no re-enable on failure; loaders (`loadCleanup` 1292, `loadLan` 1562, `runUpdaterCheck` 3455, etc.) never clear on error; `gateAuth` (722-750) can strand the app on the lock screen with a dead Sign in button.
**Fix:** try/finally + a shared safeLoad wrapper + an unhandledrejection fallback.
**Brody decision:** No.
**Fix applied:** `src/renderer/app.js` — new shared `safeLoad(el, loadingText, fn)` (shows the loading text, replaces it with an honest error on failure, never leaves "Scanning…") used by `loadCleanup`, `loadLan`, `loadFilescan`, `loadBrowserAudit`, `loadGameLibs`, `loadRescue`, `loadUsage`, `loadProfileDoctor`, `loadMiccam`, `runUpdaterCheck`; try/finally on `runScan`, `toggleBoost`, coach restart-pc, startup toggle, `openExplain` End button, auth sign-in/sign-up/reset, repair fix button, `runUpdaterUpdate`; a `window` `unhandledrejection` + `error` fallback that toasts/logs instead of stranding the UI (covers the lock-screen dead Sign in button case).
**Verified:** `/tmp/verify-wave2.js` (62/62) — `safeLoad` driven with a fake element: success renders content, a throwing fetch clears "Scanning…" and shows the error; static checks for try/finally at every site and the fallback listener. The four suites still pass (test-auth 55/55, test-updater 23/23, test-tray 11/11, verify-v122 22/22).
**Status:** fixed

### I59 — Store defaults + catalogue copy vs `src/main.js:1367-1374` — "Ask before quarantining" is promised but enforced nowhere
**What's wrong:** `quarantineAsk` appears only in store defaults and catalogue copy, zero hits in `app.js`/`main.js`/`preload.js`; Quarantine fires with no confirmation (main handler shows no dialog).
**Fix:** Gate behind a `showMessageBox` confirm, or remove the copy.
**Brody decision:** YES — option (a) decided 2026-11-25 ~06:53 MST: show a REAL confirmation pop-up before EVERY quarantine.
**Fix applied:** `src/main.js` — both quarantine entry points now show a real `showMessageBox` confirmation on the actual quarantine path, gated on `store.data.settings.quarantineAsk` (default `true`, `src/lib/store.js:194`): `shield:quarantine` (new dialog, with the finding's full path in the detail) and `engine:quarantine` (its existing dialog is now conditional on the setting, and shows the full path). The setting now actually works — when it is on, every quarantine asks first.
**Verified:** `/tmp/verify-wave2.js` (62/62) — both handlers confirmed to call `showMessageBox` before `quarantine()` and to check `quarantineAsk`.
**Status:** fixed — the live native dialog itself needs Brody's PC to see.

### I60 — `src/renderer/app.js:1647-1652` — Family Shield: blank score box saves 0
**What's wrong:** `Number('')` is 0, `isNaN(0)` is false, so a blank field stores a fabricated 0/100 failing score for Grandma's PC instead of unknown.
**Fix:** Treat blank as null, validate 0–100.
**Brody decision:** No.
**Fix applied:** `src/renderer/app.js` (Family Shield save) — a blank score box is now `null` (no score), not `Number('')` = 0; only a finite number 0–100 is accepted, otherwise a toast says so and nothing is saved.
**Verified:** `/tmp/verify-wave2.js` (62/62) — the parse logic driven: blank → null, `0` accepted as a real score, `100` accepted, `101`/`abc` rejected with no save.
**Status:** fixed

### I61 — `src/main.js:1577-1598` — `games:boost` is broken three ways; per-game Boost never works
**What's wrong:** It calls `gaming.startBoost(store)` but the signature is `startBoost(processList, foregroundNames)` (`src/lib/gaming.js:102`); `pickTargets` does `for (const p of processList || [])` so a Store object throws TypeError and the IPC rejects. Even if it didn't throw, it reads `res.suspended.length` / `res.lowered.length` but startBoost returns `{targets, count}` (no such fields), and `res.ok` is undefined so `if (!res.ok) return res` would return early. The other two callers (`gaming:boost-start`, `gamelauncher:launch`) use it correctly.
**Fix:** `gaming.startBoost(await telemetry.getProcesses().then(p => p.list), [gameExe])` and use `res.targets`/`res.count`.
**Brody decision:** No.
**Fix applied:** `src/main.js` `games:boost` — now calls `gaming.startBoost(await telemetry.getProcesses().then(p => p.list), [gameExe])` where `gameExe` is reverse-looked-up from `games.KNOWN_GAMES` by display name (lowercased, since `pickTargets` compares lowercase names); `suspended`/`lowered` are computed from `res.targets` by `method`; the bogus `if (!res.ok) return res;` is gone (`startBoost` returns `{targets, count}`, no `ok`).
**Verified:** `/tmp/verify-wave2.js` (62/62) — handler confirmed to pass a process list + game exe and to read `res.targets` with no `res.suspended`/`res.lowered`/`res.ok` references.
**Status:** fixed — the live per-game boost (real game process suspended/lowered) needs Brody's PC to prove.

### I62 — `src/main.js` (`requireAuth()` usage) — Auth gate is renderer-side only
**What's wrong:** `requireAuth()` is used only by `auth:delete-account`, `account:save`, `account:clear`, `data:export`, `data:clear`. All destructive IPC handlers (`process:end`, `filescan:delete`, `cleanup:delete`, `shredder:shred`, `engine:quarantine/restore`, `debloat:remove`, etc.) never check it — the lock screen is an overlay, not an IPC gate. Real risk is low (requires renderer compromise first), but the code's own comment presents the gate as protection.
**Fix:** Call `requireAuth()` in destructive handlers.
**Brody decision:** No.
**Fix applied:** `src/main.js` — `requireAuth()` is now called as the first statement of 120 destructive/mutating IPC handlers (gated via `/tmp/gate-i62-v2.js`, per-line logic: block handlers get the gate after their own opening brace, one-line expression handlers are converted to a block with gate + return). Pure reads/scans/checks stay ungated; `auth:*` sign-in/sign-up/recover/status/sign-out, `app:quit`, `app:show`, `games:overlay`, `account:get` deliberately ungated. Total `requireAuth()` gate sites in main.js: 141 (120 new + 21 pre-existing/hand-gated).
**Verified:** `/tmp/verify-wave2.js` (62/62) — 141 gate sites counted; a per-gate audit confirmed every gate sits as the first statement of its own handler body (0 misplaced); auth/sign-in handlers confirmed ungated; `node --check src/main.js` passes. An earlier script version (`/tmp/gate-i62.js`) misplaced gates from expression-bodied handlers into neighbouring handlers — it was discarded, main.js restored from the pre-script backup, and re-gated with the fixed script.
**Status:** fixed

### I63 — `src/main.js` (`engine:restore` handler) — Restore has no path validation
**What's wrong:** `fs.renameSync(file, dest)` with both paths straight from the renderer — could move any file anywhere. `engine:quarantine` dialog also shows only the basename, not the full path.
**Fix:** Verify source is inside the vault and dest is a safe location; show full path in the quarantine dialog.
**Brody decision:** No.
**Fix applied:** `src/main.js` `engine:restore` — the source must be inside the vault directory (refused otherwise); the destination must equal the sidecar's recorded `original` for entries with a sidecar, or for legacy no-sidecar entries must be inside the user's home folder (not the Windows dir or Startup); restores go via `restoreByVaultPath` for sidecar entries, plain move with a no-overwrite guard for legacy ones. `engine:quarantine`'s confirmation dialog now shows the FULL path, not just the basename.
**Verified:** `/tmp/verify-wave2.js` (62/62) — real watcher lib: `restoreByVaultPath` refuses a source outside the vault and a legacy entry with no sidecar; handler code confirmed to validate vault containment + destination.
**Status:** fixed — the live restore of a real encrypted engine-quarantined file needs Brody's PC to prove (DPAPI).

---

## MINOR (72)

### M1 — `src/lib/scamcheck.js:198` — Markdown-link mismatch check false-positives on plain-text labels
**What's wrong:** `domainOf('PayPal')` coerces the label to `https://PayPal` (hostname `paypal`), so `[PayPal](https://paypal.com/…)` is flagged as "display text is a disguise".
**Fix:** Only compare when the label parses as a URL/host.
**Brody decision:** No.

### M2 — `src/lib/behavioral.js` FolderGuard — Burst window is anchored to the first event, so a burst split across the 10 s boundary (e.g. 49 + 49 changes) never fires; the 60 s cooldown then suppresses all further bursts; `touchedFiles` is filtered from the global journal, so it includes other folders' events.
**Fix:** Rolling window; per-dir journal filter.
**Brody decision:** No.

### M3 — `src/lib/breachmail.js:97-100,79` — `removeEmail` compares raw input against lowercased stored emails (no trim/lowercase), so it silently does nothing and still returns `{ok:true}`; `checkAll` sets `cfg.lastCheck = now` even when every check failed.
**Fix:** Normalise in `removeEmail`; only stamp `lastCheck` when at least one check succeeded.
**Brody decision:** No.

### M4 — `src/lib/filescan.js:92` — Progress reports `scanned: bigFiles.length` (count of big files) instead of files scanned.
**Fix:** Report the walk `count`.
**Brody decision:** No.

### M5 — `src/lib/threatdigest.js:45` — Incident count is `slice(-20).length`, so the verdict under-reports when there are >20 incidents ("20 shield incidents" when there are 200).
**Fix:** Count before slicing.
**Brody decision:** No.

### M6 — `src/lib/rollback.js:38-40` — `restoreStatus` computes `enabled` from `RPSessionInterval` (the restore-point creation interval, not whether System Restore is enabled) and then never returns or uses it — the user gets no enabled/disabled answer.
**Fix:** Query the real enabled state (e.g. per-drive `SystemRestore` config) and return it.
**Brody decision:** No.

### M7 — `src/lib/cloudrep.js:90` — VirusTotal "X of Y engines" total omits `timeout`/`confirmed-timeout`/etc. categories, understating the denominator. Also `postJson`/`getJson` have no response-size cap (unbounded `data += d`).
**Fix:** Include all stat categories; cap body size.
**Brody decision:** No.

### M8 — `src/lib/agentguard.js:278` — BragJack check matches `n.browser === ai.browser`; if the extensions audit ever omits `browser`, `undefined === undefined` flags extensions from different browsers as the same browser.
**Fix:** Require a non-empty browser on both sides.
**Brody decision:** No.

### M9 — `src/lib/canary.js:63-73,90-98` — `plant()` counts a file as planted if it merely exists (never verifies the contents are the canary text), and `status()` only checks existence/mtime, so a tampered canary reads as healthy. Also `disarm()` deletes any file with the canary name regardless of content.
**Fix:** Verify content hash on plant/status.
**Brody decision:** No.

### M10 — `src/lib/engine.js:319` — `updateSignatures` destroys the request when the body exceeds 5 MB but never resolves in that path (no `error`/`close` handler resolves), so the promise can hang forever.
**Fix:** Resolve with an error on destroy.
**Brody decision:** No.

### M11 — `src/lib/behavioral.js:202,~230` — `commandLinesFor` joins pids straight into a WMI filter string with no numeric validation (low risk — pids come from telemetry, but no defence in depth); `scanLolBins` skips a LOLBin whose parent is unknown (no parent in the list) and has no suspicious flags — an orphaned LOLBin is invisible.
**Fix:** Validate pids as integers; treat unknown parent as unusual.
**Brody decision:** No.

### M12 — `src/lib/backup.js:status` — "Folder lives inside OneDrive and OneDrive is running — files sync to the cloud" overstates: running ≠ synced (pending files, sync errors are invisible to BamBoost, as the file itself admits elsewhere).
**Fix:** Soften to "OneDrive is running; sync state is not visible to BamBoost".
**Brody decision:** No.

### M13 — `src/lib/undo.js:devmgmt` — `execFile('mmc', ['devmgmt.msc'], …)` is fire-and-forget and returns `{ok:true}` even if Device Manager fails to launch.
**Fix:** Report launch errors via the callback.
**Brody decision:** No.

### M14 — `src/lib/recovery.js:116-124` — Collision suffix tried once only; also `list()` on non-Windows looks for `$I` files in the Linux Trash dir, where the format is `.trashinfo`, so it always returns empty on Linux.
**Fix:** Loop the suffix; return honest "not supported" on non-Windows.
**Brody decision:** No.

### M15 — `src/lib/filescan.js:deleteFiles` — Irreversible delete (`rmSync`, no Recycle Bin/trash) with no confirmation inside the function; safety depends entirely on the caller. The in-app caller does confirm — flagging only so the primitive isn't reused without a confirm step.
**Fix:** Document the caller-must-confirm contract or move deletes to trash.
**Brody decision:** No.

### M16 — `src/lib/respguard.js:NEVER_GUARD` — Game guard lists `fortnite\.exe` etc., but real executables are e.g. `FortniteClient-Win64-Shipping.exe`, so those games aren't actually protected from downgrading.
**Fix:** Match substrings / add shipping-exe names.
**Brody decision:** No.

### M17 — `src/lib/realbackup.js:setDest/runBackup` — No validation that the destination isn't inside a source folder (backup of Documents into Documents\Backup recurses and grows each run), isn't the source itself, or is writable. Also a successful run leaves a stale `lastError` from an earlier failure.
**Fix:** Reject dest inside source; clear `lastError` on success.
**Brody decision:** No.

### M18 — `src/lib/watcher.js:mimicCheck` — Strips only the last extension, so `svchost.exe.exe` yields base `svchost.exe`, which is not in `SYSTEM_NAMES` and is missed (engine's double-extension check doesn't cover `.exe.exe` either).
**Fix:** Strip all extensions / check the first component.
**Brody decision:** No.

### M19 — `src/lib/cloudrep.js:getJson` — An invalid URL throws synchronously inside the promise executor, so `checkHash` rejects instead of returning a `{ok:false}` result (callers via `checkFile` get a misleading "Could not read the file" error).
**Fix:** Try/catch around `https.get` and resolve with an error object.
**Brody decision:** No.

### M20 — `src/lib/score.js:73,76,90-108` — Sub-scores have invented granularity, and mood lies when nothing was measured
**What's wrong:** Sub-scores `security: 96/55`, `health: 95/80/60` are invented granularity from a boolean/threshold reading; and `computeMood` with a `null` score falls through to "Protected" ("a few items need attention") because callers pass `score || 0` / `sc.score == null ? 0 : sc.score` (`src/main.js` `computeScoreNow`, `score:compute`, `report:pdf`). A null score (telemetry failed entirely) renders as "Protected" instead of unknown. Only triggers when telemetry fails outright.
**Fix:** Label the ladder as coarse, and return an "unknown" mood when score is null (don't coerce null → 0 at the call sites).
**Brody decision:** No.

### M21 — `src/lib/score.js:~52` — `ctx.startup.entries.filter(...)` throws if `entries` is missing even when `available` is true.
**Fix:** Guard it.
**Brody decision:** No.

### M22 — `src/lib/telemetry.js:38,56-57` — `netUp`/`netDown` default to `0` when `networkStats()` fails, reading as "no traffic" rather than unknown.
**Fix:** Use `null`.
**Brody decision:** No.

### M23 — `src/lib/aimode.js` BACKGROUND_NAMES — Includes `'wuauserv'`, a service name that is never a process name; dead entry.
**Fix:** Remove it.
**Brody decision:** No.

### M24 — `src/lib/vram.js` — GPU names containing a comma break the `nvidia-smi` CSV split; only `gpus[0]` is used for `usedPct` on multi-GPU machines.
**Fix:** Parse CSV properly (or use `nvidia-smi --query-gpu=... --format=csv,noheader` with quoting handled); aggregate across GPUs.
**Brody decision:** No.

### M25 — `src/lib/models.js` — `move()` leaves a partial destination file if the copy stream errors (no cleanup on reject); `scan()` calls `defaultRoots()` twice (return value re-stats the filesystem).
**Fix:** Delete the partial dest on error; call `defaultRoots()` once.
**Brody decision:** No.

### M26 — `src/lib/ram.js` / `src/lib/mempressure.js` — `ram.sample()` uses `mem.used` while telemetry/coach use `mem.active`; the two disagree, so the advisor and the dashboard can show different memory %.
**Fix:** Use one definition everywhere.
**Brody decision:** No.

### M27 — `src/lib/cleanup.js` — `dirSize`'s `truncated` flag is not set when the file cap is hit exactly at the outer-loop exit, so scans can silently undercount; Chrome cache covers only the `Default` profile.
**Fix:** Set the flag on the cap path; cover all profiles.
**Brody decision:** No.

### M28 — `src/lib/ssd.js:36` — `smartByDevice` is built and never used; the Windows branch always reports `smartStatus: null`. Also: wear > 0 with ≤ 100 power-on hours leaves `verdict` as `null` (blank in UI), and wear > 100% yields negative `yearsLeft`.
**Fix:** Use the SMART map or drop it; handle the edge cases.
**Brody decision:** No.

### M29 — `src/lib/fan.js:51` — `danger` fires on a single instantaneous reading ≥ 90 °C, while the header promises "sustained".
**Fix:** Require sustained readings over the documented window.
**Brody decision:** No.

### M30 — `src/lib/focus.js:32` — `const value = on ? '1' : '0'` is computed and never used; the header says the QuietHours key, the code writes `NOC_GLOBAL_SETTING_TOASTS_ENABLED` instead.
**Fix:** Use the value / align header and code on one key.
**Brody decision:** No.

### M31 — `src/lib/idle.js:69` — If `si.battery()` throws, `onBattery` returns false and the scan gate treats unknown battery state as plugged-in (fail-open).
**Fix:** Return unknown and skip the gate (or fail closed).
**Brody decision:** No.

### M32 — `src/lib/hibernate.js` `learnNightHour` — Plain median of hours breaks across midnight (23, 0, 1 → 1); needs circular handling.
**Fix:** Circular median.
**Brody decision:** No.

### M33 — `src/lib/games.js:38` — `'javaw.exe': 'Minecraft (Java)'` — any Java app is misidentified as Minecraft (and can inherit its boost profile).
**Fix:** Identify by jar/command line, not exe name alone.
**Brody decision:** No.

### M34 — `src/lib/gamedoctor.js` — Header promises the DirectX version from the registry; only `d3dcompiler_47.dll` presence is checked. The VC++ x86 check queries the 64-bit registry view, so an x86 runtime registered under `WOW6432Node` may be missed (verify on the target machine) and falsely warn.
**Fix:** Implement the registry DirectX check; query the 32-bit view for x86 runtimes.
**Brody decision:** No.

### M35 — `src/lib/gamelauncher.js:78` — `findEpicExe` falls back to `exes[0]` (first exe alphabetically) despite the "never guess an exe" header.
**Fix:** Return "not found" instead of guessing.
**Brody decision:** No.

### M36 — `src/lib/modelintake.js` — The streaming raw scan's needle for 3-part callables (`'pathlib\nwrite_text\n'`) never occurs in a real pickle GLOBAL (`'pathlib\nPath\n'` + attribute ops), so those are missed by the fallback scan; `BYTEARRAY8`/`NEXT_BUFFER` opcodes are unhandled, so the strict parse stops early on protocol-5 pickles (falls back to the raw scan, labelled — acceptable, but a coverage gap).
**Fix:** Fix the needle; handle the two opcodes.
**Brody decision:** No.

### M37 — `src/lib/controlcentre.js:387` — `logChange` hardcodes `deltaMB: null`, so the promised "measured RAM delta" per toggle change is never recorded; `balancedDefaults()` hardcodes a mirror of the store defaults (drift risk if `store.js` changes); `profileMatches` treats an unknown battery percent as "below threshold", so the Battery Saver profile can trigger with no battery reading.
**Fix:** Measure and record the delta; derive defaults from the store; treat unknown battery as "no match".
**Brody decision:** No.

### M38 — `src/lib/gameopt.js` `apply()` — The backup is written before JSON validation, leaving orphan backups when the config is invalid or nothing changes; `store.data.gameopt` is assumed to exist (fresh installs have it in store defaults; older saves without it would throw).
**Fix:** Validate before backing up; default `store.data.gameopt` if missing.
**Brody decision:** No.

### M39 — `src/lib/powerprofiles.js` `setActive()` — Accepts any string as a GUID with no validation (harmless — `powercfg` rejects it — but the error is generic).
**Fix:** Validate the GUID format for a clearer error.
**Brody decision:** No.

### M40 — `src/lib/governor.js` — `applyPreset` returns `ok: true` even when `si.processes()` failed outright.
**Fix:** Return `ok: false` with the reason.
**Brody decision:** No.

### M41 — `src/lib/tabs.js` `relaunchWithDebugging` — Fixed 1500 ms wait, then relaunches even if the old browser hasn't exited (risk of a second instance / profile lock).
**Fix:** Wait for the old process to actually exit (with a timeout) before relaunching.
**Brody decision:** No.

### M42 — `src/lib/energy.js` — Battery report is written to a fixed `%TEMP%\bamboost-battery-report.xml` path.
**Fix:** Use a unique temp filename (or the app's own temp dir).
**Brody decision:** No.

### M43 — `src/lib/ram.js:82` — "Going from X GB to 16 GB" is wrong advice if the machine already has ≥ 16 GB.
**Fix:** Only suggest the upgrade when current RAM is below 16 GB.
**Brody decision:** No.

### M44 — `src/lib/updates.js:45` — Driver date is mangled: `String(d.DriverDate).slice(0, 10)` on a CIM datetime (`20240101000000.000000-000`) yields `2024010100`, not a date.
**Fix:** Format it as `YYYY-MM-DD`.
**Brody decision:** No.

### M45 — `src/lib/updates.js:115-124` — `controlledFolderAccess()`: `parseInt(stdout)` can be `NaN` (Defender off / unexpected output), which falls through to the `Disabled` label with `available:true` — "unknown" is reported as "disabled".
**Fix:** Return `available:false` on `NaN`.
**Brody decision:** No.

### M46 — `src/lib/privacy.js:53` — `readConsent()` computes `keyMatch` from a constructed regex and never uses it (dead code); the per-app parsing below it relies on fragile `startsWith('HKEY_')` + last-segment logic and can duplicate an app if a subkey has more than one value.
**Fix:** Remove the dead code; parse by key path.
**Brody decision:** No.

### M47 — `src/lib/miccam.js:29-38` — `filetimeToDate()` is dead code (PowerShell does the conversion inline); delete it or use it.
**Fix:** Delete it.
**Brody decision:** No.

### M48 — `src/lib/family.js:19` — `if (!pc.lastKnown || !pc.lastKnown.score)` treats a legitimate score of `0/100` as "no status yet" (line 21 already handles `score != null` correctly).
**Fix:** Use `score == null`.
**Brody decision:** No.

### M49 — `src/lib/photos.js:74-92` — `findDuplicates()` is O(n²) pairwise Hamming over up to 5,000 hashes (~12.5M comparisons) synchronously on the main process, with no cancellation; `walkImages` silently caps at 5,000 files but reports `scanned: files.length` as if the whole tree was scanned.
**Fix:** Bucket hashes before comparing (or move off the main process); report the cap.
**Brody decision:** No.

### M50 — `src/lib/wifi.js:73,84` — Current signal is displayed as `signalLevel + '%'`; if `systeminformation`'s `signalLevel` is dBm (negative) on this platform the UI shows e.g. `-67%`.
**Fix:** Verify the unit and format accordingly.
**Brody decision:** No.

### M51 — `src/lib/widget.js:24-36` — `snapshot()` awaits telemetry, mempressure, battery, network sequentially with no timeout; a hung source stalls the 2 s widget poll and piles up intervals. Also line 36 references `settings.ransomwareGuard`, which does not exist in `store.js` defaults (the real key is `folderGuard`) — dead fallback.
**Fix:** Use `Promise.all` + timeouts; fix the key name.
**Brody decision:** No.

### M52 — `src/lib/winget.js:25-48,50-60` — `upgradeList()` splits the table on 2+ spaces, so an app name containing double spaces shifts columns and the wrong `id` can be upgraded; non-English `winget` output yields an empty list with no warning. `upgrade(id)` passes `id` unchecked as a `--id` value.
**Fix:** Validate `id` against `/^[^\s]+$/` and parse more defensively.
**Brody decision:** No.

### M53 — `src/lib/usage.js:88-107` — `prefetch()` `readFileSync`s every `.pf` file whole into memory with no size cap, and falls back to the file's `mtime` as "last run" when the FILETIME slot is empty — mtime is not a run time.
**Fix:** Cap reads to the first 0x88 bytes; don't report mtime as a run time.
**Brody decision:** No.

### M54 — `src/lib/ports.js:37-60` — `listeningPorts()` only reports TCP (`/LISTEN/`, `netstat -ano`); UDP listeners are never listed despite the header "Lists every open port".
**Fix:** Add UDP (state-less) handling or say TCP-only.
**Brody decision:** No.

### M55 — `src/lib/recall.js:145-152` — `deleteStore()`'s success detail says "New snapshots will only appear if Recall is switched back on" — but deleting the store does *not* switch Recall off, so snapshots can reappear without any switch-back.
**Fix:** Reword to say Recall must also be disabled (`disableRecall()`).
**Brody decision:** No.

### M56 — `src/lib/store.js:306-315` — `impactByPeriod()` returns *counts of `action` events* for week/month/year, not the MB/actions the lifetime counter holds — a caller displaying these as impact numbers is showing event counts under an impact label.
**Fix:** Rename or compute real per-period sums.
**Brody decision:** No.

### M57 — `src/lib/usb.js:59-65` — `setStorageBlocked()` returns `{ok:true}` on a zero exit code without reading the value back; a `reg add` that silently didn't apply (permissions/policy) is reported as success.
**Fix:** Read back `storageBlocked()` and confirm.
**Brody decision:** No.

### M58 — `src/lib/contextmenu.js:47-64` — `list()` issues one `reg query` per handler sequentially (N+1 queries); slow on handler-heavy systems.
**Fix:** Batch with a single recursive query.
**Brody decision:** No.

### M59 — `src/renderer/app.js:232` — BamCoach action buttons break if a process name contains an apostrophe (raw JSON in a single-quoted attribute).
**Fix:** Use `esc()` like line 2549.
**Brody decision:** No.

### M60 — `src/renderer/app.js:1490` — Battery capacity shows garbled units "41.9 GB of 50.0 GB mWh" (mWh values ×1,000,000 then fmtBytes + "mWh").
**Fix:** Raw values with thousand separators + "mWh".
**Brody decision:** No.

### M61 — `src/renderer/app.js` + `src/main.js` (`process:end`) — "End process" has no confirmation anywhere (renderer or main).
**Fix:** Add a confirm dialog — or keep one-click if Brody prefers it.
**Brody decision:** YES — he may prefer one-click.

### M62 — `src/renderer/app.js` — Filescan/LAN progress events are wired in preload and sent by main but the renderer never subscribes (`onFilescanProgress`/`onLanProgress`/`onShieldIncidentUpdated`) — UI sits on static "Scanning…" with no live progress.
**Fix:** Subscribe and render progress.
**Brody decision:** No.

### M63 — `src/renderer/app.js:955-957` — Power-mode confirm silently does nothing on failure; "Try it for a day" toast can lie (no else branch).
**Fix:** Add the else branch / error path.
**Brody decision:** No.

### M64 — `src/renderer/styles.css` — Narrow windows (~800px): `.grid.c2` never collapses and `.row-flex` never wraps; dashboard inline grid `1.15fr 1fr` also never collapses — horizontal overflow/scrollbar at the exact size the previous bug report cared about.
**Fix:** Media query + flex-wrap.
**Brody decision:** No.

### M65 — `src/main.js:1314-1340` — `coach:action` restart-pc lies on non-Windows
**What's wrong:** On non-win32 the `shutdown` call is skipped but it still returns `{ok:true, note:'Restarting in 5 seconds.'}`.
**Fix:** Return an honest unavailable error off Windows.
**Brody decision:** No.

### M66 — `src/main.js` (photos:delete, installers:delete, shredder:shred dialogs) — Delete confirmations show count, not files
**What's wrong:** The dialogs show only a count (`filescan:delete` shows the first 10 paths). User can't verify what's being deleted.
**Fix:** List paths.
**Brody decision:** No.

### M67 — `src/main.js:234,431` — `sandbox: false` on the main window and widget window
**What's wrong:** `contextIsolation` is on and `nodeIntegration` off, so this is hardening, not a hole.
**Fix:** Consider `sandbox: true` (test preload still works).
**Brody decision:** No.

### M68 — `src/main.js` (end of file) — Dead IPC handler `app:open-external`
**What's wrong:** Registered but not exposed in `src/preload.js` (only `openPath` is).
**Fix:** Remove it or expose it.
**Brody decision:** No.

### M69 — `src/main.js:1232-1240` — `score:compute` calls `computeScore(ctx)` twice. Cosmetic perf.
**Fix:** Call once, reuse the result.
**Brody decision:** No.

### M70 — `src/main.js` (`cc:import`) — Import trusts imported JSON contents
**What's wrong:** Only `Array.isArray` checks on profiles/schedules/procRules/disallowed/keepRunning — an imported file could inject a keep-running entry that relaunches an arbitrary exe every 20s. Import is user-initiated via file dialog, so low risk.
**Fix:** Validate entries (paths, shapes, allowed fields).
**Brody decision:** No.

### M71 — `src/main.js` (20s enforcement loop) — Disallowed-process event spam
**What's wrong:** The loop adds a Time Machine event every tick while a disallowed process keeps respawning.
**Fix:** Dedup/cooldown.
**Brody decision:** No.

### M72 — `src/main.js` (`games:overlay`) — Game overlay dead code
**What's wrong:** The overlay HTML does a pointless `fetch('about:blank')` every 2s.
**Fix:** Remove.
**Brody decision:** No.

---

## Items needing Brody's decision (6)

1. **I5** — Quarantine format: strip/neutralise the extension (`.quarantined`) vs keep `.exe` in the vault? And restore behaviour when the destination now exists?
2. **I6** — Restore-all UX: confirm per file vs restore-all, if the restore flow changes?
3. **I10** — "Roll back driver" wording/behaviour: it currently uninstalls + rescans and hopes a previous driver exists; rename/rework or keep?
4. **I39** — Four dead Control Centre switches (`aiTabSleep`, `aiStandbyPurge`, `aiPriorityBoost`, `standbyReclaimer`): wire them up or remove them from the Control Centre?
5. **M61** — "End process": add a confirmation dialog, or keep one-click?
6. **Open question (not yet a finding)** — Known-good trust is weak: `src/main.js` `startDownloadsWatcher` adds a file's hash to `knownGoodHashes` when the cloud verdict is 'unknown' and local checks found no issues; `src/lib/reputation.js:70` then returns verdict 'known' ("seen this exact file before and it was fine") for it forever. Whether that is acceptable depends on what the watcher actually checks. Related judgement call: whether the clipboard log should keep *any* wallet-address record at all (I47) — safe default is kind+timestamp only.

Everything else in this list is a straight bug/security fix with the fix stated — no decision needed.

---

## Verified clean (spot-checked, not findings)

- **Auth:** scrypt N=16384, timingSafeEqual, recovery keys, rate limiter 5/min — solid. Test-auth 55/55.
- **Updater:** autoDownload/autoInstallOnAppQuit off, plain-word errors, test hooks env-only. Test-updater 23/23 on re-run.
- **Tray menu fix:** defensive on every layer; live app reports it present. (Native right-click render still unverified headlessly — final proof is Brody right-clicking on his PC; already known, not re-litigated.)
- **Self-heal:** high-CPU restart DOES check PROTECTED; leak restart only touches browsers; parental tick checks PROTECTED; `process:end` checks protected-by-name + pid ≤ 4.
- **Store defaults:** thorough (`engineDb`, `gameopt.records` present; `_load` merges over defaults).
- **Control Centre catalogue:** locks only the Defender status watch (`locked: true`) as the README claims.
- **README honesty claims:** spot-checked consistent.
- **Renderer wiring:** all 287 `window.bam.*` calls exist in preload; all 290 preload channels have a main.js handler; all 20 `on*` subscriptions exist and are sent; every delete/shred/uninstall path gets a native confirm in main; sub-scores show "Not available" with reasons; auth screen uses the fixed `margin: auto` pattern; first-run report and drawer scroll at short heights; `widget.html` clean.
- **Security libs:** no `eval`/`Function` constructor, no `exec`/`execSync`/`spawn` with shell strings anywhere in the security batch — all child processes use `execFile` with argument arrays (PowerShell `-Command` strings are the injection surface: I8, I15, I42). `breach.js` k-anonymity is correct (uppercase SHA-1, 5-char prefix, local suffix match). Engine signature comparison, entropy thresholds, and PE packer/import checks are sound as written; EICAR hash is computed from the literal string at runtime in both `engine.js` and `reputation.js`. `reputation.js` clean; `breach.js` clean; `report.js` clean; `security.js` clean within scope.
- **System libs:** `telemetry.js:165` multiplying `memRss` by 1024 is **correct** (verified against the installed `systeminformation` source — `memRss` is KiB on every platform; the 1024× error lives only in `governor.js`). Per-app power profiles ARE wired (`main.js:1035-1043`); tab auto-sleep IS wired via `tabSleepRules` (`main.js:868`); `canaryFiles`/`modelIntake` are handled in `applyToggle` (`main.js:582-591`); `score.js`'s "unknown, never 80/85" sub-score rule is correctly implemented. `mempressure.js`, `standby.js`, `battery.js`, `process-info.js` clean.
- **Also checked, not bugs:** `selfheal.js`'s temp-clear rule lives in `main.js:825`, not the module — split across files, not missing. `respguard.js`/`selfheal.js` assume store defaults (`respLog`, `selfHealHistory`) exist — they do. The health-report PDF formats `fw.profiles` (an array of objects) via `Object.entries`, producing `0: [object Object]` — noted in passing, not counted (main.js, out of the lib batches' scope; fold into a PDF pass if one happens).

## Known limits (already known, not re-litigated)

- Windows NSIS build can't run on this Linux VM (no wine); native Windows tray rendering can't be tested headlessly.
- Two items could not be fully verified from code alone: the exact GTA V `settings.xml` attribute form (high confidence from the format, worth one check against a real file — I29) and whether the x86 VC++ runtime is really missed under `WOW6432Node` on Brody's machine (M34).

## Per-file verdicts (all files read)

| Area | Clean | Has issues |
|---|---|---|
| `src/main.js` / `src/preload.js` / auth / updater / tray / store / score / gaming (core pass) | auth, updater, tray-menu, store defaults, self-heal guards | `games:boost` (I61), auth gate renderer-only (I62), `engine:restore` (I63), null-score mood (M20), restart-pc lie (M65), count-only delete dialogs (M66), `sandbox: false` (M67), dead `app:open-external` (M68), double `computeScore` (M69), `cc:import` trust (M70), event spam (M71), overlay `fetch('about:blank')` (M72) |
| Renderer (`app.js`, `styles.css`, `widget.html`) | `widget.html`; all 287 `window.bam.*` calls wired; all 290 preload channels handled | I56–I60, M59–M64 |
| Security core (27 files) | `breach.js`, `reputation.js`, `report.js`, `security.js` | C6–C9, I1–I18, M1–M19 |
| System / perf (36 files) | `mempressure.js`, `standby.js`, `battery.js`, `process-info.js` | C10–C14, I19–I41, M20–M43 |
| Misc / privacy (27 files) | — (every file had at least a minor) | C1–C5, I42–I55, M44–M58 |

*End of review. No app files were modified. The only file written was this list.*

---

## Brody's decisions — 2026-11-25 ~04:28 MST (answered in chat)

All 6 decisions answered. Fix scope still to confirm (all 149 vs criticals first).

### 1. Quarantine format (I5) — DECIDED
- Replace `.exe` with `.QUARANTINE` at the end where the `.exe` was.
- File must actually be MOVED into the quarantine vault.
- Vault must keep things safe and monitored in a proper fashion — research how real AV vaults work (Defender / Avast Chest / Malwarebytes) and match that: encrypted/isolated, cannot execute, metadata kept separately, per-item review.

### 2. Restore-all UX (I6) — DECIDED
- One-by-one review, not restore-all. Per file: keep in quarantine / fix (restore) / get rid of it (delete).
- Each file's page shows full info: what the file is, when it got on the computer, and an AI-searched answer on what it most likely is for.

### 3. Driver rollback (I10) — DECIDED
- Real rollback: back drivers up first so a previous driver actually exists to roll back to.
- If no previous driver exists, say so clearly, and show the closest option if he still tries to roll back that one.
- Do the driver-store search BEFORE he asks for the rollback (pre-scan), so the answer is ready when he asks.

### 4. Four dead Control Centre switches (I39) — DECIDED
- Wire all four up (`aiTabSleep`, `aiStandbyPurge`, `aiPriorityBoost`, `standbyReclaimer`). 100% working, flawlessly.

### 5. End process (M61) — DECIDED
- Press End → ONE warning popup → confirm → ends.
- Multi-select (select multiple processes at once).
- Show per process: RAM/memory usage, speed/CPU it's eating, how much ending it saves, its priority, and what it actually does — Task Manager x100, user-friendly.

### 6. Known-good trust + clipboard (open question + I47) — DECIDED
- If a file isn't fully trusted and its origin/purpose is unknown, it stays untrusted until thoroughly scanned and checked for weird activity — including running without the user doing anything.
- The virus database must hold lists of malicious activity and what weird activity looks like; a match means do not trust it — quarantine and vault it.
- Be honest about trust levels and any info held on anything.
- Have processes to work out where things came from, what they are for, whether they should be on the computer, and what happens if removed.
- If origin/purpose is unknown AND it matches nothing in the database or history, it can most likely be deleted without issue — it probably doesn't need to be on the computer anyway. Stay cautious with it regardless.
- Clipboard wallet addresses: NO history saved. (Vaulted/encrypted would be acceptable in principle, but he doesn't need them saved at all.)

---

## Fix loop — agreed with Brody 2026-11-25 ~04:36 MST

Per item, in order:
1. **Issue** — in simple terms.
2. **Plan fix** — what will be done; or **options** if a decision from Brody is needed.
3. **Fix it.**
4. **List updated** — the item gets how it was fixed and whether it is fixed.

The 14-item Critical list above (presented 2026-11-25 ~04:32) is steps 1+2 for the Critical tier. Each item will be updated in place with its fix + fixed/not-fixed status as the work lands. After the tier, full re-review: confirm fixes, check old ones gone, check for new ones.

---

## New findings found during the Important-tier fix run

- **N1 (Important, fixed):** `src/main.js` `data:export` stripped passwords and the sign-in token but left both cloud API keys (`breachMail.apiKey`, `cloudRep.apiKey`) in the exported plaintext copy. Fix: both keys are now deleted from the exported copy, the same way the password fields already are. Verified: `/tmp/verify-wave2.js` (62/62).
- **N4 (Minor, fixed):** `quarantineVaultCount()` and the `engine:vault` handler counted/listed `.json` sidecars and `.vault-key*` files as vault entries (Threat Digest quarantine count inflated ~2x). Fix: both filter to non-`.json`, non-dotfiles. Verified: `/tmp/verify-wave2.js` (62/62) — real watcher lib: a vault holding one entry + sidecar + two key files lists exactly 1 entry.
- **N5 (Minor, fixed):** `shredder:vault` shredded EVERYTHING in the vault dir, including the vault key file — a partway-failed shred could leave encrypted entries unrestorable. Fix: the key files are preserved while vault entries remain; they are only shredded when the vault holds nothing else. Verified: `/tmp/verify-wave2.js` (62/62).
- **N6 (Important, fixed):** `engine:quarantine` did a plain `renameSync` of a live .exe into the vault, bypassing the encrypted `.QUARANTINE` vault format (the I5 bug persisting through the second entry point). Fix: it now routes through the watcher vault via a synthesised finding and `watcher.quarantine()`, reusing the exact encrypted-vault path, sidecar, and key. Verified: `/tmp/verify-wave2.js` (62/62).
- **N7 (Minor, deferred to the Minor tier):** Linux/dev only — `realbackup.js` non-Windows fallback copies the folder into itself. Not fixed in this run.
- **N8 (Minor, fixed):** `src/lib/controlcentre.js` `mempressureSampling` one-liner still said "The RAM Advisor can't answer until it has a week of data", contradicting the I40 fix. Fix: now "about 4 hours of samples". Verified: `/tmp/verify-wave2.js` (62/62).
- **N9 (Important, deferred):** CS2/Apex use Valve KeyValues — needs a KeyValues-aware editor; substantial new work, needs a decision. Not fixed in this run.
- **N10 (Important, deferred):** Elden Ring map values look wrong vs real files; needs a live check on Brody's PC to confirm. Not fixed in this run.
- **N11 (Important, fixed in rework 2026-11-25 ~07:50 MST):** Brody's decided End-process confirmation (decision #5, 2026-11-25 ~04:28: press End → ONE warning popup → confirm → ends, multi-select, per-process RAM/CPU/savings/priority/what-it-does) was never built — `process:end` killed instantly with no confirmation anywhere. Fix: a native warning dialog now gates `process:end` in `src/main.js` (after auth/protected/pid≤4 guards, before the kill; shows name, PID, MB freed; Cancel kills and records nothing). Multi-select was genuinely absent and is now built: per-row checkboxes + Select all + "End selected (N · ~M MB)" button + new `process:end-many` handler (exposed as `window.bam.endProcesses`) showing exactly ONE warning popup for the whole batch before killing anything, with refused entries listed as "Not ended". Priority is now shown in the "Why is this running?" drawer as the raw reported value ("—" when unreported; no class name derived, nothing invented). Verified: `/tmp/check-n11.js` 44/44 — handler bodies extracted verbatim and executed with stubbed dialog/auth/kill (Cancel = 0 kills/0 Impact; batch Confirm = exactly 1 dialog for 3 kills) + renderer functions driven with a fake DOM + `node --check` clean on all three edited files. Caveat: the live native dialog, real `taskkill`, and real Windows priority values still need Brody's PC to see end to end.
- **N27 (Important, fixed in rework 2026-11-25 ~07:50 MST):** `ipcMain.handle('rescue:sfc')` in `src/main.js` ran `sfc /scannow` with no `requireAuth()` gate — the only mutating handler found ungated in the re-review's 301-handler audit (mitigated by its own confirm dialog). Fix: the gate is now the first statement of the handler, before the confirm dialog, returning `{ ok: false, error: 'Sign in to BamBoost first.' }` when unauthenticated. Verified: brace-aware structural check `/tmp/rework-n27-check.js` 15/15 PASS + `node --check` clean. Caveat: verification is structural/code-path only — no live unauthenticated IPC call was tested (needs the running Electron app).
