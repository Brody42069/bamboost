# Minor-tier fix list — DRAFT (2026-11-25)

90 items (71 Minor items, M1–M72 minus M61 which is already fixed, plus 19 new-finding entries: N2, N3, N7/N13 counted once as the same defect, N12, N14–N17, N19–N22, N25, N26, N28–N32). ALL 90 ARE DONE — M1–M15 on 2026-11-26 (verified 47/47 in scripts/verify-minor-1-15.mjs), M16–M40 on 2026-11-27 (verified 144/144 in scripts/verify-minor-16-40.mjs), M41–M65 on 2026-11-27 (verified 152/152 in scripts/verify-minor-41-65.mjs), M66–M72 + the N entries on 2026-11-27 (verified 124/124 in scripts/verify-minor-66-72-n.mjs) — see the fix notes under each entry. N28 was verified NOT a bug (no fix needed — see its note). Two later findings are also fixed: N33 (null MB freed) and N34 (Battery Brain time-left /60) — both fixed 2026-11-27 and folded into v1.2.4. Nothing from this list is open.

### M1 — Scam check flags honest links
**Issue:** A link whose label is plain text like "PayPal" gets treated as a web address, so an honest link is flagged as a disguise.
**Planned fix:** Only compare the label and the link when the label is actually a web address.
**Fixed (2026-11-26):** scamcheck.js now skips the mismatch check unless the label starts with a scheme/www or looks like a dotted domain. Verified: `[PayPal](https://paypal.com/)` no longer flags; `[paypal.com](https://evil.example.com/)` and `[www.paypal.com](https://evil.example.com/)` still flag.

### M2 — Folder Guard misses bursts split across its 10-second window
**Issue:** Burst counting restarts at the first event, so 49 changes then 49 more across the boundary never trigger; the 60-second cooldown then blocks later bursts; and the file list mixes in other folders' changes.
**Planned fix:** Use a rolling window, and filter the file list to the guarded folder only.
**Fixed (2026-11-26):** watcher.js FolderGuard now keeps per-folder rolling timestamp lists (events inside the last 10 s, whenever they fell), a per-folder 60 s cooldown (was one global cooldown), and the burst file list is filtered to the burst's own folder. Verified with a faked clock: 49 events spread over 0–9 s + 49 more at 10.5 s fires (old code fired 0); a burst in a second folder 1 s later still fires.

### M3 — Removing a breach-alert email silently does nothing
**Issue:** Removing an email compares the typed address exactly against stored lowercase addresses, so a differently-cased address never matches and still reports success. Checking all emails also stamps "last checked now" even when every check failed.
**Planned fix:** Trim and lowercase before comparing; only stamp the check time when at least one check worked.
**Fixed (2026-11-26):** breachmail.js removeEmail() now trims/lowercases the input and returns `removed` (count actually removed); checkAll() only stamps `lastCheck` when at least one check succeeded. Verified: removing `'  USER@Example.COM '` removes the stored `user@example.com` (removed=1); an all-failed checkAll leaves `lastCheck` unset while still reporting the error.

### M4 — Scan progress shows the wrong count
**Issue:** Progress reports how many big files were found instead of how many files were scanned.
**Planned fix:** Report the walk count.
**Fixed (2026-11-26):** filescan.js scan() now counts every walked file in the onFile callback and reports that in onProgress. Verified on a 26-file tree (25 small + 1 sparse 150 MB file): progress events run scanned=1…26, final scanned=26, bigFiles=1.

### M5 — Threat Digest under-counts incidents
**Issue:** The count is taken after cutting the list to the last 20, so 200 incidents show as "20 shield incidents".
**Planned fix:** Count first, then cut the list for display.
**Fixed (2026-11-26):** threatdigest.js now counts `allIncidents.length` before slicing the last 20 for display. Verified: 200 stored incidents report 200 and the verdict reads "200 shield incident(s)".

### M6 — System Restore status never actually answers
**Issue:** The "enabled" answer is worked out from the restore-point creation interval, which isn't whether System Restore is on — and the value is never even returned to the screen.
**Planned fix:** Read the real enabled state per drive and return it.
**Fixed (2026-11-26):** rollback.js restoreStatus() now reads the real per-drive state from the `SystemRestore` CIM class (Disabled: 0 = enabled, 1 = disabled) and returns `{ drives: [{drive, enabled}], enabled }` — `enabled` answers for C: when known, else whether any drive has it on, else null (unknown, never "off"). The RPSessionInterval query is gone. Verified structurally + on the honest non-Windows branch; the live Windows read still needs confirming on Brody's PC (the renderer does not display restore status yet — wiring it to the screen is a separate step).

### M7 — VirusTotal engine count leaves out timed-out engines
**Issue:** The "X of Y engines" total skips timeout categories, so the total is too small. The download code also has no size limit, so a huge reply is swallowed whole.
**Planned fix:** Include every result category in the total, and cap the response size.
**Fixed (2026-11-26):** cloudrep.js now sums ALL numeric values in `last_analysis_stats` for the total, and both postJson/getJson cap response bodies at 5 MB (over the cap the request is destroyed and the call fails honestly). Verified with a stubbed feed: stats with 3 timeouts + 1 confirmed-timeout read "2 of 72 engines" (old code: 68); a 6 MB reply is refused with "Response too large".

### M8 — Extension check can mix up browsers
**Issue:** If an extension record has no browser listed, "no browser" equals "no browser", so extensions from different browsers get flagged as the same browser.
**Planned fix:** Require a real browser name on both sides before comparing.
**Fixed (2026-11-26):** agentguard.js BragJack check now requires a truthy browser on both sides (`n.browser && ai.browser && n.browser === ai.browser`). Verified: an AI extension + a network extension both with no browser no longer flag; the same pair both in Chrome still flags.

### M9 — Canary files are only checked for existing, not for being untouched
**Issue:** Planting counts a file as planted if it merely exists, and the status check only looks at existence and change time — a tampered canary reads as healthy. Disarming also deletes any file with the canary name, whatever is inside it.
**Planned fix:** Check the file's contents match the canary text (by hash) when planting and when checking status.
**Fixed (2026-11-26):** canary.js now verifies contents against the planted template (fixed text + ISO stamp line). plant() only counts verified canaries and refuses to overwrite a foreign file of the same name; status() reports `intact`/`tampered` per canary and `allPlanted` now requires intact; disarm() only removes verified canaries. The live watcher in main.js also trips once on a tampered canary (even if its change time was preserved). Verified against a fake HOME: plant 3 → tamper 1 → status shows tampered, re-plant refuses it, disarm leaves it untouched.

### M10 — A too-big signature download can hang forever
**Issue:** When the download body passes 5 MB the request is destroyed, but nothing resolves the waiting promise, so it can hang forever.
**Planned fix:** Resolve with an error when destroying the request.
**Fixed (2026-11-26):** engine.js updateSignatures() now uses a settled-guarded `done()` — destroying the request on an oversize body resolves with "Signature feed response too large (over 5 MB)". Verified with a stubbed feed that emits 6 MB and never ends: the promise resolves with the error (old code never settled); a normal feed still works and hashes are lowercased on ingest.

### M11 — Behaviour checks have two small holes
**Issue:** Process IDs are pasted into a system query with no number check, and a suspicious program with no known parent is skipped entirely instead of being flagged as unusual.
**Planned fix:** Check each ID is a number; treat an unknown parent as unusual.
**Fixed (2026-11-26):** behavioral.js commandLinesFor() now only lets finite integer pids into the WMI query; scanLolBins() treats an unknown parent as unusual (the existing "launched by an unknown parent" detail now actually runs). Verified with a fake `powershell` on PATH and a faked win32 platform: query built was `ProcessId IN (123)` for pids `[123, '1; rm -rf /', ...]` (the hostile string never reached it); a powershell.exe with an unknown parent is flagged warn; one with a normal explorer parent and no flags is still not reported.

### M12 — The OneDrive backup message over-promises
**Issue:** It says files sync to the cloud just because OneDrive is running — running doesn't mean synced (pending files and sync errors are invisible to the program).
**Planned fix:** Soften the wording to say OneDrive is running but sync state isn't visible.
**Fixed (2026-11-26):** backup.js evidence now reads "files should sync, but BamBoost cannot see whether they have actually synced. Pending files and sync errors live inside OneDrive…". Verified: the old "files sync to the cloud" wording is gone from the source and no live status string claims a sync it cannot see.

### M13 — "Open Device Manager" says it worked even when it didn't
**Issue:** Launching Device Manager is fire-and-forget and always returns success, even if it fails to open.
**Planned fix:** Report launch errors through the callback.
**Fixed (2026-11-26):** undo.js devmgmt branch now judges launch success from the child-process `spawn` event (opened) vs the `error` event (did not open), with a 5 s grace timeout so it never hangs the undo; non-Windows returns an honest "Device Manager is a Windows feature." (execFile's callback only fires when mmc exits, so it cannot report launch success — hence the spawn-event approach.) Verified on Linux (honest unavailable error) + structurally for the spawn/error paths; the live Windows launch still needs confirming on Brody's PC.

### M14 — Recycle Bin list is empty on Linux (collision half already fixed)
**Issue:** The collision-numbering half is fixed — the I7 rework loops the "(restored N)" suffix until the name is free (confirmed in the code). The list half is still open: on non-Windows it looks for Windows-style $I files in the Linux Trash folder, where the format is .trashinfo, so it always returns empty on Linux.
**Planned fix:** Return an honest "not supported" on non-Windows (or read .trashinfo files).
**Fixed (2026-11-26):** Took the better option — recovery.js now reads .trashinfo files on Linux: list() returns real trashed files with their original Path and DeletionDate, restore() moves the file back and clears the .trashinfo (the $I cleanup is skipped harmlessly on Linux), and entries without metadata are skipped rather than guessed. Verified against a fake ~/.local/share/Trash fixture: 1 item listed with the right path/date, the metadata-less orphan skipped, restore moved the file back and removed the .trashinfo.

### M15 — The file-delete helper has no safety of its own
**Issue:** The delete function deletes permanently with no confirmation inside it — safety depends entirely on the caller remembering to ask. The in-app caller does ask.
**Planned fix:** Write down the caller-must-confirm rule, or move deletes to the Recycle Bin.
**Fixed (2026-11-26):** Took the stronger option — filescan.js deleteFiles() now refuses unless the caller passes `{ confirmed: true }`, so the primitive can no longer be reused silently; the rule is also documented in the JSDoc. The only caller (main.js filescan:delete) passes the flag after its confirmation dialog. Verified: delete without the flag is refused and the file survives; with the flag it deletes.

### M16 — Game protection lists the wrong program names
**Issue:** The never-slow-down list has "fortnite.exe" but the real program is "FortniteClient-Win64-Shipping.exe", so those games aren't actually protected.
**Planned fix:** Match by part of the name, or add the real shipping-exe names.
**Fixed (2026-11-27):** gaming.js / sleepmode.js / respguard.js NEVER lists now include `fortniteclient-win64-shipping` and `valorant-win64-shipping` — the real shipping-exe names (`fortnite.exe`/`valorant.exe` never matched the real processes). Verified: all three regexes contain both names; games.js KNOWN_GAMES already had them.

### M17 — Backups can be aimed at themselves
**Issue:** Nothing checks the backup destination isn't inside a folder being backed up (Documents into Documents\Backup grows every run), isn't the source itself, or is even writable. A good run also leaves an old error message from an earlier failure.
**Planned fix:** Refuse a destination inside a source folder; clear the old error on success.
**Fixed (2026-11-27):** realbackup.js now validates the destination in setDest() — and re-validates in runBackup(), so a destination picked before the fix can't run a bad backup: refuses a destination inside a source folder, equal to one, or containing one (e.g. the home folder), and refuses a destination that can't be created/written to (Windows paths compared case-insensitively). A good run now clears the stale lastError. Verified: destinations inside Documents, equal to Documents, and the home folder are all refused with a plain reason; a folder outside the sources is accepted and stored; runBackup refuses a pre-existing bad destination. (Also covers the self-copy half of N7/N13; the cp nesting half is still open.)

### M18 — A file named svchost.exe.exe slips past the lookalike check
**Issue:** Only the last extension is stripped, so "svchost.exe.exe" yields "svchost.exe", which isn't in the system-names list and is missed.
**Planned fix:** Strip every extension, or check the first part of the name.
**Fixed (2026-11-27):** watcher.js mimicCheck() now strips EVERY extension (`fileName.split('.')[0]`), so `svchost.exe.exe` → `svchost` and is caught. Verified: svchost.exe.exe, svchost.exe, explorer.exe.exe and SVCHOST.EXE.EXE all flag; myapp.exe doesn't.

### M19 — A bad cloud-lookup address crashes instead of reporting an error
**Issue:** An invalid URL throws inside the promise, so the hash check rejects instead of returning a clean "didn't work" result, and callers show a misleading "could not read the file" message.
**Planned fix:** Catch the error around the request and return an error result.
**Fixed (2026-11-27):** cloudrep.js postJson()/getJson() catch invalid-URL throws and resolve `{ status: 0, error: 'Invalid feed URL: …' }` instead of rejecting, so callers no longer show the misleading "could not read the file" message. Verified: checkHash with a generic feed URL of 'not a url' resolves with ok:false and 'Feed returned 0: Invalid feed URL: not a url?hash=aabbcc'.

### M20 — The PC Score's sub-scores are made up, and the mood lies when nothing was measured
**Issue:** Sub-scores like 96/55 are invented precision from a yes/no reading, and when no measurement exists at all the callers turn "unknown" into 0, which reads as "Protected". Note: the score code itself now returns an unknown headline when nothing was measured — the lie now happens only at the call sites that turn null into 0.
**Planned fix:** Label the ladder as rough, and stop turning unknown into 0 at the call sites — show "unknown" instead.
**Fixed (2026-11-27):** score.js computeMood() now returns Unknown (❓, "Not enough could be measured…") when the score is null, placed after the real-reading branches (overheat/high-load/uptime/idle still answer first); the header comment labels the sub-scores a ROUGH ladder (96/55 security, 95/80/60 bands are coarse, not precise). The two call sites that turned null into 0 (main.js `sc.score == null? 0` and `scoreRes.score || 0`) are removed — null flows through (main.js:1476 and health-report.js:57 already passed null through; app.js:1932 already renders a null liveScore as 'n/a'). The renderer (index.html) gained a hint line under #sub-scores labelling them rough bands. Verified: null score → Unknown; a real 95 still reads Flying; a real high-load reading still beats the Unknown branch.

### M21 — The score can crash when startup data is missing
**Issue:** The code filters the startup list without checking it exists, so it throws when the entries are missing even though the data says "available".
**Planned fix:** Guard it.
**Fixed (2026-11-27):** score.js computeScore() now guards `Array.isArray(ctx.startup.entries)` — a missing list counts as 0 enabled items, not a crash. Verified: computeScore with available startup but no entries list returns without throwing (score null = nothing measurable); two enabled entries still cost 2 points (94 on a 100-2-2-2 test case).

### M22 — "No network traffic" is shown when the network reading failed
**Issue:** Upload/download default to 0 when the network stats call fails, so a failed reading looks like a quiet network.
**Planned fix:** Use "unknown" instead of 0.
**Fixed (2026-11-27):** telemetry.js networkStats() failures now return netUpBps/netDownBps (getOverview) and upBps/downBps (getNetwork) as null = unknown, not 0; an empty interface list is still a real 0. Verified with a stubbed failing networkStats: both functions return null; fmtBps(null) already renders '—'; the chart only plots cpu/memPct; widget.js already null-guards.

### M23 — AI Mode lists a service name that is never a program name
**Issue:** 'wuauserv' is a Windows service name, never a process name — a dead entry in the background-programs list.
**Planned fix:** Remove it.
**Fixed (2026-11-27):** aimode.js BACKGROUND_NAMES no longer contains 'wuauserv' (a service name, never a process name; the set is matched against `p.name` only). Verified: the set no longer has it and still holds real process names (10 entries).

### M24 — Graphics cards with a comma in the name break the readings
**Issue:** The graphics data is split on commas, so a card name containing one breaks the parsing, and only the first card is used for the usage % on multi-card machines.
**Planned fix:** Parse the output properly (or use quoted CSV); add up usage across all cards.
**Fixed (2026-11-27):** vram.js has a new parseCsvLine (double-quoted fields, `""` escapes) for nvidia-smi CSV — a GPU name with a comma no longer splits columns; usedPct now sums used/total across ALL GPUs (was gpus[0] only). The parser is hoisted to module level and exported so it can be unit-tested. Same parser used for the per-process query. Verified: a quoted comma name parses as one field; doubled quotes unescape; a plain line still splits; status() without nvidia-smi is honestly unavailable.

### M25 — Moving a model can leave a half-copied file behind
**Issue:** If the copy fails partway, the partial destination file is left there. Scanning also calls the roots function twice, re-reading the disk.
**Planned fix:** Delete the partial file on error; call the roots function once.
**Fixed (2026-11-27):** models.js scan() resolves roots once into resolvedRoots (was calling defaultRoots() twice); move() deletes a partial destination file if the copy fails partway (hash-mismatch delete already existed). While verifying, two more throws in the same function were found and fixed: an unreadable source (hash read) and an uncreatable destination folder now return clean errors instead of throwing out of move(). Verified: scan finds models in the given roots and reports them; a good move copies byte-for-byte and removes the original; a directory passed as the source returns 'Could not read the source file' with no partial file left.

### M26 — Two parts of the app disagree on memory %
**Issue:** The RAM advisor uses one memory definition (used) while the dashboard and coach use another (active), so they can show different percentages.
**Planned fix:** Use one definition everywhere.
**Fixed (2026-11-27):** ram.js sample() now uses mem.active (same definition as Dashboard/Coach/PC Score) instead of mem.used (total − free, which counts cache). Verified: sample memPct matches mem.active/total exactly (74 on this machine at check time).

### M27 — Cleanup sizes can silently undercount
**Issue:** The "truncated" flag isn't set when the file cap is hit exactly as the outer loop ends, so scans can undercount without saying so. Chrome cache also only covers the Default profile.
**Planned fix:** Set the flag on the cap path; cover all profiles.
**Fixed (2026-11-27):** cleanup.js dirSize() now sets truncated=true when the cap is hit exactly as the outer loop ends but the stack still holds unwalked folders; Chrome/Edge cache now covers ALL profiles under User Data via new chromiumCacheDirs()/chromiumCacheSize() (locations use the `chromium:` key); deleteItems() refactored with a deleteContents(dir, locName) helper used by both the chromium branch and the generic dir branch (I21 count-after-delete preserved). The helpers are exported for testing. Verified: 3 profile caches found and summed (100+200+50 = 350 bytes, 3 files); dirSize flags truncated when the cap is hit with folders unwalked, and doesn't when the tree fits.

### M28 — The disk-health report is blank where it shouldn't be
**Issue:** The SMART data map is built but never used, so the Windows branch always reports no SMART status. A little wear with few power-on hours also leaves the verdict blank, and wear over 100% gives a negative "years left".
**Planned fix:** Use the SMART map or drop it; handle the edge cases.
**Fixed (2026-11-27):** ssd.js Windows branch now matches SMART status by model name (FriendlyName vs layout name, case-insensitive); the unused smartByDevice map was removed; wear >100% clamps yearsLeft to ≥0; small wear + ≤100 power-on hours gets a real verdict ("too few power-on hours to project"); wear null gets the "not exposed" verdict instead of blank. Verified: forecast() runs on Linux without throwing and every disk gets a verdict; Windows-branch behaviour verified structurally (live Windows proof still needs Brody's PC).

### M29 — The fan "danger" warning fires on one instant reading
**Issue:** Danger fires on a single reading at or over 90 °C, while the header promises "sustained" heat.
**Planned fix:** Require sustained readings over the documented window.
**Fixed (2026-11-27):** fan.js danger now requires CPU ≥90 °C continuously for 60 s (DANGER_SUSTAINED_MS, module hotSince state; a sub-90 or missing reading resets it); probe() returns hotNow/hotForSec too; exports _resetHotSince for tests. Header documents the window. Verified with a stubbed temperature + faked clock: one 95 °C reading → hot but not danger; 30 s → still not danger; 61 s → danger; a 70 °C or missing reading resets the window.

### M30 — Focus Mode writes the wrong setting and ignores its own value
**Issue:** The on/off value is worked out and never used, and the header names one registry key while the code writes a different one.
**Planned fix:** Use the value; agree header and code on one key.
**Fixed (2026-11-27):** focus.js focusAssist() now writes HKCU\\…\\Notifications\\Settings\\QuietHours, value Enabled, using the computed value (on? '1': '0'); the old NOC_GLOBAL_SETTING_TOASTS_ENABLED write is gone, so header and code agree on one key. Verified structurally + on the honest non-Windows branch; the live Windows write still needs confirming on Brody's PC.

### M31 — A failed battery reading is treated as "plugged in"
**Issue:** If the battery check throws, the scan gate treats unknown battery state as plugged-in (fail-open).
**Planned fix:** Return unknown and skip the gate (or fail closed).
**Fixed (2026-11-27):** idle.js onBattery() catch now returns { onBattery: null, hasBattery: null, unknown: true, reason }; scanAllowed() fails closed on unknown battery (adds a blocking reason) instead of treating it as plugged-in. Verified with a stubbed failing battery read: unknown with nulls; a battery-less machine still reports hasBattery:false; a real read still works.

### M32 — "Usual bedtime" breaks across midnight
**Issue:** The night-hour learner takes a plain middle of the hours, so 23, 0, 1 gives 1 instead of 0.
**Planned fix:** Use circular (wrap-around) maths.
**Fixed (2026-11-27):** hibernate.js learnNightHour() now takes the circular mean over the 24-hour clock (23, 0, 1 → 0); invalid hours filtered; a near-zero resultant (hours spread all round the clock) returns null. Verified: 23/0/1 → 0; 22/23/0 → 23; 0/6/12/18 → null; invalid hours filtered; fewer than 3 nights → null.

### M33 — Any Java program is called "Minecraft"
**Issue:** 'javaw.exe' is labelled Minecraft (Java), so any Java app gets misidentified and can inherit Minecraft's boost profile.
**Planned fix:** Identify by the program's command line, not the exe name alone.
**Fixed (2026-11-27):** games.js 'javaw.exe' removed from KNOWN_GAMES; identifyGame(processName, commandLine) returns 'Minecraft (Java)' for javaw only when the command line matches /minecraft|net\.minecraft|mojang/i, else null. main.js foreground loop now fetches Name + CommandLine via Get-CimInstance Win32_Process (was Get-Process.ProcessName), strips a trailing .exe, and passes the command line through. Verified: javaw + Minecraft command line → Minecraft (Java); javaw + another jar or no command line → null; Fortnite still identifies. Live Windows foreground fetch still needs confirming on Brody's PC.

### M34 — The game doctor promises a DirectX check it doesn't do
**Issue:** The header promises the DirectX version from the registry but only checks one DLL file exists. The 32-bit VC++ check also looks in the 64-bit registry view, so a 32-bit runtime may be missed and falsely warned about — worth one check on Brody's PC.
**Planned fix:** Do the registry DirectX check; query the 32-bit view for 32-bit runtimes.
**Fixed (2026-11-27):** gamedoctor.js directX() is now async and reads the real version from HKLM\\SOFTWARE\\Microsoft\\DirectX /v Version (returned as `version`; diagnose shows it in the finding); vcRuntimes() x86 query adds /reg:32 so 32-bit runtimes are read from the 32-bit view. No other directX() callers (diagnose only). Verified on the honest non-Windows branches; the live registry reads still need confirming on Brody's PC.

### M35 — The Epic Games finder guesses an exe
**Issue:** If it can't find the Epic launcher it falls back to the first exe alphabetically, despite the "never guess an exe" header.
**Planned fix:** Return "not found" instead of guessing.
**Fixed (2026-11-27):** gamelauncher.js findEpicExe() returns null when no exe name resembles the folder name (old exes[0] guess removed); the caller already falls back to opening the Epic launcher in that case. Verified: a folder with only unrelated exes → null; a folder with a matching exe still finds it; a missing folder → null.

### M36 — The model-file fallback scan misses some dangerous calls
**Issue:** The search pattern for three-part calls never occurs in a real file, so those are missed. Two opcodes (BYTEARRAY8, NEXT_BUFFER) also stop the strict parse early on newer files, leaving only the fallback scan.
**Planned fix:** Fix the search pattern; handle the two opcodes.
**Fixed (2026-11-27):** modelintake.js raw-scan needle is now the FULL dotted module path + name (`urllib.request\nurlopen\n`) in both finish() and rawScanFile() (old first-part-only needle never occurred for three-part callables); strict parser gained protocol-5 opcodes BYTEARRAY8 (0x96, with a truncated-buffer guard), NEXT_BUFFER (0x97), READONLY_BUFFER (0x98). Note: the issue text also names only BYTEARRAY8/NEXT_BUFFER — READONLY_BUFFER was handled alongside since it is the same family (0x98). scanPickleBytes is called unguarded at line 722 (pre-existing exposure for other opcodes, unchanged). Verified: a protocol-0 pickle GLOBAL-ing urllib.request/urlopen flags dangerous; rawScanFile finds the full-path needle and does NOT match the old first-part-only text; BYTEARRAY8 + NEXT_BUFFER + READONLY_BUFFER parse without throwing; a truncated BYTEARRAY8 falls back to a raw scan instead of throwing.

### M37 — Control Centre logs a fake RAM number and can trigger Battery Saver with no battery
**Issue:** The change log always writes deltaMB: null, so the promised measured RAM change per toggle is never recorded. The balanced defaults are a hand-written copy of the store defaults (drift risk), and an unknown battery % counts as "below threshold", so Battery Saver can trigger with no battery reading.
**Planned fix:** Measure and record the real delta; derive defaults from the store; treat unknown battery as "no match".
**Fixed (2026-11-27):** (1) deltaMB: logChange() now accepts an optional measured deltaMB (default null — unmeasured, never invented); main.js measures the REAL delta — system available-memory change via telemetry.getOverview().memFree, before vs 10 s after — on every path that logs a change (cc:set-toggle, cc:temp-toggle + the 60 s temp-restore loop, cc:set-mode, applyProfile/clearProfile, cc:revert-change, cc:import, cc:reset-section). The old code measured the app's own RSS, which is not what a toggle does to the PC. (2) balancedDefaults() is now derived from store.js DEFAULTS (store.js now exports DEFAULTS; controlcentre requires it — no circular-import risk, store requires only fs/path/secrets); every catalogue row with a path (73 rows) matches its store default, and modeDiff() still works (balanced = 0 changes on a fresh store, featherweight = 45, fullpower = 12). (3) profileMatches() battery branch: an unknown percent (null) no longer matches, and hasBattery === false no longer matches. Verified: 144-check script (scripts/verify-minor-16-40.mjs) — all M37 checks pass, including all 9 measured paths wired in main.js and the battery cases.

### M38 — Game-optimiser backups are written before the file is even checked
**Issue:** The backup is saved before JSON validation, leaving orphan backups when the config is invalid or nothing changes. The settings store is also assumed to exist — older saves without it would throw.
**Planned fix:** Validate before backing up; default the store if missing.
**Fixed (2026-11-27):** gameopt.js apply() now validates/parses the config and computes changes BEFORE creating any backup — the backup is made only when there are real changes to write, right before the write (a failed backup now also blocks the write with a clean error instead of changing anything). No-changes early returns happen before any backup is created. store.data.gameopt is defaulted to { records: [] } in apply(), revert(), and the main.js gameopt:records handler, so older saves without the section no longer throw. Verified with a fake HOME + Cyberpunk 2077 config: invalid JSON → refused, no backup; already-matching config → no changes, no backup; config needing changes → exactly one backup holding the ORIGINAL file, record stored; revert with no gameopt section → clean 'No backup found', no throw.

### M39 — Power profiles accept any text as an ID
**Issue:** setActive() takes any string as a GUID with no check. Harmless — Windows rejects it — but the error is generic.
**Planned fix:** Check the GUID format for a clearer error.
**Fixed (2026-11-27):** powerprofiles.js setActive() validates the GUID format first (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i) and returns a plain error naming the bad value; the check runs before the platform guard (a bad GUID is bad on any platform). Verified: 'not-a-guid', 123 and '' are refused with the GUID error; a well-formed GUID passes validation and then hits the honest Windows-only gate on this machine.

### M40 — A boost preset says it worked when the process list failed
**Issue:** applyPreset returns ok: true even when reading the process list failed outright.
**Planned fix:** Return ok: false with the reason.
**Fixed (2026-11-27):** governor.js applyPreset() now try/catches the process-list read; on failure it returns { ok: false, error: 'Could not read the process list…' } instead of silently treating the failure as an empty list and reporting ok:true with 0 slept. (memBefore/memAfter already null-handle to freedMB: null.) Verified with a stubbed failing si.processes(): ok:false with the process-list error.

### M41 — The browser relaunch doesn't wait for the old browser to close
**Issue:** After a fixed 1.5-second wait it relaunches even if the old browser hasn't exited — risk of a second copy or a locked profile.
**Planned fix:** Wait for the old process to actually exit (with a timeout) before relaunching.
**Fixed (2026-11-27):** tabs.js relaunchWithDebugging() now waits for the old browser to actually exit via new exported waitForProcessGone(isGone, timeoutMs) — tasklist poll on Windows, pgrep on Linux, 250 ms ticks, 15 s timeout — instead of the fixed 1.5 s sleep; it returns oldBrowserExited and relaunches anyway after the timeout, saying so honestly (oldBrowserExited: false) instead of pretending the wait worked. main.js tabs:relaunch notes it in the Time Machine event when the old browser lingered. Verified: waitForProcessGone resolves true at once when already gone, polls until gone, and times out false after ~600 ms on a 600 ms budget.

### M42 — The battery report always uses the same file name
**Issue:** The report is written to a fixed path in the temp folder, so runs can clash or overwrite each other.
**Planned fix:** Use a unique temp filename (or the app's own temp dir).
**Fixed (2026-11-27):** energy.js battery report now uses a unique temp file (bamboost-battery-report-<timestamp>-<random>.xml) and unlinks it after reading. Verified structurally (the fixed name and the unlink are both in source; the live powercfg run still needs Brody's PC).

### M43 — The RAM upgrade advice is wrong on machines that already have plenty
**Issue:** "Going from X GB to 16 GB" is wrong advice if the machine already has 16 GB or more.
**Planned fix:** Only suggest the upgrade when current RAM is below 16 GB.
**Fixed (2026-11-27):** ram.js upgrade advice is only offered when totalGB < 16 ("Going from X GB to 16 GB"); a machine at ≥16 GB is told 16 GB is not an upgrade and 32 GB is the next step; unknown RAM says "Going to 16 GB" with no invented "from". Verified: verdicts at 8/16/32/null GB for both advice branches.

### M44 — Driver dates show as garbage
**Issue:** The driver date is cut to 10 characters from a raw timestamp, giving "2024010100" instead of a date.
**Planned fix:** Format it as YYYY-MM-DD.
**Fixed (2026-11-27):** new formatDriverDate() in both updates.js and repair.js (exported from both) parses the leading YYYYMMDD of a CIM datetime ("20240101000000.000000-000" → "2024-01-01"); an already-ISO value passes through; an unparseable one is 'unknown' in updates.js and null in repair.js (the callers' existing fallbacks). All three slice(0, 10) driver-date sites replaced. Verified: CIM, ISO, null, garbage and month-13 inputs all format correctly.

### M45 — "Controlled Folder Access is off" is shown when it's actually unknown
**Issue:** When the Defender output can't be parsed, the number becomes NaN and falls through to the "Disabled" label with available: true — unknown is reported as disabled.
**Planned fix:** Return available: false on NaN.
**Fixed (2026-11-27):** updates.js controlledFolderAccess() now returns { available: false } when the parsed value is NaN instead of falling through to the "Disabled" label. Verified structurally (the live Defender read still needs Brody's PC).

### M46 — The privacy reader has dead code and fragile parsing
**Issue:** readConsent() works out a match from a regex and never uses it (dead code). The per-app parsing below it relies on fragile name-matching and can list an app twice if a subkey has more than one value.
**Planned fix:** Remove the dead code; parse by key path.
**Fixed (2026-11-27):** privacy.js dead keyMatch regex removed; the parse is extracted to exported parseConsentOutput(stdout, capability) — the app is the first path segment under the capability key, one entry per app (first Value wins), and nested subkeys file under the first segment. Verified on fake reg output: global Allow read, Skype Deny listed once despite two Value lines, a nested subkey filed as SomeApp.

### M47 — Dead date-conversion helper
**Issue:** filetimeToDate() is never used — PowerShell does the conversion inline.
**Planned fix:** Delete it.
**Fixed (2026-11-27):** miccam.js dead filetimeToDate deleted (usage.js and recovery.js keep their used copies). Verified: no references remain; node --check clean.

### M48 — A real Family Shield score of 0 reads as "no status"
**Issue:** The check treats a legitimate 0/100 score as "no status yet" (the next line already handles it correctly).
**Planned fix:** Check for null instead.
**Fixed (2026-11-27):** family.js plainStatus() checks score == null instead of !score, so a real 0/100 shows as "Score 0/100". Verified: score 0 → "Score 0/100"; 85 → "Score 85/100"; null → "Not connected — no status yet".

### M49 — Finding duplicate photos is slow and the count lies
**Issue:** Finding duplicates compares every pair of hashes (~12.5M comparisons for 5,000 files) on the main process with no way to cancel, and the file walk silently caps at 5,000 files but reports the count as if the whole tree was scanned.
**Planned fix:** Group hashes before comparing (or move off the main process); report the cap honestly.
**Fixed (2026-11-27):** photos.js groupNearDuplicates() extracted and exported — exact hashes union immediately, then distinct hashes are bucketed by 6 blocks (11/11/11/11/10/10 bits; pigeonhole: distance ≤5 shares a whole block), so only pairs sharing a bucket are compared. walkImages() now returns { files, truncated } and stops pushing at the cap; findDuplicates() returns capped; the renderer loadPhotos() shows the cap note. Re-review fix: the truncated flag first only checked stack.length, which lied when the cap was hit mid-directory with an empty stack — it now also tracks a hitCapWithWorkLeft flag set when the loop breaks at the cap. Verified: distance-5 groups, distance-6 doesn't, 5-bits-across-5-blocks groups via the shared 6th block, 6-bits-across-6-blocks doesn't; walk caps at 5 of 30 and says truncated (including the flat-directory case), and doesn't claim truncation under the cap.

### M50 — Wi-Fi signal can show as a negative percent
**Issue:** The signal is shown as signalLevel + '%'. If the value is in dBm (negative) on this platform the screen shows e.g. "-67%".
**Planned fix:** Check the unit and format it properly.
**Fixed (2026-11-27):** wifi.js new exported formatSignalLevel() — negative → "N dBm", else "N%", null → 'unknown' — used in the recommendation; the renderer LAN line uses the new fmtSignal() helper in app.js. Verified: -67 → "-67 dBm", 82 → "82%", 0 → "0%", null → "unknown".

### M51 — The widget can stall if one data source hangs
**Issue:** snapshot() waits on telemetry, memory, battery and network one after another with no timeout — a hung source stalls the 2-second widget refresh and piles up intervals. It also reads a settings key (ransomwareGuard) that doesn't exist — the real key is folderGuard.
**Planned fix:** Wait on all at once with timeouts; fix the key name.
**Fixed (2026-11-27):** widget.js snapshot() now runs telemetry/memory/battery/network concurrently via Promise.all + withTimeout(…, 5000) — a hung source reads null, never stalls; it reads the real folderGuard key (the ransomwareGuard fallback is gone). Verified with stubbed telemetry: all four sources land, folderGuard true/false both read correctly, and a hung getSystem() times out in ~5 s with the other three values intact.

### M52 — The app-updater list can upgrade the wrong app
**Issue:** The winget table is split on double spaces, so an app name containing them shifts the columns and the wrong id can be upgraded. Non-English winget output gives an empty list with no warning, and upgrade(id) passes the id unchecked.
**Planned fix:** Check the id shape and parse more defensively; warn on empty or non-English output.
**Fixed (2026-11-27):** winget.js new exported parseUpgradeTable() slices columns by the header's own column offsets (a name with double spaces no longer shifts the id); a missing header (e.g. non-English output) returns an honest failure, not an empty list; rows that can't be read are reported; upgrade() validates the id against exported WINGET_ID_RE; the renderer shows a note when rows were skipped. Re-review fix: a header found but with a missing column first reported "header not found" — it now says which case it is. Verified on a padded table with a double-spaced name, a non-English header, all-bad rows, and a header missing a column.

### M53 — Prefetch reading loads whole files and mislabels dates
**Issue:** prefetch() reads every .pf file fully into memory with no size cap, and falls back to the file's modified date as "last run" when the real run-time slot is empty — modified date is not a run time.
**Planned fix:** Read only the first 0x88 bytes; don't report modified date as a run time.
**Fixed (2026-11-27):** usage.js prefetch() reads only the first 0x88 bytes via open/readSync; the modified-date fallback is gone (an empty run-time slot → lastRun null, which the screen already shows as "usage unknown"). Verified structurally (the live Prefetch read still needs Brody's PC).

### M54 — "Every open port" only lists TCP
**Issue:** listeningPorts() only reports TCP listeners — UDP listeners are never listed despite the header saying every open port.
**Planned fix:** Add UDP handling, or say TCP-only.
**Fixed (2026-11-27):** ports.js uses ss -tulnp on Linux + UDP parsing (UNCONN); Windows UDP lines are parsed (no LISTENING state); the dedup key includes the protocol; the renderer shows the protocol ("TCP port N" / "UDP port N"). Verified live on this VM: a real TCP server and a real UDP socket bound on 127.0.0.1 both appear with the right protocol and owning process.

### M55 — Deleting the Recall store says snapshots won't come back — they can
**Issue:** The success message says new snapshots will only appear if Recall is switched back on, but deleting the store doesn't switch Recall off, so snapshots can reappear without any switch-back.
**Planned fix:** Reword to say Recall must also be disabled.
**Fixed (2026-11-27):** recall.js deleteStore() detail now says deleting the store does not switch Recall off and new snapshots can reappear unless Recall is also switched off (button label "Switch Recall off" verified in app.js). Verified structurally (the live Recall store still needs Brody's PC).

### M56 — "Impact" numbers are actually event counts
**Issue:** impactByPeriod() returns counts of action events for week/month/year, not the MB/actions the lifetime counter holds — anything showing these as impact numbers is showing event counts under an impact label.
**Planned fix:** Rename it, or compute real per-period sums.
**Fixed (2026-11-27):** store.js impactByPeriod() renamed actionCountsByPeriod() (it returns counts of action events, not impact sums — events carry no amounts); main.js impact:get returns actionsByPeriod; app.js loadImpact reads res.actionsByPeriod; the comment records the 5,000-event cap caveat. Verified: week 1 / month 2 / year 3 / lifetime 9 on a duck-typed store; no byPeriod/impactByPeriod references left in src.

### M57 — USB blocking says it worked without checking
**Issue:** setStorageBlocked() returns ok: true on a zero exit code without reading the value back — a registry write that silently didn't apply (permissions/policy) is reported as success.
**Planned fix:** Read the value back and confirm.
**Fixed (2026-11-27):** usb.js setStorageBlocked() reads the value back via storageBlocked() and reports a mismatch ("did not stick") or an unreadable read-back as failure. Verified structurally (the live registry write still needs Brody's PC).

### M58 — The right-click list is slow on handler-heavy systems
**Issue:** list() runs one registry query per handler, one after another (N+1 queries).
**Planned fix:** Batch with a single recursive query.
**Fixed (2026-11-27):** contextmenu.js list() now runs one recursive reg query <scope> /s per scope instead of N+1 queries; the parse is extracted to exported parseContextMenuQuery(stdout, scope). Re-review fix (same function): reg query prints root keys in full (HKEY_CLASSES_ROOT) even when queried as HKCR, so the old scope-key skip never matched — the scope container itself was listed as a handler named "ContextMenuHandlers", and isInScope() refused every key list() returned, so disable() could never run. New expandRootKey() normalises both forms for the skip and the scope check. Verified on fake /s output: 3 handlers, CLSIDs from the same output, Windows-own flagged, no-default handler listed, scope key itself not listed; isInScope accepts both HKCR and HKEY_CLASSES_ROOT forms and still refuses keys outside the scopes.

### M59 — BamCoach buttons break on names with an apostrophe
**Issue:** Action buttons put raw JSON in a single-quoted attribute, so a process name containing an apostrophe breaks them.
**Planned fix:** Escape it the way line 2549 already does.
**Fixed (2026-11-27):** app.js coach action button now uses data-action='${esc(JSON.stringify(r.action))}' (same escaping as the other coach button). Verified structurally; esc() escapes a single quote.

### M60 — Battery capacity shows garbled units
**Issue:** The screen shows "41.9 GB of 50.0 GB mWh" (values multiplied by a million, then formatted as bytes, then "mWh" stuck on).
**Planned fix:** Show raw values with thousand separators + "mWh".
**Fixed (2026-11-27):** app.js battery capacity now uses new fmtMwh() (raw mWh with thousand separators); the fmtBytes(maxCapacity * 1000 * 1000) + ' mWh' line is gone. Verified: fmtMwh(41900) → "41,900 mWh".

### M62 — Scan progress never reaches the screen
**Issue:** Filescan/LAN progress events are wired in preload and sent by main, but the renderer never subscribes — the screen sits on static "Scanning…" with no live progress.
**Planned fix:** Subscribe and render the progress.
**Fixed (2026-11-27):** app.js renderer now subscribes to onFilescanProgress (renders into #filescan-results) and onLanProgress (renders into #lan-results) beside the existing onEngineProgress. Verified structurally; preload still exposes both subscriptions.

### M63 — Power-mode confirm can silently do nothing
**Issue:** The confirm silently does nothing on failure, and the "Try it for a day" toast can lie (no else branch).
**Planned fix:** Add the else branch / error path.
**Fixed (2026-11-27):** app.js power-mode confirm has an else branch (toast('Power mode did not change', …)); the 60 s temp-restore loop in main.js sends restored:!!(row && row.path) with the cc:temp-restored event, and the renderer toast says honestly when the restore didn't happen. Verified structurally.

### M64 — Narrow windows overflow sideways
**Issue:** At ~800px wide the two-column grid never collapses and flex rows never wrap, so the dashboard scrolls sideways at the exact size the previous bug report cared about.
**Planned fix:** Media query + flex-wrap.
**Fixed (2026-11-27):** styles.css @media (max-width: 850px) collapses .grid.c2/.c3/.c4/.dash-top to 1fr; .row-flex gains flex-wrap: wrap and .grow gains min-width: 0; index.html:126 inline grid-template-columns: 1.15fr 1fr replaced by class grid dash-top (defined in styles.css). Verified structurally (no inline 1.15fr grid left).

### M65 — "Restart PC" says it worked on non-Windows when it didn't
**Issue:** Off Windows the shutdown call is skipped but it still returns ok: true with "Restarting in 5 seconds."
**Planned fix:** Return an honest unavailable error off Windows.
**Fixed (2026-11-27):** main.js coach:action restart-pc returns { ok: false, error: 'Restarting from BamBoost is a Windows feature…' } off Windows, and the Time Machine event is only recorded on Windows. Verified structurally (the live shutdown path still needs Brody's PC).

### M66 — Delete confirmations show a count, not the files
**Issue:** The dialogs show only a count (filescan:delete shows the first 10 paths) — the user can't check what's about to be deleted.
**Planned fix:** List the paths.
**Fixed (2026-11-27):** main.js — filescan:delete now lists ALL paths (the `slice(0, 10)` is gone); photos:delete and installers:delete list the paths (were count-only); cleanup:delete adds each item's folder/dir beside name+size; shredder:shred lists the paths (was count-only). Verified: source checks in scripts/verify-minor-66-72-n.mjs — no `paths.slice(0, 10)` remains, every dialog's detail joins the paths. Native dialogs still need Brody's PC to see live.

### M67 — The main window runs without the sandbox
**Issue:** sandbox: false on the main and widget windows. Context isolation is on and node integration is off, so this is hardening, not a hole.
**Planned fix:** Consider sandbox: true (test the preload still works).
**Fixed (2026-11-27):** main.js — `sandbox: true` on the main window and the widget window (the overlay window loads a data: URL with no preload, so it is untouched). Verified LIVE with the real Electron binary under xvfb: a sandboxed window with the real preload.js exposes `window.bam` (object, `overview`/`score` functions) on a data URL, on the real widget.html and on the real index.html — and `window.require` / `window.process` are undefined (no Node leakage). Preload uses only contextBridge/ipcRenderer, which work under a sandbox.

### M68 — Dead "open external link" handler
**Issue:** app:open-external is registered but not exposed in preload (only openPath is).
**Planned fix:** Remove it or expose it.
**Fixed (2026-11-27):** main.js — the dead `app:open-external` handler is removed (a comment at the spot records why); `app:open-path` stays wired in main.js and preload. Verified: no `ipcMain.handle('app:open-external'` remains; a search found no renderer caller for it anywhere.

### M69 — The score is computed twice
**Issue:** score:compute calls computeScore(ctx) twice — cosmetic waste.
**Planned fix:** Call once, reuse the result.
**Fixed (2026-11-27):** main.js — `computeScore(ctx)` is called once (`const sc = ...`) and the mood is derived from it (`computeMood(ctx, sc.score)`). Verified: exactly one `computeScore(ctx)` call remains in the handler block.

### M70 — Control Centre import trusts whatever file it is given
**Issue:** Import only checks the top-level lists are arrays — an imported file could plant a keep-running entry that relaunches any program every 20 seconds. Import is user-initiated via file dialog, so low risk.
**Planned fix:** Validate entries (paths, shapes, allowed fields).
**Fixed (2026-11-27):** New exported `validateImport(data)` in controlcentre.js — toggles must be known catalogue ids with a path, not locked, and the value type must match the row (select rows only take listed options); profiles need string id/name, validated toggles, and a trigger of type app/fullscreen/time/battery/wifi with matching fields plus a string powerPlan; schedules need freq daily/weekly/monthly, day 0–6, week 1–5, hour 0–23, minute 0–59, boolean enabled, lastRun null or a valid date; procRules need an exe pattern + a priority in the set; disallowed needs an exe pattern; keepRunning needs an exe pattern + a launch path that exists on this PC (same bar as the by-hand add dialog); unknown profileOrder ids are dropped; homeSsid must be a string. cc:import in main.js now applies only the validated copy and names every skipped entry in the result message; disallowed entries are additionally filtered against `procInfo.PROTECTED`. Residual risk, recorded honestly: a crafted entry naming a REAL installed program still passes shape checks — exactly as the by-hand add dialogs accept it. Verified: 10 planted bad entries (wrong type, bad option, unknown id, bad trigger/freq/priority, empty name, missing launch path, non-string SSID) are all skipped and none applied; and a round-trip of the app's own defaults imports clean (73/73 toggles, 6/6 profiles, 5/5 schedules, 0 skips).

### M71 — Disallowed-process warnings spam the timeline
**Issue:** The 20-second enforcement loop adds a Time Machine event every tick while a disallowed process keeps respawning.
**Planned fix:** Dedup / cooldown.
**Fixed (2026-11-27):** main.js — module-level `lastDisallowedEventAt` map + `DISALLOWED_EVENT_COOLDOWN_MS` (10 minutes): one Time Machine event per exe per 10 minutes. The kill itself still runs on every 20 s tick. Verified: source checks for the map, the constant, and the guarded write.

### M72 — The game overlay does a pointless fetch every 2 seconds
**Issue:** The overlay HTML fetches 'about:blank' every 2s for no reason.
**Planned fix:** Remove it.
**Fixed (2026-11-27):** main.js — the `fetch('about:blank')` is gone; the 2 s interval now only pulls real numbers from the main process (telemetry overview + network) and pushes them into the overlay text via `executeJavaScript`. Verified: no `fetch('about:blank')` remains in main.js; the feed interval and its text update are intact.

### N2 — A secret can be saved in plain text if the encryption fails
**Issue:** If the encryption throws after reporting available, the secret is written in plain text silently — the encryption failure falls back to no encryption at all.
**Planned fix:** Fail closed: refuse to save (or report the error) instead of falling back to plain text.
**Fixed (2026-11-27):** secrets.js — `encryptSecret` now THROWS when encryption fails after protection reported available, instead of silently returning plaintext; `store.save()` catches and writes nothing, so no plaintext reaches disk (the save logs the failure). The no-encryption-available (`!ss`) legacy path is unchanged — documented C2 migration behaviour, plaintext only when the machine genuinely has no protection. Verified with a stubbed safeStorage: throwing encrypt → encryptSecret throws; a real Store save with throwing encrypt writes no file at all and the secret never appears on disk; a working encrypt round-trips through the `dpapi:` prefix. Live DPAPI end-to-end still needs Brody's PC.

### N3 — Ending a process by PID can kill the wrong program
**Issue:** end() kills the recorded PID with no check it's still the same process — a reused PID could kill an innocent program. Low likelihood.
**Planned fix:** Check the PID still belongs to the recorded process before killing.
**Fixed (2026-11-27):** New exported `pidMatchesSession(pid, exe, profileDir)` in banking.js — on Windows a CIM query must show the process name matching the banking browser AND its command line containing the throwaway profile dir; elsewhere `/proc/<pid>/cmdline` must contain the profile dir; "cannot tell" (no /proc entry, dead PID, CIM failure) is false. `end()` now kills the recorded PID only after that check passes; the profile-based kill below still handles real session processes on Windows. Verified with real child processes: a matching child is recognised and killed by end() (profile dir removed too); a child whose cmdline lacks the profile dir is left alive. The Windows CIM half still needs Brody's PC.

### N7 / N13 — The Linux backup copy nests folders wrongly (same defect, found twice)
**Issue:** The non-Windows backup fallback copies with `cp -ru`, landing files one level too deep (Documents/Documents/…) and, when the destination sits inside a folder being backed up, copying the folder into itself. Linux/dev only — the Windows robocopy path is unaffected. Found once as N7 during the Important fix run and again as N13 in the re-review; one fix covers both.
**Planned fix:** Correct the cp source/dest handling, and refuse a destination inside a source folder.
**Fixed (2026-11-27, cp-nesting half):** realbackup.js — root cause found by live reproduction: `path.join(src, '.')` normalises the trailing `/.` away, so `cp -ru` saw the bare folder and created `dest/Documents/Documents`. The fix appends `/.` as a plain string (`src + path.sep + '.'`, handling a trailing separator), so cp copies the folder's CONTENTS into dest, matching the robocopy path. Verified with a fake HOME: before the fix the tree showed `Documents/Documents/file.txt`; after, `Documents/file.txt` and `Documents/Sub/inner.txt` land correctly with no nesting, and the fingerprint record is written for the real file. The destination-inside-source half was already covered by M17's validateDest. The Windows robocopy half still needs Brody's PC.

### N12 — Restarting a service with no name reports success
**Issue:** restartServiceCommand(null) returns ok with an empty service name — null is coerced to the string "null", which passes the name check. Not injectable (the name ends up empty), and the real path defaults to a real service — only a direct caller could hit it.
**Planned fix:** Reject non-string input up front.
**Fixed (2026-11-27):** repair.js — `restartServiceCommand` rejects non-string input up front (null, undefined, numbers, empty string all return ok:false with a plain-words error). The caller default `'bthserv'` is unchanged. Verified: null/undefined/123/''/'bad name!' all rejected, 'bthserv' accepted.

### N14 — The BIOS-date reader accepts impossible dates
**Issue:** The WMI branch rolls over out-of-range dates (month 13 → next year, Feb 30 → March 2) instead of returning null. Real WMI dates are always valid, so no live impact.
**Planned fix:** Validate the ranges and return null when unparseable.
**Fixed (2026-11-27):** hardware.js — `parseBiosDate` now validates ranges in BOTH branches (the ISO fallback rolls over just like the WMI branch — `new Date('2021-02-30')` becomes Mar 2 in V8, confirmed live): month 1–12, day vs month length including leap years, hour 0–23, minute/second 0–59; anything out of range returns null. Verified: valid WMI/ISO/`/Date(...)/` dates still parse; Feb 30 (both branches), month 13, hour 25, Feb 29 2023 all return null; Feb 29 2024 parses; garbage/empty return null. The live WMI read still needs Brody's PC.

### N15 — The coach crashes when called with no data
**Issue:** coach.evaluate() with no argument throws (cannot read 'overview' of undefined). All live callers pass an object, so no live crash path.
**Planned fix:** Default the argument to an empty object.
**Fixed (2026-11-27):** coach.js — `evaluate(ctx = {})`. Verified: `evaluate()`, `evaluate(undefined)` and `evaluate({})` all return arrays without throwing.

### N16 — Wording still promises pausing frees RAM
**Issue:** The numbers are honest now, but the pre-action wording isn't — the governor confirm dialog and Control Centre one-liners say suspending/sleeping tabs frees RAM, contradicting the fixed result text ("paused, still held in memory").
**Planned fix:** Reword to match ("pauses, still held in memory").
**Fixed (2026-11-27):** main.js governor dialog now says tabs pause with memory still held, it is not freed; controlcentre.js tabAutoSleep and browserGovernor one-liners reworded the same way ("their memory stays held, it is not freed" / "paused tabs stay in memory, they are not freed"). Standby-purge wording left alone — it genuinely frees standby memory. Verified: source checks for the new wording and the absence of "free RAM" in the governor dialog. (A related display edge found in this round's re-review is open as N33.)

### N17 — Family screen-time doesn't default the warning flag on old records
**Issue:** usageToday() returns a stored record as-is, so a record written before the flag existed comes back with hoursWarned: undefined instead of false. Cosmetic — undefined is falsy, so it warns rather than suppressing.
**Planned fix:** Default hoursWarned to false when reading.
**Fixed (2026-11-27):** parental.js — `usageToday` now builds the return from the stored record with all four known fields defaulted after the spread (`minutes ?? 0`, `warned ?? false`, `closedToday ?? false`, `hoursWarned ?? false`), so an undefined value on an old record never wins over the default (and a true flag is kept). The tick already defaulted it when writing; readers of old records get the same default. Verified: an old record without the flag reads `hoursWarned: false` with its minutes kept; a true flag is kept; a missing record returns full defaults. The only caller (main.js:3077) uses the result read-only.

### N19 — A vault note with no date blinds the "newer file" check
**Issue:** The newer-file check needs the sidecar's `at` field to parse; a sidecar without it reports "not newer", so restore can overwrite a newer live file without asking. Mitigated: the current version is still backed up first, so no data is lost — only the confirm gate is bypassed.
**Planned fix:** Fall back to the sidecar file's own date (or treat a missing date as unknown and ask).
**Fixed (2026-11-27):** remediation.js — `vaultEntry` falls back to the sidecar file's own mtime when `meta.at` is missing OR unparseable (its mtime is the copy time — the file is written the moment the copy is taken); if even that cannot be read, the copy time is unknown and `currentNewer` is true, so the check asks instead of assuming the copy is newer. `quarantinedAt` falls back to the sidecar mtime the same way, so the UI shows a real time instead of "unknown time". Verified: sidecar without `at` + newer live file → currentNewer true, quarantinedAt = sidecar mtime; `at` present + older live file → false; unparseable `at` → falls back to the sidecar mtime for both display and comparison.

### N20 — The quarantine list shows the locked-away size, not the file's real size
**Issue:** The list shows the .QUARANTINE file's size (original + 28 bytes for the lock header), so a 7,777-byte file shows as 7,805.
**Planned fix:** Show the original size from the sidecar (meta.size).
**Fixed (2026-11-27):** watcher.js — `listQuarantine` now returns `(meta && meta.size != null) ? meta.size : st.size`, falling back to the vault file's size when a sidecar has no size recorded. Verified with a real vault fixture: a 7,777-byte file behind a 28-byte lock header lists as 7,777, not 7,805. Its only caller is the quarantine-list handler in main.js (display only).

### N21 — Shredding the vault can strand a file with no note
**Issue:** The shred list includes the .json sidecar notes. If a file's shred fails (e.g. it was a shortcut, which shredding refuses) while its note was already shredded, the file is left present with no record of where it came from and can't be restored. Vault files are normally never shortcuts (quarantine refuses them), so this needs a planted/abnormal entry.
**Planned fix:** Don't shred a note before its file is gone (or skip the note when the file's shred fails).
**Fixed (2026-11-27):** New exported `shredVault(store, files, passes)` in shredder.js, called from the shredder:vault handler in main.js — two passes: vault files first, then only the notes whose file actually shredded; a note whose file failed to shred is KEPT so the file keeps its restore record; an orphan note (no vault file beside it) still shreds. Verified with a real vault fixture (good file + note, a symlink file + note, an orphan note): 3 shredded (good file, good note, orphan note), the link and its note both survive. The ordering logic is now in shredder.js instead of inline in main.js so it is directly testable.

### N22 — The download watcher can call a file "finished" after only two samples
**Issue:** Stability is judged on two consecutive equal size readings — a download that pauses longer than the sample gap between chunks is judged stable and hashed half-finished. Continuous downloads are fine; stalled/slow-network downloads are the gap.
**Planned fix:** Take a third confirming sample, or require a longer quiet period.
**Fixed (2026-11-27):** watcher.js — `_waitStable` now requires 2 consecutive unchanged comparisons (3 identical samples) instead of 1. Both callers pass maxAttempts=10, so the bound still holds (models 3 s × 10, exes 2 s × 10 — a file that stops changing is detected after at most 3 samples). Verified: a stable file with maxAttempts=1 is now NOT stable and with maxAttempts=2 IS stable; a still-growing file never counts as stable.

### N25 — The clipboard log screen still has a dead address-display branch
**Issue:** loadClipboardLog still contains code to display an address in full — dead today since no address ever reaches the log, but if one ever got in again the screen would show it.
**Planned fix:** Remove the branch (defence in depth).
**Fixed (2026-11-27):** app.js — the `${l.address ? ...}` display branch is removed from `loadClipboardLog`; the log now shows only the kind + time. The live copy-time toast ("Verify it character-by-character…") is untouched — it is a real-time warning, not stored history. Verified: no `l.address` and no verify line remain inside loadClipboardLog.

### N26 — A stale comment still says the clipboard log holds addresses
**Issue:** The store.js:77 comment still says clipboardLog holds {ts, kind, address, text}, contradicting the fix. No code path writes an address — doc only.
**Planned fix:** Update the comment.
**Fixed (2026-11-27):** store.js:77 — the comment now says clipboardLog holds {ts, kind} only, and that NO address or text is ever stored (Brody's decision: no clipboard wallet-address history at all). Verified: the comment no longer mentions address/text.

### N28 — Quarantine pop-ups show literal "\n\n" text
**Issue:** Both quarantine dialogs use "\\n" inside template text, which renders as visible backslash-n characters instead of line breaks. The full path is still shown, so nothing is hidden — it just looks wrong. Cosmetic.
**Planned fix:** Use real line breaks in those two strings.
**Verified NOT a bug (2026-11-27) — no fix made:** `od -c` on the dialog lines (main.js:1750 and :3292) proves the file bytes are single `\n` escapes — real newlines in the template literals, not literal backslash-n. A scan of main.js/app.js/preload.js found zero double-backslash-n sequences anywhere. The strings were already correct; the finding misread the source. No code changed.

### N29 — The "Recycle Bin itself" refusal can't be reached from the live restore path
**Issue:** In classifyRestorePath the Recycle Bin entry is context-only with no env-var fallback (unlike the other dangerous spots), and restore() passes no context — so a bin path classifies as "needs confirm" instead of refused. Impact negligible, not a bypass: on real Windows the bin sits at the drive root outside home, so it still needs an explicit user confirm and can never silently write — and the bin isn't a code-execution spot like Startup/System32.
**Planned fix:** Derive the bin roots the same way recycleBinDirs() does, or pass a context from restore().
**Fixed (2026-11-27):** recovery.js — `classifyRestorePath` now falls back to `recycleBinDirs()` (the same derivation `restore()` already uses) when no `ctx.recycleBin` is given, so the "Recycle Bin itself" refusal is reachable from the live path. Verified: a Trash path with no ctx is refused naming the Recycle Bin; a normal home file is still allowed; an explicit ctx still refuses the bin.

### N30 — A failed game-config write leaves an unrecorded backup behind
**Issue:** (Found in the M16–M40 re-review, 2026-11-27.) gameopt.js apply() creates the backup before the write, so if the write itself fails the backup file stays in gameopt-backups with no record pointing at it — invisible in the UI. Harmless and potentially useful (a half-written config means the backup is the only copy of the original), but nothing ever surfaces or cleans it up.
**Planned fix:** List unrecorded files in gameopt-backups in the UI (with an offer to restore or delete them), or prune them on a successful later apply.
**Fixed (2026-11-27) — different design than planned, by the same reasoning:** instead of listing unrecorded files, the failed attempt is now RECORDED — gameopt.js apply() writes a record flagged `failed: true` (backupId/backupPath/configPath included) into the existing records list, so it appears in the UI with the existing Revert button; the backup is the only good copy of a possibly half-written config, so it must not be deleted or left unrecorded. The renderer (`loadGameOpt` in app.js) shows an amber warning line on failed records with the error. Verified with a stubbed failing write: apply reports failure naming the recorded backup, exactly one failed record exists, the backup file holds the original config, and Revert restores it.

### N31 — Browser cache size still misses Code Cache and GPUCache
**Issue:** (Found in the M16–M40 re-review, 2026-11-27.) M27 fixed the per-profile coverage, but chromiumCacheDirs() only counts each profile's `Cache` folder — Chrome/Edge also keep `Code Cache` and `GPUCache` per profile, so the reported size still understates the real browser cache.
**Planned fix:** Extend chromiumCacheDirs() to include `Code Cache` and `GPUCache` alongside `Cache`.
**Fixed (2026-11-27):** cleanup.js — `chromiumCacheDirs` now walks `Cache`, `Code Cache` and `GPUCache` under every profile. Verified on a fake User Data dir (2 profiles × 3 dirs × 100 bytes): 600 bytes, 6 files.

### N32 — The "Invalid feed URL" error doesn't say why the URL is invalid
**Issue:** (Found in the M16–M40 re-review, 2026-11-27.) cloudrep.js postJson()/getJson() resolve `{ status: 0, error: 'Invalid feed URL: <url>' }` but drop the underlying reason (the URL parser's own 'Invalid URL' message). Cosmetic — the URL is named, but not why it failed.
**Planned fix:** Include e.message in the error string.
**Fixed (2026-11-27):** cloudrep.js — both `postJson` and `getJson` now report `'Invalid feed URL: <url> (<e.message>)'`. Verified: a generic-feed check with a bad URL returns `Feed returned 0: Invalid feed URL: not a url?hash=… (Invalid URL).`

### N33 — Governor result line prints "null MB freed" when the free-memory read fails (OPEN)
**Issue:** (Found in the round-3 re-review, 2026-11-27.) app.js:2744 renders the governor result as `` `${r.slept} tab(s) slept, ${r.freedMB} MB freed.` `` with no null guard — when `freedMB` is null (the `si.mem()` read failed) it prints "null MB freed". The neighbouring standby-purge line (app.js:2735) handles the same null properly (`r.freedMB != null ? r.freedMB + ' MB' : 'standby memory'`), and main.js:3194 guards its own event text the same way — so this one line is the inconsistent one. Same honesty theme as N16. Cosmetic.
**Planned fix:** Guard it the same way as the neighbouring line (e.g. show "memory still held" when freedMB is null, or omit the freed part).
**Status:** FIXED 2026-11-27 (folded into v1.2.4 with the CPU perf fix): the line now guards the null (`r.freedMB != null ? r.freedMB + ' MB freed' : 'memory still held'`). Verified: node --check clean, no unguarded `${r.freedMB} MB freed` render left in app.js.

### N34 — Battery Brain "time left" divides minutes by 60 (OPEN)
**Issue:** (Found during the 2026-11-27 CPU performance fix, while batteryInfo() was being rerouted onto the cached telemetry read.) src/renderer/app.js:1801 renders the Cycles card hint as `'About ' + Math.round(info.timeRemaining / 60) + ' min left'`. But `info.timeRemaining` is already in **minutes** — systeminformation's `battery().timeRemaining` comes from Win32_Battery `EstimatedRunTime` (minutes) and from `(energy/power)*60` (minutes) on the other paths (verified in node_modules/systeminformation/lib/battery.js:149–153, 254), and battery.js passes it through unchanged. So a real 120 minutes left shows as "About 2 min left". Display-only; the underlying number is correct, the renderer just treats it as seconds. Cosmetic.
**Planned fix:** Drop the `/ 60` (show `Math.round(info.timeRemaining) + ' min left'`), and check the same field anywhere else it is rendered.
**Status:** FIXED 2026-11-27 (folded into v1.2.4 with the CPU perf fix): the `/ 60` is dropped — the line now shows `Math.round(info.timeRemaining) + ' min left'`. Verified: node --check clean, no `timeRemaining / 60` left anywhere in app.js, and it is the only place the field is rendered.

---

## Already fixed — not counted

- **M61 — "End process" has no confirmation.** Already fixed by the N11 rework (2026-11-25 ~07:50 MST): a native warning dialog now gates `process:end` (confirmed in the code — `dialog.showMessageBox` at main.js:1320 and the `process:end-many` handler at main.js:1351 with `endProcesses` in preload), multi-select is built, and priority is shown as the raw reported value. Targeted re-review confirmed it 56/56. Not in the count above.
- **N11 / N27** (End-process confirmation; rescue:sfc auth gate) — fixed in the same rework and confirmed 5/5 by the targeted re-review. Not listed above.
- **N4 / N5 / N6 / N8** — fixed during the Important-tier run. Not listed above.
- **N1 / N18 / N23 / N24** — fixed (N1 in the Important run; N18/N23/N24 are the I7/I45/I46 rework items). Not listed above.
- **N9 / N10** — deferred decisions needing Brody (KeyValues-aware editor for CS2/Apex; Elden Ring/Minecraft map values need a real file / live check on his PC). Not Minor fixes, not listed above.
