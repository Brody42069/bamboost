# Minor-tier fix list — DRAFT (2026-11-25)

87 items (71 remaining Minor items, M1–M72 minus M61 which is already fixed, plus 16 new-finding entries: N2, N3, N7/N13 counted once as the same defect, N12, N14–N17, N19–N22, N25, N26, N28, N29). Nothing here is fixed yet — this is the list to show Brody before any fixing starts.

### M1 — Scam check flags honest links
**Issue:** A link whose label is plain text like "PayPal" gets treated as a web address, so an honest link is flagged as a disguise.
**Planned fix:** Only compare the label and the link when the label is actually a web address.

### M2 — Folder Guard misses bursts split across its 10-second window
**Issue:** Burst counting restarts at the first event, so 49 changes then 49 more across the boundary never trigger; the 60-second cooldown then blocks later bursts; and the file list mixes in other folders' changes.
**Planned fix:** Use a rolling window, and filter the file list to the guarded folder only.

### M3 — Removing a breach-alert email silently does nothing
**Issue:** Removing an email compares the typed address exactly against stored lowercase addresses, so a differently-cased address never matches and still reports success. Checking all emails also stamps "last checked now" even when every check failed.
**Planned fix:** Trim and lowercase before comparing; only stamp the check time when at least one check worked.

### M4 — Scan progress shows the wrong count
**Issue:** Progress reports how many big files were found instead of how many files were scanned.
**Planned fix:** Report the walk count.

### M5 — Threat Digest under-counts incidents
**Issue:** The count is taken after cutting the list to the last 20, so 200 incidents show as "20 shield incidents".
**Planned fix:** Count first, then cut the list for display.

### M6 — System Restore status never actually answers
**Issue:** The "enabled" answer is worked out from the restore-point creation interval, which isn't whether System Restore is on — and the value is never even returned to the screen.
**Planned fix:** Read the real enabled state per drive and return it.

### M7 — VirusTotal engine count leaves out timed-out engines
**Issue:** The "X of Y engines" total skips timeout categories, so the total is too small. The download code also has no size limit, so a huge reply is swallowed whole.
**Planned fix:** Include every result category in the total, and cap the response size.

### M8 — Extension check can mix up browsers
**Issue:** If an extension record has no browser listed, "no browser" equals "no browser", so extensions from different browsers get flagged as the same browser.
**Planned fix:** Require a real browser name on both sides before comparing.

### M9 — Canary files are only checked for existing, not for being untouched
**Issue:** Planting counts a file as planted if it merely exists, and the status check only looks at existence and change time — a tampered canary reads as healthy. Disarming also deletes any file with the canary name, whatever is inside it.
**Planned fix:** Check the file's contents match the canary text (by hash) when planting and when checking status.

### M10 — A too-big signature download can hang forever
**Issue:** When the download body passes 5 MB the request is destroyed, but nothing resolves the waiting promise, so it can hang forever.
**Planned fix:** Resolve with an error when destroying the request.

### M11 — Behaviour checks have two small holes
**Issue:** Process IDs are pasted into a system query with no number check, and a suspicious program with no known parent is skipped entirely instead of being flagged as unusual.
**Planned fix:** Check each ID is a number; treat an unknown parent as unusual.

### M12 — The OneDrive backup message over-promises
**Issue:** It says files sync to the cloud just because OneDrive is running — running doesn't mean synced (pending files and sync errors are invisible to the program).
**Planned fix:** Soften the wording to say OneDrive is running but sync state isn't visible.

### M13 — "Open Device Manager" says it worked even when it didn't
**Issue:** Launching Device Manager is fire-and-forget and always returns success, even if it fails to open.
**Planned fix:** Report launch errors through the callback.

### M14 — Recycle Bin list is empty on Linux (collision half already fixed)
**Issue:** The collision-numbering half is fixed — the I7 rework loops the "(restored N)" suffix until the name is free (confirmed in the code). The list half is still open: on non-Windows it looks for Windows-style $I files in the Linux Trash folder, where the format is .trashinfo, so it always returns empty on Linux.
**Planned fix:** Return an honest "not supported" on non-Windows (or read .trashinfo files).

### M15 — The file-delete helper has no safety of its own
**Issue:** The delete function deletes permanently with no confirmation inside it — safety depends entirely on the caller remembering to ask. The in-app caller does ask.
**Planned fix:** Write down the caller-must-confirm rule, or move deletes to the Recycle Bin.

### M16 — Game protection lists the wrong program names
**Issue:** The never-slow-down list has "fortnite.exe" but the real program is "FortniteClient-Win64-Shipping.exe", so those games aren't actually protected.
**Planned fix:** Match by part of the name, or add the real shipping-exe names.

### M17 — Backups can be aimed at themselves
**Issue:** Nothing checks the backup destination isn't inside a folder being backed up (Documents into Documents\Backup grows every run), isn't the source itself, or is even writable. A good run also leaves an old error message from an earlier failure.
**Planned fix:** Refuse a destination inside a source folder; clear the old error on success.

### M18 — A file named svchost.exe.exe slips past the lookalike check
**Issue:** Only the last extension is stripped, so "svchost.exe.exe" yields "svchost.exe", which isn't in the system-names list and is missed.
**Planned fix:** Strip every extension, or check the first part of the name.

### M19 — A bad cloud-lookup address crashes instead of reporting an error
**Issue:** An invalid URL throws inside the promise, so the hash check rejects instead of returning a clean "didn't work" result, and callers show a misleading "could not read the file" message.
**Planned fix:** Catch the error around the request and return an error result.

### M20 — The PC Score's sub-scores are made up, and the mood lies when nothing was measured
**Issue:** Sub-scores like 96/55 are invented precision from a yes/no reading, and when no measurement exists at all the callers turn "unknown" into 0, which reads as "Protected". Note: the score code itself now returns an unknown headline when nothing was measured — the lie now happens only at the call sites that turn null into 0.
**Planned fix:** Label the ladder as rough, and stop turning unknown into 0 at the call sites — show "unknown" instead.

### M21 — The score can crash when startup data is missing
**Issue:** The code filters the startup list without checking it exists, so it throws when the entries are missing even though the data says "available".
**Planned fix:** Guard it.

### M22 — "No network traffic" is shown when the network reading failed
**Issue:** Upload/download default to 0 when the network stats call fails, so a failed reading looks like a quiet network.
**Planned fix:** Use "unknown" instead of 0.

### M23 — AI Mode lists a service name that is never a program name
**Issue:** 'wuauserv' is a Windows service name, never a process name — a dead entry in the background-programs list.
**Planned fix:** Remove it.

### M24 — Graphics cards with a comma in the name break the readings
**Issue:** The graphics data is split on commas, so a card name containing one breaks the parsing, and only the first card is used for the usage % on multi-card machines.
**Planned fix:** Parse the output properly (or use quoted CSV); add up usage across all cards.

### M25 — Moving a model can leave a half-copied file behind
**Issue:** If the copy fails partway, the partial destination file is left there. Scanning also calls the roots function twice, re-reading the disk.
**Planned fix:** Delete the partial file on error; call the roots function once.

### M26 — Two parts of the app disagree on memory %
**Issue:** The RAM advisor uses one memory definition (used) while the dashboard and coach use another (active), so they can show different percentages.
**Planned fix:** Use one definition everywhere.

### M27 — Cleanup sizes can silently undercount
**Issue:** The "truncated" flag isn't set when the file cap is hit exactly as the outer loop ends, so scans can undercount without saying so. Chrome cache also only covers the Default profile.
**Planned fix:** Set the flag on the cap path; cover all profiles.

### M28 — The disk-health report is blank where it shouldn't be
**Issue:** The SMART data map is built but never used, so the Windows branch always reports no SMART status. A little wear with few power-on hours also leaves the verdict blank, and wear over 100% gives a negative "years left".
**Planned fix:** Use the SMART map or drop it; handle the edge cases.

### M29 — The fan "danger" warning fires on one instant reading
**Issue:** Danger fires on a single reading at or over 90 °C, while the header promises "sustained" heat.
**Planned fix:** Require sustained readings over the documented window.

### M30 — Focus Mode writes the wrong setting and ignores its own value
**Issue:** The on/off value is worked out and never used, and the header names one registry key while the code writes a different one.
**Planned fix:** Use the value; agree header and code on one key.

### M31 — A failed battery reading is treated as "plugged in"
**Issue:** If the battery check throws, the scan gate treats unknown battery state as plugged-in (fail-open).
**Planned fix:** Return unknown and skip the gate (or fail closed).

### M32 — "Usual bedtime" breaks across midnight
**Issue:** The night-hour learner takes a plain middle of the hours, so 23, 0, 1 gives 1 instead of 0.
**Planned fix:** Use circular (wrap-around) maths.

### M33 — Any Java program is called "Minecraft"
**Issue:** 'javaw.exe' is labelled Minecraft (Java), so any Java app gets misidentified and can inherit Minecraft's boost profile.
**Planned fix:** Identify by the program's command line, not the exe name alone.

### M34 — The game doctor promises a DirectX check it doesn't do
**Issue:** The header promises the DirectX version from the registry but only checks one DLL file exists. The 32-bit VC++ check also looks in the 64-bit registry view, so a 32-bit runtime may be missed and falsely warned about — worth one check on Brody's PC.
**Planned fix:** Do the registry DirectX check; query the 32-bit view for 32-bit runtimes.

### M35 — The Epic Games finder guesses an exe
**Issue:** If it can't find the Epic launcher it falls back to the first exe alphabetically, despite the "never guess an exe" header.
**Planned fix:** Return "not found" instead of guessing.

### M36 — The model-file fallback scan misses some dangerous calls
**Issue:** The search pattern for three-part calls never occurs in a real file, so those are missed. Two opcodes (BYTEARRAY8, NEXT_BUFFER) also stop the strict parse early on newer files, leaving only the fallback scan.
**Planned fix:** Fix the search pattern; handle the two opcodes.

### M37 — Control Centre logs a fake RAM number and can trigger Battery Saver with no battery
**Issue:** The change log always writes deltaMB: null, so the promised measured RAM change per toggle is never recorded. The balanced defaults are a hand-written copy of the store defaults (drift risk), and an unknown battery % counts as "below threshold", so Battery Saver can trigger with no battery reading.
**Planned fix:** Measure and record the real delta; derive defaults from the store; treat unknown battery as "no match".

### M38 — Game-optimiser backups are written before the file is even checked
**Issue:** The backup is saved before JSON validation, leaving orphan backups when the config is invalid or nothing changes. The settings store is also assumed to exist — older saves without it would throw.
**Planned fix:** Validate before backing up; default the store if missing.

### M39 — Power profiles accept any text as an ID
**Issue:** setActive() takes any string as a GUID with no check. Harmless — Windows rejects it — but the error is generic.
**Planned fix:** Check the GUID format for a clearer error.

### M40 — A boost preset says it worked when the process list failed
**Issue:** applyPreset returns ok: true even when reading the process list failed outright.
**Planned fix:** Return ok: false with the reason.

### M41 — The browser relaunch doesn't wait for the old browser to close
**Issue:** After a fixed 1.5-second wait it relaunches even if the old browser hasn't exited — risk of a second copy or a locked profile.
**Planned fix:** Wait for the old process to actually exit (with a timeout) before relaunching.

### M42 — The battery report always uses the same file name
**Issue:** The report is written to a fixed path in the temp folder, so runs can clash or overwrite each other.
**Planned fix:** Use a unique temp filename (or the app's own temp dir).

### M43 — The RAM upgrade advice is wrong on machines that already have plenty
**Issue:** "Going from X GB to 16 GB" is wrong advice if the machine already has 16 GB or more.
**Planned fix:** Only suggest the upgrade when current RAM is below 16 GB.

### M44 — Driver dates show as garbage
**Issue:** The driver date is cut to 10 characters from a raw timestamp, giving "2024010100" instead of a date.
**Planned fix:** Format it as YYYY-MM-DD.

### M45 — "Controlled Folder Access is off" is shown when it's actually unknown
**Issue:** When the Defender output can't be parsed, the number becomes NaN and falls through to the "Disabled" label with available: true — unknown is reported as disabled.
**Planned fix:** Return available: false on NaN.

### M46 — The privacy reader has dead code and fragile parsing
**Issue:** readConsent() works out a match from a regex and never uses it (dead code). The per-app parsing below it relies on fragile name-matching and can list an app twice if a subkey has more than one value.
**Planned fix:** Remove the dead code; parse by key path.

### M47 — Dead date-conversion helper
**Issue:** filetimeToDate() is never used — PowerShell does the conversion inline.
**Planned fix:** Delete it.

### M48 — A real Family Shield score of 0 reads as "no status"
**Issue:** The check treats a legitimate 0/100 score as "no status yet" (the next line already handles it correctly).
**Planned fix:** Check for null instead.

### M49 — Finding duplicate photos is slow and the count lies
**Issue:** Finding duplicates compares every pair of hashes (~12.5M comparisons for 5,000 files) on the main process with no way to cancel, and the file walk silently caps at 5,000 files but reports the count as if the whole tree was scanned.
**Planned fix:** Group hashes before comparing (or move off the main process); report the cap honestly.

### M50 — Wi-Fi signal can show as a negative percent
**Issue:** The signal is shown as signalLevel + '%'. If the value is in dBm (negative) on this platform the screen shows e.g. "-67%".
**Planned fix:** Check the unit and format it properly.

### M51 — The widget can stall if one data source hangs
**Issue:** snapshot() waits on telemetry, memory, battery and network one after another with no timeout — a hung source stalls the 2-second widget refresh and piles up intervals. It also reads a settings key (ransomwareGuard) that doesn't exist — the real key is folderGuard.
**Planned fix:** Wait on all at once with timeouts; fix the key name.

### M52 — The app-updater list can upgrade the wrong app
**Issue:** The winget table is split on double spaces, so an app name containing them shifts the columns and the wrong id can be upgraded. Non-English winget output gives an empty list with no warning, and upgrade(id) passes the id unchecked.
**Planned fix:** Check the id shape and parse more defensively; warn on empty or non-English output.

### M53 — Prefetch reading loads whole files and mislabels dates
**Issue:** prefetch() reads every .pf file fully into memory with no size cap, and falls back to the file's modified date as "last run" when the real run-time slot is empty — modified date is not a run time.
**Planned fix:** Read only the first 0x88 bytes; don't report modified date as a run time.

### M54 — "Every open port" only lists TCP
**Issue:** listeningPorts() only reports TCP listeners — UDP listeners are never listed despite the header saying every open port.
**Planned fix:** Add UDP handling, or say TCP-only.

### M55 — Deleting the Recall store says snapshots won't come back — they can
**Issue:** The success message says new snapshots will only appear if Recall is switched back on, but deleting the store doesn't switch Recall off, so snapshots can reappear without any switch-back.
**Planned fix:** Reword to say Recall must also be disabled.

### M56 — "Impact" numbers are actually event counts
**Issue:** impactByPeriod() returns counts of action events for week/month/year, not the MB/actions the lifetime counter holds — anything showing these as impact numbers is showing event counts under an impact label.
**Planned fix:** Rename it, or compute real per-period sums.

### M57 — USB blocking says it worked without checking
**Issue:** setStorageBlocked() returns ok: true on a zero exit code without reading the value back — a registry write that silently didn't apply (permissions/policy) is reported as success.
**Planned fix:** Read the value back and confirm.

### M58 — The right-click list is slow on handler-heavy systems
**Issue:** list() runs one registry query per handler, one after another (N+1 queries).
**Planned fix:** Batch with a single recursive query.

### M59 — BamCoach buttons break on names with an apostrophe
**Issue:** Action buttons put raw JSON in a single-quoted attribute, so a process name containing an apostrophe breaks them.
**Planned fix:** Escape it the way line 2549 already does.

### M60 — Battery capacity shows garbled units
**Issue:** The screen shows "41.9 GB of 50.0 GB mWh" (values multiplied by a million, then formatted as bytes, then "mWh" stuck on).
**Planned fix:** Show raw values with thousand separators + "mWh".

### M62 — Scan progress never reaches the screen
**Issue:** Filescan/LAN progress events are wired in preload and sent by main, but the renderer never subscribes — the screen sits on static "Scanning…" with no live progress.
**Planned fix:** Subscribe and render the progress.

### M63 — Power-mode confirm can silently do nothing
**Issue:** The confirm silently does nothing on failure, and the "Try it for a day" toast can lie (no else branch).
**Planned fix:** Add the else branch / error path.

### M64 — Narrow windows overflow sideways
**Issue:** At ~800px wide the two-column grid never collapses and flex rows never wrap, so the dashboard scrolls sideways at the exact size the previous bug report cared about.
**Planned fix:** Media query + flex-wrap.

### M65 — "Restart PC" says it worked on non-Windows when it didn't
**Issue:** Off Windows the shutdown call is skipped but it still returns ok: true with "Restarting in 5 seconds."
**Planned fix:** Return an honest unavailable error off Windows.

### M66 — Delete confirmations show a count, not the files
**Issue:** The dialogs show only a count (filescan:delete shows the first 10 paths) — the user can't check what's about to be deleted.
**Planned fix:** List the paths.

### M67 — The main window runs without the sandbox
**Issue:** sandbox: false on the main and widget windows. Context isolation is on and node integration is off, so this is hardening, not a hole.
**Planned fix:** Consider sandbox: true (test the preload still works).

### M68 — Dead "open external link" handler
**Issue:** app:open-external is registered but not exposed in preload (only openPath is).
**Planned fix:** Remove it or expose it.

### M69 — The score is computed twice
**Issue:** score:compute calls computeScore(ctx) twice — cosmetic waste.
**Planned fix:** Call once, reuse the result.

### M70 — Control Centre import trusts whatever file it is given
**Issue:** Import only checks the top-level lists are arrays — an imported file could plant a keep-running entry that relaunches any program every 20 seconds. Import is user-initiated via file dialog, so low risk.
**Planned fix:** Validate entries (paths, shapes, allowed fields).

### M71 — Disallowed-process warnings spam the timeline
**Issue:** The 20-second enforcement loop adds a Time Machine event every tick while a disallowed process keeps respawning.
**Planned fix:** Dedup / cooldown.

### M72 — The game overlay does a pointless fetch every 2 seconds
**Issue:** The overlay HTML fetches 'about:blank' every 2s for no reason.
**Planned fix:** Remove it.

### N2 — A secret can be saved in plain text if the encryption fails
**Issue:** If the encryption throws after reporting available, the secret is written in plain text silently — the encryption failure falls back to no encryption at all.
**Planned fix:** Fail closed: refuse to save (or report the error) instead of falling back to plain text.

### N3 — Ending a process by PID can kill the wrong program
**Issue:** end() kills the recorded PID with no check it's still the same process — a reused PID could kill an innocent program. Low likelihood.
**Planned fix:** Check the PID still belongs to the recorded process before killing.

### N7 / N13 — The Linux backup copy nests folders wrongly (same defect, found twice)
**Issue:** The non-Windows backup fallback copies with `cp -ru`, landing files one level too deep (Documents/Documents/…) and, when the destination sits inside a folder being backed up, copying the folder into itself. Linux/dev only — the Windows robocopy path is unaffected. Found once as N7 during the Important fix run and again as N13 in the re-review; one fix covers both.
**Planned fix:** Correct the cp source/dest handling, and refuse a destination inside a source folder.

### N12 — Restarting a service with no name reports success
**Issue:** restartServiceCommand(null) returns ok with an empty service name — null is coerced to the string "null", which passes the name check. Not injectable (the name ends up empty), and the real path defaults to a real service — only a direct caller could hit it.
**Planned fix:** Reject non-string input up front.

### N14 — The BIOS-date reader accepts impossible dates
**Issue:** The WMI branch rolls over out-of-range dates (month 13 → next year, Feb 30 → March 2) instead of returning null. Real WMI dates are always valid, so no live impact.
**Planned fix:** Validate the ranges and return null when unparseable.

### N15 — The coach crashes when called with no data
**Issue:** coach.evaluate() with no argument throws (cannot read 'overview' of undefined). All live callers pass an object, so no live crash path.
**Planned fix:** Default the argument to an empty object.

### N16 — Wording still promises pausing frees RAM
**Issue:** The numbers are honest now, but the pre-action wording isn't — the governor confirm dialog and Control Centre one-liners say suspending/sleeping tabs frees RAM, contradicting the fixed result text ("paused, still held in memory").
**Planned fix:** Reword to match ("pauses, still held in memory").

### N17 — Family screen-time doesn't default the warning flag on old records
**Issue:** usageToday() returns a stored record as-is, so a record written before the flag existed comes back with hoursWarned: undefined instead of false. Cosmetic — undefined is falsy, so it warns rather than suppressing.
**Planned fix:** Default hoursWarned to false when reading.

### N19 — A vault note with no date blinds the "newer file" check
**Issue:** The newer-file check needs the sidecar's `at` field to parse; a sidecar without it reports "not newer", so restore can overwrite a newer live file without asking. Mitigated: the current version is still backed up first, so no data is lost — only the confirm gate is bypassed.
**Planned fix:** Fall back to the sidecar file's own date (or treat a missing date as unknown and ask).

### N20 — The quarantine list shows the locked-away size, not the file's real size
**Issue:** The list shows the .QUARANTINE file's size (original + 28 bytes for the lock header), so a 7,777-byte file shows as 7,805.
**Planned fix:** Show the original size from the sidecar (meta.size).

### N21 — Shredding the vault can strand a file with no note
**Issue:** The shred list includes the .json sidecar notes. If a file's shred fails (e.g. it was a shortcut, which shredding refuses) while its note was already shredded, the file is left present with no record of where it came from and can't be restored. Vault files are normally never shortcuts (quarantine refuses them), so this needs a planted/abnormal entry.
**Planned fix:** Don't shred a note before its file is gone (or skip the note when the file's shred fails).

### N22 — The download watcher can call a file "finished" after only two samples
**Issue:** Stability is judged on two consecutive equal size readings — a download that pauses longer than the sample gap between chunks is judged stable and hashed half-finished. Continuous downloads are fine; stalled/slow-network downloads are the gap.
**Planned fix:** Take a third confirming sample, or require a longer quiet period.

### N25 — The clipboard log screen still has a dead address-display branch
**Issue:** loadClipboardLog still contains code to display an address in full — dead today since no address ever reaches the log, but if one ever got in again the screen would show it.
**Planned fix:** Remove the branch (defence in depth).

### N26 — A stale comment still says the clipboard log holds addresses
**Issue:** The store.js:77 comment still says clipboardLog holds {ts, kind, address, text}, contradicting the fix. No code path writes an address — doc only.
**Planned fix:** Update the comment.

### N28 — Quarantine pop-ups show literal "\n\n" text
**Issue:** Both quarantine dialogs use "\\n" inside template text, which renders as visible backslash-n characters instead of line breaks. The full path is still shown, so nothing is hidden — it just looks wrong. Cosmetic.
**Planned fix:** Use real line breaks in those two strings.

### N29 — The "Recycle Bin itself" refusal can't be reached from the live restore path
**Issue:** In classifyRestorePath the Recycle Bin entry is context-only with no env-var fallback (unlike the other dangerous spots), and restore() passes no context — so a bin path classifies as "needs confirm" instead of refused. Impact negligible, not a bypass: on real Windows the bin sits at the drive root outside home, so it still needs an explicit user confirm and can never silently write — and the bin isn't a code-execution spot like Startup/System32.
**Planned fix:** Derive the bin roots the same way recycleBinDirs() does, or pass a context from restore().

---

## Already fixed — not counted

- **M61 — "End process" has no confirmation.** Already fixed by the N11 rework (2026-11-25 ~07:50 MST): a native warning dialog now gates `process:end` (confirmed in the code — `dialog.showMessageBox` at main.js:1320 and the `process:end-many` handler at main.js:1351 with `endProcesses` in preload), multi-select is built, and priority is shown as the raw reported value. Targeted re-review confirmed it 56/56. Not in the count above.
- **N11 / N27** (End-process confirmation; rescue:sfc auth gate) — fixed in the same rework and confirmed 5/5 by the targeted re-review. Not listed above.
- **N4 / N5 / N6 / N8** — fixed during the Important-tier run. Not listed above.
- **N1 / N18 / N23 / N24** — fixed (N1 in the Important run; N18/N23/N24 are the I7/I45/I46 rework items). Not listed above.
- **N9 / N10** — deferred decisions needing Brody (KeyValues-aware editor for CS2/Apex; Elden Ring/Minecraft map values need a real file / live check on his PC). Not Minor fixes, not listed above.
