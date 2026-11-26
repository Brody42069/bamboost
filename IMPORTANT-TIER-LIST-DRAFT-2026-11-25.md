# Important-tier fix list — DRAFT (2026-11-25)

63 items (62 remaining Important items, I1–I63 minus I28 which is already fixed, plus N1 from the re-review). Nothing here is fixed yet — this is the list to show Brody before any fixing starts.

### I1 — Big files can dodge the virus check
**Issue:** The scanner only reads the first 32 MB of a file when checking it against known virus signatures, so any file bigger than 32 MB can never match a signature and a large bad file slips through.
**Planned fix:** Read the whole file when working out its fingerprint, and only use the first part of it for the other checks.

### I2 — One broken file can crash a whole scan
**Issue:** If a file has a damaged or fake program header, the scanner crashes instead of skipping it, so one bad file stops the entire quick or full scan.
**Planned fix:** Catch the error when reading a broken header and treat that file as unreadable instead of letting it kill the scan.

### I3 — Virus signatures with capital letters never match
**Issue:** Signatures downloaded from a feed are stored exactly as they arrive, but the scanner only compares lowercase letters, so any signature with capitals in it never matches anything.
**Planned fix:** Convert every signature to lowercase when it is saved.

### I4 — The Downloads watcher misses files three ways
**Issue:** If you download the same file again after dismissing it, it is never scanned again; a slow download gets checked before it has finished arriving, so its fingerprint is wrong; and a model file that is still growing after one re-check is never looked at again.
**Planned fix:** Check a file is finished downloading (same size twice in a row) before scanning it, retry files that are still growing on a timer, and forget old entries so re-downloads get scanned again.

### I5 — Quarantine doesn't actually lock the file away, and putting it back can overwrite a good file
**Issue:** "Quarantined" files are just moved to another folder with their .exe ending still on, so they can still be run. Putting one back overwrites whatever is at that spot now, even a clean file you downloaded since.
**Planned fix:** Follow Brody's already-decided answer: rename the file to end in .QUARANTINE, move it into a proper vault like real antivirus programs do (locked away so it can't run), and never put a file back over something that already exists there.

### I6 — Restore trusts whatever the vault's notes say, and can overwrite your newer files
**Issue:** Restoring puts every file back wherever its sidecar note claims, with no check that the spot is safe or that you haven't already got a newer, good copy there — a tampered note could put a file anywhere, and a good newer file gets silently replaced by the old vault copy.
**Planned fix:** Only restore to safe folders (Documents, Pictures, Desktop), skip or ask when the current file is newer, and back up the current file before overwriting. The restore screen itself follows Brody's already-decided answer: one file at a time, each with its own keep / fix / delete choice and a plain explanation of what the file is.

### I7 — Recycle Bin restore can be tricked into putting a file anywhere
**Issue:** Restoring from the Recycle Bin trusts the note file that says where the file came from, with no checks — a planted note could make one click put a bad file into your Startup folder or Windows itself. If the "restored" name is already taken, it can also overwrite.
**Planned fix:** Check the destination is a normal user folder (never system or Startup spots), and keep adding a number to the name until it is free instead of trying only once.

### I8 — A service name can break out into a system command
**Issue:** The repair tool drops a service name straight into a PowerShell command with no escaping, so a name containing a quote mark could run any command instead of just restarting a service.
**Planned fix:** Escape quote marks in the name the same way other fields already are, or only allow plain letters, numbers and dashes.

### I9 — Removing a Bluetooth device with no name disables ALL Bluetooth devices
**Issue:** The Bluetooth fix builds a "match everything" pattern when no device name is given, so it switches off every Bluetooth device at once — and it only disables the device, it doesn't remove it, even though it says "remove".
**Planned fix:** Refuse to run when no device name is given, pass the real device name through, and rename the fix to say what it actually does.

### I10 — A failed safety snapshot doesn't stop risky fixes, and driver fixes report success when they failed
**Issue:** If the safety snapshot fails, the repair carries on with destructive fixes anyway. The driver fixes always report "ok" even when the driver tool did nothing, so you are told a fix worked when it didn't. And "roll back driver" doesn't roll back at all — it uninstalls the driver and hopes an older one is lying around; if there isn't one, the device is left with no driver.
**Planned fix:** Stop before any destructive fix when the snapshot fails, and read the driver tool's real result instead of assuming success. For rollback, follow Brody's already-decided answer: back drivers up first, check the driver store before he asks, and say clearly when no older driver exists and show the closest option.

### I11 — Undoing a quarantine can restore the wrong file — or nothing at all
**Issue:** Undo finds the quarantined file by matching words in the event title, so undoing "app.exe" can match "myapp.exe" first and bring back the wrong file. The other way round, some quarantine events carry no filename at all, so undo can never find them.
**Planned fix:** Store the file's own ID and vault path on the event instead of guessing from its title.

### I12 — A backup that got killed or timed out is reported as a success
**Issue:** When a backup is stopped by the 30-minute timeout, the program reads "no error code" as "all good" and records it as your last good backup — a backup that never finished becomes the one you'd rely on.
**Planned fix:** Treat a missing error code (killed or timed out) as a failure; only accept a real success code.

### I13 — Backup check stamps "verified" even when it fails, and fails good backups
**Issue:** The "last verified" date is written before the check runs, so a failed check still looks verified. And the check compares the backup against the file as it is now — a file you edited after backing up fails the check even though the backup itself is perfect.
**Planned fix:** Only stamp the verified date when the check actually passes, and compare against the fingerprint recorded when the backup was made.

### I14 — Empty results are reported as "could not read"
**Issue:** When there are no recent errors or no shadow copies, the tools return nothing, the program trips over the empty answer and tells you the logs couldn't be read — a clean PC looks broken.
**Planned fix:** Treat an empty answer as "nothing found" instead of an error.

### I15 — A number field is dropped into a system command with no checking
**Issue:** The "days" value is pasted straight into a PowerShell command without checking it is a number, so a crafted value could run its own commands.
**Planned fix:** Turn the value into a real number first and reject anything that isn't one.

### I16 — The leak detector fires far earlier than it says it does, and can restart your browser on it
**Issue:** The rule is written as "50% growth over 2 hours", but the code scales the limit down, so 25% growth in one hour already counts as a leak — and that can trigger an automatic browser restart.
**Planned fix:** Only flag a leak after the full 2 hours at the full 50% growth, exactly as documented.

### I17 — The first-run health report can fail outright, and its "fixed" list is made up
**Issue:** If any one of the ten checks fails, the whole first-run report fails instead of showing "not available" for that one item. Its list of "things fixed" is a fixed list of words — the program never actually checks the protections it claims are running.
**Planned fix:** Let each check fail on its own without killing the report, and only list protections that were actually verified as running.

### I18 — The responsiveness guard can leave a program slowed down forever, and counts wrong
**Issue:** If putting a program's priority back fails, the program is forgotten anyway and stays slowed down with no retry. A program using a middling amount of CPU neither counts up nor resets, so two busy moments hours apart count as back-to-back. And restoring always sets priority to Normal, even if the program was running High before.
**Planned fix:** Only forget the program after its priority is really restored (retry if it fails), reset the count when CPU drops below the limit, and remember each program's original priority before lowering it.

### I19 — "Freed MB" is claimed for pausing a program, but pausing frees nothing
**Issue:** When the governor pauses a program it adds that program's memory to the "freed" total — but a paused program still holds all its memory. Only a measured before-and-after change in free memory is real.
**Planned fix:** Report paused memory as "paused (still held)" and only claim freed megabytes from a measured before/after difference in available memory.

### I20 — The governor's memory numbers are 1,000 times too small
**Issue:** The governor treats a number that is already in kilobytes as if it were bytes, so a 500 MB program shows up as about 0.5 MB and the "freed" totals are ~1,000 times too low.
**Planned fix:** Feed the governor numbers in the same units every other part of the program uses, or fix the unit conversion in one place.

### I21 — Cleanup counts files as "freed" before deleting them
**Issue:** The cleanup adds a file's size to the "freed" total before it tries to delete it, so files that fail to delete (in use, no permission) still count as freed.
**Planned fix:** Only add to the freed total after a delete actually succeeds, or measure free space before and after.

### I22 — Hibernation and page files always show as "not present"
**Issue:** The program builds the file path as "C:hiberfil.sys" (missing the backslash), so the check always fails and the screen wrongly says hibernation is already off.
**Planned fix:** Build the path with the backslash included.

### I23 — The hardware trust check crashes on the BIOS date, and old-hardware detection is dead
**Issue:** The BIOS release date arrives in a format the program can't read, so turning it into a date fails and the whole hardware screen crashes. Even if it didn't crash, the "old hardware" check would never fire.
**Planned fix:** Parse the date format properly before comparing or displaying it.

### I24 — Turning off a startup item silently changes its registry type
**Issue:** Disabling a startup entry always writes it back as plain text, even when it was a different type that Windows expands (like %ProgramFiles% paths) — the entry's meaning is corrupted. Some other registry types are also invisible to the list.
**Planned fix:** Remember each entry's original type when reading it and write it back with that same type.

### I25 — AI Mode and Boost Mode never restore a program's real priority
**Issue:** Both promise to put priorities back the way they were, but nothing ever records what they were — a program that was running High is permanently dropped to Normal after a session.
**Planned fix:** Record each program's current priority before changing it, and restore that exact value afterwards.

### I26 — Sleep Mode can leave programs frozen forever with no way back
**Issue:** Sleeping records only the first copy of a program, so waking it leaves the other copies frozen. Removing a program from the list deletes the entry without waking anything, so it stays frozen forever.
**Planned fix:** Record every copy that gets paused, and make both "wake" and "remove" wake all of them.

### I27 — The model scanner reads a dangerous command backwards and misses it
**Issue:** For one kind of model-file command (NEWOBJ), the scanner pops the two pieces off its stack in the wrong order, so it checks the wrong piece and a dangerous call is never flagged.
**Planned fix:** Pop the pieces in the right order (arguments first, then the class).

### I29 — The GTA V optimiser changes nothing but says your settings already match
**Issue:** The tool looks for settings written as <ShadowQuality>2</ShadowQuality>, but GTA V writes them as <ShadowQuality value="2" />, so it never finds anything and reports "nothing changed" when nothing was even tried.
**Planned fix:** Handle the value="..." form GTA V actually uses, and check the Elden Ring file shape the same way.

### I30 — Minecraft "low" preset caps speed at 120 while promising 144
**Issue:** Picking the 144 FPS target chooses the "low" preset, which writes a 120 FPS cap — the setting itself stops you reaching the target you just picked.
**Planned fix:** Set the low preset's cap to 260 (unlimited) or at least the target you picked.

### I31 — The game optimiser puts new settings in the wrong section of the file
**Issue:** A setting the file doesn't already have is stuck at the very end of the file, in whatever section happens to be last — Fortnite's settings land outside their proper section, so the game ignores them while the screen says they changed.
**Planned fix:** Insert missing settings under their correct section heading, or don't add settings the file doesn't already contain.

### I32 — Debloat checks one name but deletes by a different one
**Issue:** The safety check looks at the app's short name, but the delete command uses its full package name — a mismatched pair could delete a package that was never checked. The name is also dropped into a command with no escaping.
**Planned fix:** Check that the full package name really belongs to the short name (or look it up fresh from the list), and escape the argument.

### I33 — Hibernation check says "available" even when Windows says it isn't
**Issue:** Windows puts "not available" in a section heading, not on the Hibernate line itself, so the check never sees it — hibernation shows as available whenever the word "hibernate" appears anywhere.
**Planned fix:** Split the output at the "not available" heading and check which section Hibernate sits in.

### I34 — BamCoach says "everything looks healthy" when it measured nothing
**Issue:** The all-good message fires whenever no warning matched — including when every input was missing, so no warning could have matched. It then claims CPU, memory, disk and startup all look normal.
**Planned fix:** Track whether anything was actually measurable, and say "couldn't check" when nothing was.

### I35 — Focus Mode never ends on its own, even though it says it does
**Issue:** Starting Focus Mode records when it should end and says "it ends automatically", but nothing ever checks the time or turns notifications back on — they stay muted until you end it by hand, even across restarts.
**Planned fix:** Add a regular check (plus one at startup) that turns notifications back on once the end time has passed.

### I36 — The "disk cleanup is recommended" badge flips the wrong switch
**Issue:** The badge is wired to the startup-staging switch, so acting on it turns on startup staging instead of cleanup.
**Planned fix:** Point the badge at the cleanup action.

### I37 — The energy report never shows the battery's full capacity
**Issue:** A typo reads the wrong field name (lowercase c instead of capital C), so the battery's maximum capacity always comes back empty.
**Planned fix:** Read the correctly spelled field.

### I38 — AI process memory always shows as about zero
**Issue:** The memory number is worked out from a percentage as if it were bytes, so dividing it by a million gives ~0 MB for every AI process.
**Planned fix:** Use the real memory figure (in kilobytes) instead of the percentage.

### I39 — Four Control Centre switches do nothing at all
**Issue:** AI Mode always purges standby memory, always sleeps tabs and always boosts priority no matter how the four switches are set — nothing in the program ever reads them, including "automatic when RAM is tight", which has no consumer at all.
**Planned fix:** Follow Brody's already-decided answer — wire all four switches up so each one actually controls its step, and make the automatic standby option work.

### I40 — The RAM Advisor says it needs a week of data but answers after ~4 hours
**Issue:** The advisor is ready after 50 samples (about 4 hours at the sampling rate), while its own words say it needs a week of real usage.
**Planned fix:** Change the wording to match the real gate (about 4 hours of samples).

### I41 — OneDrive "free up space" shows ~0 freed even when it worked
**Issue:** Freed space is worked out from file sizes, but a OneDrive placeholder still reports its full size after being unpinned — so freeing gigabytes shows as ~0 freed. It also silently stops counting after 20,000 files.
**Planned fix:** Measure the drive's free space before and after instead of adding up file sizes.

### I42 — A microphone/camera name can break out into a system command (not live yet)
**Issue:** The capability name is dropped into a PowerShell command with no escaping, so a crafted name could run its own commands. Right now only the fixed words "microphone" and "webcam" are ever passed, so it needs a future caller to become live — but the hole is there.
**Planned fix:** Only allow the exact words microphone and webcam (and location if ever added) and reject anything else before building the command.

### I43 — The privacy permission setter accepts any permission name, and the app can reach it
**Issue:** The app passes whatever permission name the screen sends straight through with no checking, so a crafted name with "..\" in it can write to other permission settings. The on/off value itself is checked properly.
**Planned fix:** Only allow the known permission names from the list that already exists in the file.

### I44 — Photo and installer delete buttons will delete any file, with no checks
**Issue:** The delete functions take any path and delete it permanently (no Recycle Bin) without checking it is an image or installer, that it came from the scanned folder, or that it isn't a system file or a shortcut.
**Planned fix:** Re-check every path against the scan that found it (right type, right folder, real file not a shortcut) and refuse anything else.

### I45 — The right-click menu tool ignores its own "don't touch Windows" guard and its backup loses data
**Issue:** Disabling a menu item never checks the built-in Windows list, so Windows' own Defender-scan entry can be switched off. The backup only saves one value, but deleting a menu key deletes everything under it, so restoring leaves the entry permanently degraded. The list also misses most handlers (names with brackets or symbols are skipped), and the Desktop section lists the wrong kind of entries entirely.
**Planned fix:** Enforce the Windows-owned guard when disabling; back up the whole key and restore from that; list handlers by their key paths instead of a name pattern; drop or fix the Desktop section.

### I46 — Disabled browser extensions show up as active again, and disabling has no path check
**Issue:** Disabling renames the extension folder in place, but the next scan reads the same folder and lists it as installed and active again. Disabling also renames whatever path it is given with no check it is actually inside a browser's extensions folder.
**Planned fix:** Skip folders marked as disabled when scanning, and only allow paths under the known Chrome/Edge extensions folders.

### I47 — The clipboard wallet detector is over-broad, and full wallet addresses are saved in plain text
**Issue:** The Litecoin check can match a short string with a space in it, and the Solana check matches any 32–44 character string that looks vaguely like an address — so a copied password can be mislabelled a wallet address and saved to disk in plain text, twice over.
**Planned fix:** Tighten both checks to real address rules, and follow Brody's already-decided answer — save no wallet-address history at all (the in-the-moment warning can still fire without storing anything).

### I48 — The Windows Update list crashes when there is exactly one update
**Issue:** When there is a single update, Windows returns one item instead of a list, and the code calls a list-only operation on it — so the most common case always reports "unavailable".
**Planned fix:** Turn a single item into a one-item list before working through it, the same way two neighbouring functions already do.

### I49 — The router check probes a UDP port over TCP, and the device scan can take ~6 minutes
**Issue:** The UPnP check knocks on port 1900 with TCP, but that port only answers UDP — so it reports "no UPnP" even when UPnP is actually exposed. The device scan also checks one device at a time with no overall time limit.
**Planned fix:** Probe UPnP with a real UDP message, and check devices several at a time with an overall deadline.

### I50 — A staged launch can crash the app at login, and a 0-second delay is impossible
**Issue:** If a staged program's file is missing or moved, the launch error has no handler and crashes the whole app at sign-in. And a delay of 0 seconds is treated as "no value given", so it silently becomes 45 seconds.
**Planned fix:** Handle the launch error and report it instead of crashing, and treat 0 as a real delay.

### I51 — The driver snapshot restore takes any folder name, and a snapshot can "succeed" with nothing in it
**Issue:** The restore folder name comes from the screen with no checking, so "..\" in it can point the driver installer at any folder. A snapshot also reports success even when it saved zero driver files, and two snapshots in the same second share one folder.
**Planned fix:** Only allow the exact snapshot-name format and keep the folder inside the snapshots area; fail a snapshot that saved nothing; add a random bit to the name so two in one second can't collide.

### I52 — "Clear cache only" also deletes site data, sizes are wrong, and nothing checks the browser is closed
**Issue:** The cache list includes the Storage folder, which holds logins' site data — not cache — even though the screen promises logins are kept. Size totals silently stop at 20,000 files with no "partial" flag, and nothing checks the browser is closed before deleting under it.
**Planned fix:** Take Storage out of the cache list (make it a separate, clearly warned action if wanted); flag sizes that stopped early; check the browser isn't running before deleting.

### I53 — One failed data source kills the whole future timeline
**Issue:** The timeline waits on four forecasts with no safety net — if any one fails, you get no timeline at all instead of the other three plus a "pending" note.
**Planned fix:** Catch each failure on its own and show a "pending" entry with the reason.

### I54 — Family screen time uses the wrong day, child profiles can collide, and one warning spams every minute
**Issue:** The "today" date uses London time, so in Vancouver a child's daily budget resets at 5pm, not midnight. Two children added in the same millisecond get the same ID and the app mixes them up. And the outside-hours warning has no once-a-day guard, so it fires every minute all day.
**Planned fix:** Use the local date, add a random bit to child IDs, and only warn once a day.

### I55 — The network scan has a dead line and assumes the wrong network size
**Issue:** One line always produces nothing and is unused. The scan always checks addresses 1 to 254 whatever the real network size is, so on bigger or smaller networks it checks the wrong range, and it may pick a VPN or virtual adapter instead of the real network.
**Planned fix:** Delete the dead line, work out the range from the network's real mask, and prefer the adapter that holds the default gateway.

### I56 — Quarantine Restore stops working after an app restart
**Issue:** Restore looks the file up in a list that only lives in memory and is never saved, while the quarantine list itself is read from disk — so after a restart there is no entry to restore from, even though the vault promises "restore any time".
**Planned fix:** Restore straight from the vault by name instead of needing the in-memory list.

### I57 — Pop-up messages inject names as raw web code
**Issue:** Only the title of a pop-up is made safe; the body is dropped in as raw HTML, so a crafted Wi-Fi name, file name or program name could run code inside the app, which has full access to the program's controls.
**Planned fix:** Make the body safe the same way the title is, and add a separate raw-HTML version only for fixed text the program itself writes.

### I58 — A failed step can leave buttons dead and screens stuck on "Scanning…" forever
**Issue:** Many buttons are switched off while they work and never switched back on if something fails, and several screens never clear their loading message on error — including the lock screen, which can strand you with a dead Sign in button.
**Planned fix:** Use try/finally everywhere so buttons and screens always recover, plus one shared safe loader and a fallback for unhandled errors.

### I59 — "Ask before quarantining" is promised but never happens
**Issue:** The setting exists in the settings list and the description, but nothing in the program ever reads it — quarantining happens with no confirmation at all.
**Planned fix:** **Needs Brody's call** — two options: (a) show a confirmation pop-up before every quarantine, or (b) remove the "ask before quarantining" wording from the settings.

### I60 — Family Shield: leaving the score box blank saves a fake 0
**Issue:** An empty box turns into the number 0, which passes the checks, so a blank field is saved as a 0/100 failing score for Grandma's PC instead of "unknown".
**Planned fix:** Treat a blank field as no score, and only accept numbers from 0 to 100.

### I61 — Per-game Boost is broken three ways and never works
**Issue:** The boost button calls the function with the wrong kind of argument, so it crashes; even if it didn't crash, it reads result fields that don't exist, so it would stop early and report nothing.
**Planned fix:** Pass the real process list and the game's file name, and read the result fields the function actually returns.

### I62 — The lock screen is only a picture — destructive actions don't check it
**Issue:** Only a few account actions check that the user is signed in; every destructive action (ending processes, deleting files, shredding, quarantining, removing apps) never checks, so the lock screen is an overlay, not a real gate.
**Planned fix:** Check the sign-in in every destructive action.

### I63 — Restore moves any file anywhere with no checks
**Issue:** The restore handler takes both paths straight from the screen and moves the file, with no check the file is actually in the vault or the destination is safe. The quarantine pop-up also shows only the file's name, not where it came from.
**Planned fix:** Check the file is inside the vault and the destination is a safe place, and show the full path in the quarantine pop-up.

### N1 — Exporting your data still sends out both API keys in plain text
**Issue:** The data export strips out passwords and the sign-in token, but it leaves in both cloud-service API keys (MalwareBazaar and VirusTotal) in plain text — even though the same keys are now encrypted everywhere else in the program. The export is something you choose to save yourself, so nothing leaves quietly, but you get no warning and the keys are real credentials.
**Planned fix:** Delete both API keys from the exported copy, the same way the password fields already are.
