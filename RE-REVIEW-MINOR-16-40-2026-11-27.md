# Targeted re-review — Minor tier, round 1 (M16–M40) — 2026-11-27

Brody's pick came 2026-11-27 06:04 MST: 25 per batch, 3 rounds, same protocol as Criticals/Important. This is round 1: M16–M40.

One honest correction to the handoff: the summary I started from listed M16, M18–M36 as done and M17 was not in the done list. On checking, **M17 was genuinely unfixed** (no edit in realbackup.js, no note in the draft). It is fixed in this round — see the M17 row below. Nothing else was missing.

## Result: 25/25 fixed, 0 skipped

Verification: `scripts/verify-minor-16-40.mjs` — **144/144 fresh checks pass** (run three times; two checks were corrected mid-run — one was the script's own bug, one a wrong assertion — and now pass). `node --check` clean on all 29 touched files. Existing suites: test-auth 55/55, test-updater 23/23, test-telemetry exits 0. Previous round's script (`verify-minor-1-15.mjs`) re-run: **47/47 still pass** — no regressions from this round.

| Item | Fix (one line) | How it is known fixed |
|---|---|---|
| M16 | gaming/sleepmode/respguard NEVER lists include the real shipping-exe names | All three regexes contain `fortniteclient-win64-shipping` and `valorant-win64-shipping`; KNOWN_GAMES already had them |
| M17 | realbackup validates the destination in setDest + re-validates in runBackup; good run clears stale lastError | Destinations inside Documents, equal to Documents, and the home folder all refused with a plain reason; a folder outside the sources is accepted and stored; runBackup refuses a pre-existing bad destination |
| M18 | watcher mimicCheck strips EVERY extension | `svchost.exe.exe`, `svchost.exe`, `explorer.exe.exe`, `SVCHOST.EXE.EXE` all flag; `myapp.exe` doesn't |
| M19 | cloudrep postJson/getJson catch invalid-URL throws, resolve `{ status: 0, error: 'Invalid feed URL: …' }` | checkHash with feed URL 'not a url' resolves ok:false with 'Feed returned 0: Invalid feed URL: …' instead of rejecting |
| M20 | score computeMood returns Unknown on null score (after the real-reading branches); ladder labelled ROUGH; null-coercing call sites removed; renderer hint added | Null score → Unknown; real 95 → Flying; real high load → Under Pressure; both `== null? 0` / `score \|\| 0` coercions gone from main.js |
| M21 | score computeScore guards `Array.isArray(ctx.startup.entries)` | Available startup with no entries list returns without throwing (score null = nothing measurable); 2 enabled entries still cost 2 (94 on the test case) |
| M22 | telemetry network failures return null (unknown), not 0 | Stubbed failing networkStats: getNetwork and getOverview both return null; fmtBps(null) renders '—' |
| M23 | aimode BACKGROUND_NAMES drops 'wuauserv' | Set no longer contains it; still holds 10 real process names |
| M24 | vram parseCsvLine (quoted fields, `""` escapes); usedPct sums ALL GPUs; parser hoisted + exported | Quoted comma name parses as one field; doubled quotes unescape; plain line still splits; status() without nvidia-smi honestly unavailable |
| M25 | models scan resolves roots once; move deletes partial on copy failure; unreadable source / uncreatable dest now return clean errors instead of throwing | Scan finds models in given roots; good move copies byte-for-byte, removes original; a directory as source returns 'Could not read the source file', no partial left |
| M26 | ram sample uses mem.active, same as Dashboard/Coach/Score | sample memPct matches mem.active/total exactly (74 at check time) |
| M27 | cleanup dirSize sets truncated when the cap is hit with folders still on the stack; Chrome/Edge cache covers ALL profiles; helpers exported | 3 profile caches found and summed (350 bytes, 3 files); dirSize flags truncated only when the cap is hit with unwalked folders |
| M28 | ssd matches SMART by model name; smartByDevice map removed; wear >100% clamps yearsLeft ≥0; small wear + few hours gets a real verdict; wear null gets "not exposed" | forecast() runs on Linux without throwing, every disk gets a verdict. Windows branch verified structurally only |
| M29 | fan danger needs CPU ≥90 °C continuously for 60 s (hotSince state; sub-90/missing resets); returns hotNow/hotForSec | Stubbed temp + faked clock: 1 reading hot but not danger; 30 s not danger; 61 s danger; cool/missing reading resets |
| M30 | focus writes QuietHours\Enabled with the computed value; old NOC_GLOBAL write gone | Non-Windows branch honest. Live Windows write still needs Brody's PC |
| M31 | idle onBattery catch returns unknown (nulls); scanAllowed fails closed on unknown | Stubbed failing battery read returns unknown:true with nulls; battery-less machine still hasBattery:false; real read still works |
| M32 | hibernate learnNightHour uses circular mean; invalid hours filtered; spread-out hours → null | 23/0/1 → 0; 22/23/0 → 23; 0/6/12/18 → null; invalid hours filtered |
| M33 | games: javaw removed from KNOWN_GAMES; identifyGame needs a Minecraft command line; main.js fetches Name + CommandLine via Win32_Process | javaw + Minecraft cmdline → Minecraft (Java); javaw + other jar or no cmdline → null; Fortnite still identifies. Live Windows fetch still needs Brody's PC |
| M34 | gamedoctor directX reads the registry version; vcRuntimes x86 uses /reg:32 | Non-Windows branches honest. Live registry reads still need Brody's PC |
| M35 | gamelauncher findEpicExe returns null when no exe resembles the folder name | Folder with only unrelated exes → null; folder with a matching exe still finds it |
| M36 | modelintake raw-scan needle is the FULL dotted path + name; strict parser gains BYTEARRAY8 (0x96, truncated guard), NEXT_BUFFER (0x97), READONLY_BUFFER (0x98) | Protocol-0 pickle GLOBAL-ing urllib.request/urlopen flags dangerous; rawScanFile finds the full-path needle and does NOT match the old first-part-only text; new opcodes parse without throwing; truncated BYTEARRAY8 falls back |
| M37 | controlcentre: logChange takes a measured deltaMB; main.js measures system available-memory delta on all 9 change paths; balancedDefaults derived from store DEFAULTS; battery trigger needs a known % and a real battery | balancedDefaults matches DEFAULTS for all 73 pathed rows; modeDiff sane (balanced 0 changes on a fresh store, featherweight 45, fullpower 12); battery unknown/no-battery → no match, 10% unplugged → match, 50% → no match; old app-RSS measureToggleDelta gone |
| M38 | gameopt apply validates + computes changes before any backup; backup only when changes exist, right before the write; gameopt section defaulted in apply/revert/main.js handler | Fake HOME + Cyberpunk config: invalid JSON → refused, no backup; already-matching → no changes, no backup; needing changes → exactly one backup holding the ORIGINAL, record stored; revert with no section → clean error, no throw |
| M39 | powerprofiles setActive validates GUID format first, clear error naming the value | 'not-a-guid', 123, '' refused with the GUID error; well-formed GUID passes validation, then hits the honest Windows-only gate here |
| M40 | governor applyPreset try/catches the process-list read; failure → ok:false with the reason | Stubbed failing si.processes(): ok:false, 'Could not read the process list…' |

## Re-review notes (fresh-eyes pass after the fixes)

- **M17 was missed in the pre-summary work and fixed here** (see the correction at the top). The draft's N7/N13 entry (Linux backup self-copy) is partly covered by the M17 validation — the destination-inside-source half; the `cp -ru` nesting half (Documents/Documents) is still open, so N7/N13 stays listed.
- **M25 extra finds:** verifying the partial-copy path exposed two more throws in the same function — `sha256File(src)` (unreadable source) and `fs.mkdirSync(destDir)` (dest path is a file) both threw out of `move()` instead of returning an error. Both now return clean errors. They were fixed because they are the same function's failure handling, trivial and safe — not new N-entries.
- **M37 derivation check:** all 73 catalogue rows with a path have a scalar default in store DEFAULTS; only the 2 path-less rows (defenderWatch, contextMenuCleaner — manual tools) fall through the loop, so the old hardcoded fallback never fires in practice. `controlcentre.js` requiring `./store` is safe: store.js requires only fs/path/secrets, and secrets.js requires only child_process/electron — no cycle.
- **M37 measurement:** `measureSettingsDelta` records into the log entry by matching `ts` + `what`; the lookup is guarded (`if (entry)`), so an entry trimmed from the 100-entry log inside the 10 s window just stays null (unmeasured, honest). If the app quits within 10 s of a change, the delta is never recorded — the entry stays null, which is the honest value.
- **M33 loop check:** the foreground PowerShell returns Name on line 1 and CommandLine after it; a null/unreadable CommandLine yields an empty string, so `identifyGame('javaw.exe', '')` correctly returns null. The `.exe` strip + re-add round-trips the name.
- **M36 note:** the issue text names two opcodes (BYTEARRAY8, NEXT_BUFFER); READONLY_BUFFER (0x98) was handled alongside since it is the same protocol-5 family. `scanPickleBytes` is still called unguarded at modelintake.js:722 — a pre-existing exposure for other opcodes, unchanged by this round.
- **M38 nuance (→ N30):** if the config *write* fails after a successful backup, the backup file stays with no record pointing at it. It was deliberately left in place: a half-written config means the backup may be the only copy of the original, so deleting it on write failure would destroy the recovery path. It is recorded as a new finding instead.
- **M24/M27 testability:** `parseCsvLine` was hoisted from inside `status()` to module level and exported; `dirSize`/`chromiumCacheDirs`/`chromiumCacheSize` were added to cleanup's exports. No behaviour change beyond the fixes; both modules still `node --check` clean and their existing callers are untouched.
- **M30:** the string `NOC_GLOBAL_SETTING_TOASTS_ENABLED` still appears once in focus.js — only inside the explanatory comment describing the old code. The actual reg write is gone (verified: no `'/v', 'NOC_GLOBAL_SETTING_TOASTS_ENABLED'` in the file).
- **M40:** the string `.catch(() => ({ list: [] }))` still appears once in governor.js — only inside the M40 comment explaining the old code. The live code path is gone (verified: no `si.processes().catch` in the file).
- **M20:** the two removed coercions were the only ones: a grep for `score == null? 0` and `scoreRes.score || 0` in main.js finds nothing; `main.js:1476` and `health-report.js:57` already passed null through untouched.

## New findings from this re-review (added to the draft as N30–N32)

- **N30 — A failed game-config write leaves an unrecorded backup behind.** (M38 follow-up.) A backup made before a write that then fails stays in gameopt-backups with no record — invisible in the UI. Harmless and potentially useful (see the M38 nuance above). Fix: list unrecorded backups in the UI, or prune them on a later successful apply.
- **N31 — Browser cache size still misses Code Cache and GPUCache.** (M27 follow-up.) chromiumCacheDirs() counts only each profile's `Cache` folder; Chrome/Edge also keep `Code Cache` and `GPUCache` per profile, so the size still understates the real cache. Fix: extend chromiumCacheDirs() to include those folders.
- **N32 — The "Invalid feed URL" error doesn't say why the URL is invalid.** (M19 follow-up.) The error names the URL but drops the URL parser's own reason. Cosmetic. Fix: include e.message in the error string.

## Files changed (local source only — no push, no release, no zip)

- `src/main.js`, `src/renderer/index.html`
- `src/lib/gaming.js`, `sleepmode.js`, `respguard.js`, `realbackup.js`, `watcher.js`, `cloudrep.js`, `score.js`, `telemetry.js`, `aimode.js`, `vram.js`, `models.js`, `ram.js`, `cleanup.js`, `ssd.js`, `fan.js`, `focus.js`, `idle.js`, `hibernate.js`, `games.js`, `gamedoctor.js`, `gamelauncher.js`, `modelintake.js`, `controlcentre.js`, `store.js`, `gameopt.js`, `powerprofiles.js`, `governor.js`
- `scripts/verify-minor-16-40.mjs` (new — the 144-check verification, re-runnable)
- `MINOR-TIER-LIST-DRAFT-2026-11-25.md` (M16–M40 marked fixed with notes; N30–N32 added; header counts updated)

## Still open (not in this batch)

- Minor items M41–M72 (32 items) — untouched, awaiting round 2.
- N-entries: N2, N3, N7/N13 (cp-nesting half), N12, N14–N17, N19–N22, N25, N26, N28–N32 (19 entries).
- PC-only live confirmations (need Brody's PC, verified structurally here): M30 QuietHours registry write; M33 foreground CommandLine fetch; M34 DirectX registry version + /reg:32 VC++ query; M28 Windows SMART-by-model matching; M37 available-memory delta measurement on live Windows; M39 powercfg with a real GUID; M17 robocopy path on Windows.
