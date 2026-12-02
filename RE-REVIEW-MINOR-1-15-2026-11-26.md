# Targeted re-review — Minor tier, first 15 (M1–M15) — 2026-11-26

Brody's go-ahead came 2026-11-26 ~23:52 MST: first 15 Minor items, plan-first then fix, same protocol as Criticals/Important. N9/N10 were resolved the same night (Brody does not play CS2/Apex/Elden Ring/Minecraft — leave those honestly "skipped", nothing built). M61 was already fixed and out of scope.

## Result: 15/15 fixed, 0 skipped

Verification: `scripts/verify-minor-1-15.mjs` — **47/47 fresh checks pass** (run twice; two checks were corrected mid-run — one was the script's own bug, one a wrong assertion — and now pass). `node --check` clean on all 15 touched files. Existing suites: test-auth 55/55, test-updater 23/23, test-telemetry exits 0.

| Item | Fix (one line) | How it is known fixed |
|---|---|---|
| M1 | scamcheck: only compare label vs link when the label is a web address | `[PayPal](https://paypal.com/)` no longer flags; real domain mismatches still flag (4 checks) |
| M2 | watcher FolderGuard: rolling window per folder, per-folder cooldown, touched list filtered to the burst's folder | Faked clock: 49 events over 0–9 s + 49 at 10.5 s fires (old code: 0); second folder's burst not silenced |
| M3 | breachmail: removeEmail normalises case; checkAll stamps lastCheck only on ≥1 success | `'  USER@Example.COM '` removes stored lowercase address (removed=1); all-failed check leaves lastCheck unset |
| M4 | filescan progress reports the walk count | 26-file tree: progress events scanned=1…26, final scanned=26, bigFiles=1 |
| M5 | threatdigest counts incidents before slicing to last 20 | 200 stored incidents report 200; verdict names 200 |
| M6 | rollback reads the real per-drive SystemRestore CIM state, returns drives + enabled | RPSessionInterval query gone; CIM query present; non-Windows branch honest. Live Windows read still needs Brody's PC |
| M7 | cloudrep: engine total sums every stats category; 5 MB cap on postJson/getJson | Stubbed feed: "2 of 72 engines" (was 68); 6 MB reply refused with "too large" |
| M8 | agentguard BragJack requires a real browser name on both sides | Browser-less AI + network pair no longer flags; same-browser Chrome pair still flags |
| M9 | canary: content verified against planted template at plant/status/disarm; live watcher trips once on tampered | Fake HOME: tampered canary reads tampered, re-plant refuses it, disarm leaves it; foreign same-name file never overwritten |
| M10 | engine updateSignatures: settled-guarded resolve on oversize destroy | Stubbed 6 MB feed that never ends: promise resolves with "too large" (old code hung); normal feed still works |
| M11 | behavioral: pids filtered to integers; unknown parent counts as unusual | Fake powershell + faked win32: query built was `ProcessId IN (123)` for hostile pid input; unknown-parent LOLBin flagged warn; normal-parent LOLBin not reported |
| M12 | backup OneDrive evidence softened to "cannot see whether they have actually synced" | Old wording gone from source; no live status string claims an unseen sync |
| M13 | undo devmgmt: success judged from spawn/error events, 5 s grace; non-Windows honest error | Linux returns "Device Manager is a Windows feature."; fire-and-forget return gone. Live Windows launch still needs Brody's PC |
| M14 | recovery reads Linux .trashinfo (took the better option over "not supported") | Fake Trash fixture: file listed with real path/date, metadata-less orphan skipped, restore moves it back + clears .trashinfo |
| M15 | filescan.deleteFiles refuses without `{ confirmed: true }`; main.js passes it after its dialog | Delete without the flag refused, file survives; with it, deletes |

## Re-review notes (fresh-eyes pass after the fixes)

- **M2:** `counts` map shape changed (`{count, firstTs}` → `{hits, renames}`) — no other reader exists (grep: only watcher.js). `cooldownUntil` global is gone; per-folder `cooldowns` map is the only cooldown. Burst payload shape unchanged, so main.js's burst handler and `recentChanges()` are unaffected.
- **M9:** `status()` gained `intact`/`tampered` fields; existing callers only read `exists`/`mtime`/`allPlanted` (main.js:827, 2418, 2404) — all still present. `allPlanted` is now stricter (requires intact), which is the fix. The live watcher trips on mtime change as before, plus a once-per-file trip on `tampered` (new `canaryTamperedTripped` set) so a tampered canary whose mtime was preserved still trips. No trip loop: the set is cleared when the file becomes intact again or disappears.
- **M13:** `performUndo` is awaited by its caller (main.js:1894), so the new Promise branch is awaited. The 5 s grace timeout resolves with an error rather than hanging the undo.
- **M15:** only caller of `filescan.deleteFiles` is main.js:1839, updated to pass the flag. photos/installers `deleteFiles` are separate helpers and were not touched (out of scope for this item).
- **M6:** the renderer does not display restore status yet — returning `enabled` is the fix; wiring it to the screen is a separate step, not a Minor item.
- **M7/M10:** both oversize paths use a settled guard so a late `end`/`error` after `destroy()` cannot overwrite the first resolution.
- **M11:** `scanLolBins` evidence detail for unknown parents already existed in the code — it just never ran; no new strings were invented.
- No new findings in this re-review.

## Files changed (local source only — no push, no release)

- `src/lib/scamcheck.js`, `breachmail.js`, `filescan.js`, `threatdigest.js`, `rollback.js`, `cloudrep.js`, `agentguard.js`, `canary.js`, `engine.js`, `behavioral.js`, `backup.js`, `undo.js`, `watcher.js`, `recovery.js`, `src/main.js`
- `scripts/verify-minor-1-15.mjs` (new — the 47-check verification, re-runnable)
- `MINOR-TIER-LIST-DRAFT-2026-11-25.md` (M1–M15 marked fixed with notes)

## Still open (not in this batch)

- Minor items M16–M72 + N2, N3, N7/N13, N12, N14–N17, N19–N22, N25, N26, N28, N29 (72 items) — untouched.
- PC-only live confirmations: M6 Windows CIM read, M13 Windows mmc spawn.
