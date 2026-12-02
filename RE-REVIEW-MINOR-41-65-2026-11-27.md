# Targeted re-review — Minor tier, round 2 (M41–M65) — 2026-11-27

Brody's pick came 2026-11-27 06:04 MST: 25 per batch, 3 rounds, same protocol as Criticals/Important. This is round 2: M41–M65 (M61 already fixed, excluded from the Minor count — so 25 items in the batch, all 25 fixed).

## Result: 25/25 fixed, 0 skipped

Verification: `scripts/verify-minor-41-65.mjs` — **152/152 fresh checks pass** (first run 143/150 — the 7 failures were 5 check-side mistakes of mine, not code: 3 checks tripped on words in my own new comments, 1 wrong regex, 1 wrong test expectation about transitive grouping, 1 real script-counting slip where an added check replaced another; all corrected, then a further 2 checks added during re-review — the count is 152). `node --check` clean on all 22 touched JS files. Existing suites: test-auth 55/55, test-updater 23/23, test-telemetry exits 0 ("Everything looks healthy"). Earlier scripts re-run: **verify-minor-1-15 47/47** and **verify-minor-16-40 144/144** — no regressions from this round.

| Item | Fix (one line) | How it is known fixed |
|---|---|---|
| M41 | tabs relaunch waits for the old browser to actually exit (tasklist/pgrep poll, 15 s timeout) via new exported waitForProcessGone; returns oldBrowserExited; main.js notes it in the Time Machine event | waitForProcessGone resolves true at once when already gone, polls until gone, times out false after ~600 ms on a 600 ms budget. Live Windows taskkill/tasklist path still needs Brody's PC |
| M42 | energy battery report uses a unique temp file (timestamp + random) and unlinks it after reading | Structural check only (fixed name + unlink in source). Live powercfg run still needs Brody's PC |
| M43 | ram upgrade advice only when totalGB < 16; ≥16 GB told 32 GB is the next step; unknown RAM claims no "from" | Verdicts at 8/16/32/null GB for both advice branches |
| M44 | formatDriverDate() in updates.js and repair.js: CIM datetime → YYYY-MM-DD; ISO passes through; unparseable → 'unknown' (updates) / null (repair) | CIM, ISO, null, garbage and month-13 inputs all format correctly |
| M45 | updates controlledFolderAccess returns available:false when the parsed value is NaN | Structural check only. Live Defender read still needs Brody's PC |
| M46 | privacy dead keyMatch regex removed; parse extracted to exported parseConsentOutput — app = first path segment under the capability key, one entry per app, first Value wins | Fake reg output: global Allow read; Skype Deny listed once despite two Value lines; nested subkey filed as SomeApp |
| M47 | miccam dead filetimeToDate deleted (usage.js and recovery.js keep their used copies) | No references remain; node --check clean |
| M48 | family plainStatus checks score == null instead of !score | Score 0 → "Score 0/100"; 85 → "Score 85/100"; null → "Not connected — no status yet" |
| M49 | photos groupNearDuplicates extracted + exported — exact hashes union at once, distinct hashes bucketed by 6 blocks (11/11/11/11/10/10 bits; distance ≤5 shares a whole block); walkImages returns { files, truncated }; findDuplicates returns capped; renderer shows the cap note | Distance-5 groups, distance-6 doesn't; 5-bits-across-5-blocks groups via the shared 6th block, 6-bits-across-6-blocks doesn't; walk caps at 5 of 30 and says truncated (including the flat-directory case), doesn't claim truncation under the cap |
| M50 | wifi formatSignalLevel: negative → "N dBm", else "N%", null → 'unknown'; renderer LAN line uses new fmtSignal helper | -67 → "-67 dBm"; 82 → "82%"; 0 → "0%"; null → "unknown" |
| M51 | widget snapshot runs telemetry/memory/battery/network concurrently via Promise.all + withTimeout(…, 5000); reads the real folderGuard key | Stubbed telemetry: all four sources land; folderGuard true/false both read; a hung getSystem() times out in ~5 s with the other three values intact |
| M52 | winget parseUpgradeTable slices columns by the header's own offsets; missing header (e.g. non-English) is an honest failure; unparseable rows reported; upgrade() validates the id against WINGET_ID_RE; renderer shows a note when rows were skipped | Padded table with a double-spaced name parses with the right id; non-English header → honest failure; all-bad rows → failure; header missing a column → honest failure naming the missing column |
| M53 | usage prefetch reads only the first 0x88 bytes via open/readSync; modified-date fallback gone (empty run-time slot → lastRun null) | Structural check only. Live Prefetch read still needs Brody's PC |
| M54 | ports uses ss -tulnp on Linux + UDP parsing (UNCONN); Windows UDP lines parsed; dedup key includes protocol; renderer shows the protocol | Live on this VM: a real TCP server and a real UDP socket bound on 127.0.0.1 both appear with the right protocol and owning process |
| M55 | recall deleteStore detail says deleting the store does not switch Recall off and new snapshots can reappear unless Recall is also switched off | Structural check only (button label "Switch Recall off" verified in app.js). Live Recall store still needs Brody's PC |
| M56 | store impactByPeriod renamed actionCountsByPeriod; main.js impact:get returns actionsByPeriod; app.js loadImpact reads it; comment records the 5,000-event cap caveat | Week 1 / month 2 / year 3 / lifetime 9 on a duck-typed store; no byPeriod/impactByPeriod references left in src |
| M57 | usb setStorageBlocked reads the value back via storageBlocked() and reports a mismatch ("did not stick") or unreadable read-back as failure | Structural check only. Live registry write still needs Brody's PC |
| M58 | contextmenu list() runs one recursive reg query per scope instead of N+1; parse extracted to exported parseContextMenuQuery | Fake /s output: 3 handlers, CLSIDs from the same output, Windows-own flagged, no-default handler listed, scope key itself not listed; isInScope accepts both HKCR and HKEY_CLASSES_ROOT forms, still refuses keys outside the scopes |
| M59 | app.js coach action button uses data-action='${esc(JSON.stringify(r.action))}' (same escaping as the other coach button) | Structural check; esc() escapes a single quote |
| M60 | app.js battery capacity uses new fmtMwh (raw mWh with thousand separators); the fmtBytes(×1,000,000) + ' mWh' line is gone | fmtMwh(41900) → "41,900 mWh" |
| M62 | app.js renderer subscribes to onFilescanProgress (→ #filescan-results) and onLanProgress (→ #lan-results) beside onEngineProgress | Structural check; preload still exposes both subscriptions |
| M63 | app.js power-mode confirm has an else branch (toast 'Power mode did not change'); the 60 s temp-restore loop sends restored:!!(row && row.path) with cc:temp-restored, and the renderer toast says honestly when the restore didn't happen | Structural checks on main.js and app.js |
| M64 | styles.css @media (max-width: 850px) collapses .grid.c2/.c3/.c4/.dash-top to 1fr; .row-flex gains flex-wrap: wrap; .grow gains min-width: 0; index.html:126 inline grid replaced by class grid dash-top | Structural checks; no inline 1.15fr grid left |
| M65 | main.js coach:action restart-pc returns { ok: false, error: 'Restarting from BamBoost is a Windows feature…' } off Windows; Time Machine event only recorded on Windows | Structural checks. Live shutdown path still needs Brody's PC |

## Re-review notes (fresh-eyes pass after the fixes)

- **M49 grouping is transitive, and the first test was wrong, not the code.** My first check expected 63n (distance 6 from 0n) to stay out of the group — but 63n is distance 1 from 31n, so union-find correctly pulls it in (the old pairwise code would have done the same). The check now uses 4032n (bits 6–11), which is 6+ away from every other hash in the set.
- **M49 singletons don't appear in the output.** `groupNearDuplicates` returns only groups of length > 1, so a hash grouped with nothing is simply absent — the first "its own group" checks were wrong on that point too, and now assert absence.
- **M49 truncation flag (fixed in-round).** The first version of the fix only checked `stack.length > 0`, which lied when the cap was hit mid-directory with an empty stack (25 files never visited, `truncated: false` — confirmed live on a flat 30-file directory). It now also tracks a `hitCapWithWorkLeft` flag set when the loop breaks at the cap. Same-function, trivial and safe — fixed in the round, not a new N-entry; the flat-directory case is now a check in the script.
- **M52 reason wording (fixed in-round).** A header found but with a missing column first reported "the header was not found". It now says which case it is. Same-function, trivial — fixed in the round, not a new N-entry; the missing-column case is now a check in the script.
- **M58 root-key normalisation (fixed in-round — a real latent bug, not just the N+1 slowness).** `reg query` prints root keys in full (`HKEY_CLASSES_ROOT`) even when queried as `HKCR`, so the old scope-key skip (`t === scope.key`) never matched: the scope container itself was listed as a handler named "ContextMenuHandlers", and `isInScope()` refused every key `list()` returned, so `disable()` could never run on a listed key. New `expandRootKey()` normalises both forms for the skip and the scope check (correct in both cases — if reg ever echoes the short form, both sides still expand to the same string). Fixed because it is the same function's correctness, trivial and safe — not a new N-entry; both forms are now checks in the script.
- **M58 parse note:** a handler key with no Default value still lists (empty CLSID) rather than being dropped — the old code did the same via `reg query <key>` returning no Default; kept, since dropping a real handler silently would be worse.
- **M44 note:** day validation is 1–31 without month-specific checks (Feb 31 would pass). WMI produces real dates, so this can't occur in practice; not recorded as a finding.
- **M51 note:** `withTimeout` handles rejected promises; the four sources are async functions, so they return rejections rather than throwing synchronously at the call site. A hung source's underlying promise keeps running after the 5 s race resolves — it is a timeout, not a cancel; acceptable.
- **M54 note:** on Linux, an `ss` line with no `users:` section (e.g. another user's process) falls back to port + pid null rather than being dropped — honest, and the renderer already shows "unknown owner" for pid null.
- **M56 note:** the 5,000-event cap caveat is recorded in the store.js comment — on a very active install the oldest events fall off, so old periods can undercount. The counts are "recorded actions", never a complete history.
- **M63 note:** `measureSettingsDelta` is still called for a temp-restore even when `restored` is false — it measures the RAM delta of the (non-)restore, which is the honest measurement of what happened.
- **Comment-word checks:** three of the first-run failures were checks tripping on the literal identifiers inside my own new comments (`keyMatch`, `ransomwareGuard`, `impactByPeriod`). The comments were reworded to avoid the identifiers; the checks now assert the live code is gone, not that the word never appears.

## New findings from this re-review

**None.** The three issues the re-review caught (M49 truncation flag, M52 reason wording, M58 root-key normalisation) were all in the just-written code, all trivial and safe, and all fixed in the round with checks added — so no new N-entries were added to the draft. The draft's N-list is unchanged (N2, N3, N7/N13, N12, N14–N17, N19–N22, N25, N26, N28–N32).

## Files changed (local source only — no push, no release, no zip)

- `src/main.js`, `src/renderer/app.js`, `src/renderer/index.html`, `src/renderer/styles.css`
- `src/lib/tabs.js`, `energy.js`, `ram.js`, `updates.js`, `repair.js`, `privacy.js`, `miccam.js`, `family.js`, `photos.js`, `wifi.js`, `widget.js`, `winget.js`, `usage.js`, `ports.js`, `recall.js`, `store.js`, `usb.js`, `contextmenu.js`
- `scripts/verify-minor-41-65.mjs` (new — the 152-check verification, re-runnable)
- `MINOR-TIER-LIST-DRAFT-2026-11-25.md` (M41–M65 marked fixed with notes; header counts updated)

## Still open (not in this batch)

- Minor items M66–M72 (7 items) — untouched, awaiting round 3.
- N-entries: N2, N3, N7/N13 (cp-nesting half), N12, N14–N17, N19–N22, N25, N26, N28–N32 (19 entries).
- PC-only live confirmations (need Brody's PC, verified structurally here): M41 taskkill/tasklist wait; M42 powercfg battery report; M45 Defender CFA read; M53 Prefetch read; M55 Recall store delete; M57 USB registry write-back; M65 shutdown path.
