# BamBoost — Critical-tier re-review (2026-11-25)

**Scope:** Re-review of the 14 Critical fixes (C1–C14) from `BUG-REVIEW-2026-11-25.md`, after the Critical-tier fix run.
**Reviewer:** Astro (subagent, read-only — no app code was edited).
**Method:** For each Critical, the fixed code was read independently and the original bug scenario was re-proved with a fresh node check written for this re-review (in `/tmp/rereview/`, not the fix run's scripts). The "Verified" notes in the review file were **not** taken on trust.
**Date:** 2026-11-25 ~05:20 MST.

## Verdict summary

**14 of 14 Criticals confirmed fixed.** None not fixed, none partially fixed.

| # | Finding | Verdict |
|---|---------|---------|
| C1 | uBlock Origin + AdBlock flagged malicious | ✅ Confirmed fixed |
| C2 | Secrets/tokens/password hashes in plaintext JSON | ✅ Confirmed fixed |
| C3 | Shredder follows symlinks, no path validation, `passes=0` lies | ✅ Confirmed fixed |
| C4 | Banking "End" kills ALL Edge windows, may not kill Chrome | ✅ Confirmed fixed |
| C5 | `programs.list()` doesn't exist (fan vendor detection dead) | ✅ Confirmed fixed |
| C6 | `threatdigest.digest()` calls nonexistent `store.get()` | ✅ Confirmed fixed |
| C7 | `canary.arm()` doesn't exist | ✅ Confirmed fixed |
| C8 | tamper.js never checks the on-disk file or its own baseline hash | ✅ Confirmed fixed |
| C9 | Weekly digest calls nonexistent `threatdigest.get()` | ✅ Confirmed fixed |
| C10 | suspendOne/resumeOne return boolean, callers check `.ok` | ✅ Confirmed fixed |
| C11 | Autopilot digest/cleanup read nonexistent fields | ✅ Confirmed fixed |
| C12 | ram.js says "starved for RAM" with zero hard-fault data | ✅ Confirmed fixed |
| C13 | modelintake.js loads whole multi-GB model files into RAM | ✅ Confirmed fixed |
| C14 | AI Mode sleeps the Fooocus tab it promises to keep awake | ✅ Confirmed fixed |

**New findings from this re-review:** 3 (1 Important, 2 Minor) — see "New findings" below. None of them reopens a Critical.
**Independent checks run for this re-review:** 90/90 passed (check-core 60/60, check-c2a 3/3, check-c2b 8/8, check-c13c14 19/19).
**Existing test suites:** 111/111 passed (test-auth 55/55, test-updater 23/23, test-tray 11/11, verify-v122 22/22).

---

## Per-critical evidence

### C1 — uBlock Origin + AdBlock flagged malicious — ✅ Confirmed fixed
- `src/lib/programs.js` now has a `list` alias and sets `name = DisplayName`; the known-bad check no longer matches the two extensions by name.
- Fresh check (`check-core.js`): the flagged-extension scenario now returns clean; no `isKnownBad` false positive on either extension.
- No remaining code path flags them.

### C2 — Secrets in plaintext JSON — ✅ Confirmed fixed
- New `src/lib/secrets.js` (88 lines): DPAPI via Electron `safeStorage`, stored as `dpapi:` + base64. Legacy plaintext passes through and migrates to encrypted on the next save. A value that cannot be decrypted is kept as ciphertext in memory (fail closed, never destroyed).
- `src/lib/store.js` encrypts into a copy on save, decrypts on load, atomic temp+rename, and exposes a `secretsProtected` flag (`store.js:233`).
- Fresh checks: plain node (no DPAPI) — 3/3: `secretsProtected` false, old plaintext format kept honestly, legacy round-trip intact. Fake-safeStorage stand-in (AES-GCM via `Module._load` hook) — 8/8: `secretsProtected` true, zero plaintext secrets on disk, all 7 secrets stored as `dpapi:` markers, full round-trip on reload, legacy plaintext file loads then migrates to encrypted on save, undecryptable value kept as ciphertext and survives a save untouched.
- `protectDataDir` grants the current user then strips inheritance only on success; errors are swallowed (best-effort, never crashes).
- **Windows-only caveat:** real DPAPI end-to-end was proven with a stand-in cipher only; the live Windows round-trip is still to be confirmed on Brody's PC.

### C3 — Shredder follows symlinks / no validation / `passes=0` lies — ✅ Confirmed fixed
- `src/lib/shredder.js`: `lstatSync` (symlinks refused), directories refused, Windows system folders, drive roots and BamBoost's own data folder refused. Quarantine-vault carve-out (vault files are shredded by the vault's own path, not blocked). `validPasses()` clamps passes to 1–7, so `passes=0` can no longer claim a shred happened.
- Fresh check: symlink, directory, drive-root, own-data-folder and `passes=0` cases all refused/corrected as expected; the log is written by `shred()`, not `shredFile()`.

### C4 — Banking "End" kills ALL Edge windows — ✅ Confirmed fixed
- `src/lib/banking.js`: `profileKillCommand` builds a CIM (`Get-CimInstance Win32_Process`) kill scoped to the exact profile directory, with `''` + wildcard escaping. Profile existence is verified before any success claim; `child.once('error')` handles spawn failure; no async Promise executor.
- Fresh check: command construction, escaping and the verification gate all behave as designed; `taskkill` remains in `main.js` only with `/PID` (targeted kills, unrelated to C4).
- **Windows-only caveat:** the live CIM kill and the spawn-error path were not exercised on a real Windows Edge/Chrome.

### C5 — `programs.list()` doesn't exist — ✅ Confirmed fixed
- `src/lib/programs.js` now exports `list` (alias), and fan-vendor detection works through it. Fresh check passes; the `main.js:1677` handler no longer throws.

### C6 — `threatdigest.digest()` calls nonexistent `store.get()` — ✅ Confirmed fixed
- `src/lib/threatdigest.js` reads `store.data` directly and has a vault-count fallback. No `store.get(` remains in code. Fresh check passes.

### C7 — `canary.arm()` doesn't exist — ✅ Confirmed fixed
- `src/lib/canary.js` now has async `arm()` and sync `disarm()`; `main.js` calls `arm().catch(...)` / plain `disarm()`. Fresh check passes (planted = array of 3 paths).

### C8 — tamper.js never checks the on-disk file — ✅ Confirmed fixed
- `src/lib/tamper.js`: reads the on-disk file, key-order-insensitive deep compare, verifies its own `baselineHash`, refuses corrupt/edited backups and changes nothing. Engine DB is deliberately not compared.
- **Regression hunt (the main risk for this fix):** every settings/`ccPowerMode` mutation path was audited — all 14 `writeBackup` call sites in `main.js` cover the real mutation paths, synchronously in the same handler: profile apply/clear (629/654), temp-toggle expiry (1120), agent-guard mode (2400), widget close (2532), `cc:set-toggle` (2765), `cc:temp-toggle` (2782), `cc:set-mode` (2799), revert-change (2862), import (2915), reset-section (2932), `settings:set` via `store.updateSettings` (3202, `store.js:328`), plus the launch gate (1086) and the `tamperProtect` toggle itself (587). The one wholesale replace (`main.js:3408`, `data:clear`) reassigns the *same* settings object back, so no refresh is needed. No mutation path can be reverted by the 30-second check.
- Fresh check passes. **Honest limit (unchanged from the fix note):** the baseline hash lives in the same data file it protects — a tamperer who can rewrite the file can also rewrite the hash. That is inherent to a local-only design, not a failed fix.

### C9 — Weekly digest calls nonexistent `threatdigest.get()` — ✅ Confirmed fixed
- `main.js` sched-digest now calls `threatdigest.digest(store, quarantineVaultCount())`; `quarantineVaultCount()` exists at `main.js:2254`. No `threatdigest.get()` anywhere in code.
- **Caveat:** the Monday 08:00 run itself was not observed — the code path is proven, the schedule is not.

### C10 — suspendOne/resumeOne return boolean, callers check `.ok` — ✅ Confirmed fixed
- `src/lib/gaming.js` suspend/resume return objects (`{ok, ...}`); `startBoost`/`stopBoost` check `.ok`. `execFileP` (`gaming.js:27-33`) resolves `err` on non-zero exit, so a failed suspend correctly reports `ok:false`. `sleepmode.js` handles both shapes (`res === true || res.ok`); `tabs.sleepRenderer`/`wakeRenderer` pass the object shape through. The `return !err` lines in `lowerPriority`/`restorePriority` are intentional booleans and their callers treat them so.
- **Windows-only caveat:** the NtSuspendProcess PowerShell path was not run on real Windows.

### C11 — Autopilot digest/cleanup read nonexistent fields — ✅ Confirmed fixed
- `src/lib/autopilot.js` now uses `freePctOf`, `disks.filesystems` and `computeScore`. Fresh check passes (the one regex hit was a doc comment, not code).

### C12 — ram.js "starved for RAM" with zero hard-fault data — ✅ Confirmed fixed
- `src/lib/ram.js`: `avg == null` now reports "not ready" instead of a verdict. Fresh check passes.

### C13 — modelintake loads whole multi-GB files into RAM — ✅ Confirmed fixed
- `src/lib/modelintake.js` now uses bounded readers (`readFully` / `readHead` / `readSafetensorsHead` / `extractPickleFromZipFile`), 100 MB header cap, 64 MB compressed / 32 MB inflated caps. No `readFileSync(filePath)` remains.
- Fresh checks (19/19 with the C14 checks): sparse 6.5 GB safetensors scans `formatOk: true` with bounded RSS; sparse 1 GB GGUF `formatOk: true`; 200 MB header refused as invalid; deflated `.pt` with `os.system` pickle flagged dangerous; clean `stored.pt` has no dangerous calls.
- Side effect (good): this fix also resolves **I28** — see spot-check below.

### C14 — AI Mode sleeps the Fooocus tab — ✅ Confirmed fixed
- `src/lib/governor.js:44` `aiUiPids()` now matches the *foreign* (browser-side) address on both platforms, so it returns the browser client PID, not the Fooocus server PID.
- Fresh live check: fake Fooocus server on 127.0.0.1:7865 + a real client process — `aiUiPids()` returned exactly the client PID. The Windows `netstat` pattern (extracted from source) matches the browser line, captures the right PID, and excludes server/LISTEN/other-port lines; the old pattern was confirmed buggy (matched the server, missed the browser). The `ss` pattern behaves the same on Linux.
- **Windows-only caveat:** live `netstat -ano` parsing on a real Windows machine was not run headlessly.

---

## New findings (introduced by the fixes, or left open by them)

### N1 — IMPORTANT — `src/main.js:3389-3396` — Data export still ships both API keys in plaintext
- The `data:export` handler copies `store.data` (in-memory **plaintext**) and deletes only `account.passwordHash/salt/recoveryKeyHash/recoverySalt`, then nulls `session`. It does **not** delete `breachMail.apiKey` (MalwareBazaar) or `cloudRep.apiKey` (VirusTotal). So an export file contains both API keys in plaintext, even though C2 now encrypts them at rest.
- The export is user-initiated (user picks the file), so this is not silent exfiltration — but the user gets no warning, and the keys are real credentials.
- **Fix:** delete `copy.breachMail.apiKey` and `copy.cloudRep.apiKey` in the export copy, same as the account fields.

### N2 — Minor — `src/lib/secrets.js:55` — `encryptSecret` fails open to plaintext
- The `catch` in `encryptSecret` returns the plaintext value if `encryptString` throws after `safeStorage` reported available (e.g. a locked keychain). The secret would then be written to disk in plaintext silently, with `secretsProtected` still reading true.
- **Fix:** on encrypt failure, fail the save with a visible error, or store an undecryptable marker and flag it — never silently write plaintext.

### N3 — Minor — `src/lib/banking.js:95` — `end()` SIGKILLs a possibly-stale PID with no liveness check
- `process.kill(banking.pid, 'SIGKILL')` runs without checking the PID is still the banking browser. If the PID was reused by an unrelated process, the wrong process is killed. Likelihood is low (short-lived session), but a `process.kill(pid, 0)` liveness check before the kill would close it.

---

## Spot-check: remaining 135 findings (Important + Minor)

Sampled 10 across the file and checked each against current code — **9 still accurately described, 1 fixed incidentally**:

| Item | Still accurate? |
|---|---|
| I1 `engine.js:90-93` — `parsePE` unchecked reads | ✅ Yes — reads still unchecked |
| I5 `watcher.js:200,215` — quarantine is a plain rename, restore can clobber | ✅ Yes |
| I20 `score.js` / `main.js:1228,2093` — null score coerced to 0, mood "Protected" | ✅ Yes |
| I27 `modelintake.js:210-216` — NEWOBJ pops operands in the wrong order | ✅ Yes |
| **I28 `modelintake.js` — safetensors headers over 1 MB falsely flagged** | **❌ No — fixed incidentally by the C13 fix.** `readSafetensorsHead` (`modelintake.js:425-434`) reads the 8-byte length first, then exactly `8 + headerLen` (up to 100 MB), and `scanModel` (`:653-654`) now uses it. The 1 MB cap is gone. **Recommend updating I28's status in the review file.** |
| I37 `energy.js:55` — `b.maxcapacity` typo (should be `maxCapacity`) | ✅ Yes |
| I48 `updates.js:69` — single-update object has no `.slice` | ✅ Yes |
| I61 `main.js` `games:boost` — calls `gaming.startBoost(store)` with the wrong signature | ✅ Yes |
| M5 `threatdigest.js:54,66` — incident count is `slice(-20).length` | ✅ Yes |
| M9 `canary.js:63-73` — `plant()` counts a merely-existing file as planted | ✅ Yes |

No sampled Important/Minor description was found to be wrong in a way that hides a new problem. I28 is the only status change, and it is a fix, not a regression.

Note: I5's fix is a Brody decision (quarantine format / restore UX) and was **not** part of this Critical run — the vault-isolation work from Brody's C2 decision (`.QUARANTINE` extension, encrypted/isolated vault) is still pending as Important-tier work.

---

## Test suites (run once for this re-review)

| Suite | Result |
|---|---|
| `node scripts/test-auth.js` | **55 passed, 0 failed** |
| `node scripts/test-updater.js` | **23/23 checks passed** |
| `npm run test-tray` (xvfb-run + Electron) | **11/11 checks passed** |
| `xvfb-run -a node scripts/verify-v122.mjs` | **22/22 checks passed** |
| **Total** | **111/111** |

Two invocation notes (harness expectations, not bugs):
- `test-tray.js` must run under Electron — plain `node` fails at `require('electron')` (`app.whenReady` undefined). Use `npm run test-tray`.
- `verify-v122.mjs` launches the real app and needs a display — without `xvfb-run` it fails with "app did not expose a CDP page target". Under `xvfb-run -a` it passes 22/22.

---

## What could NOT be verified headlessly (honest limits)

- **C2:** real DPAPI round-trip on Windows (proven with a stand-in cipher only).
- **C4:** live CIM kill of Edge/Chrome + the spawn-error path on Windows.
- **C8:** baseline hash lives in the same file it protects (inherent local-only limit, documented in the fix).
- **C9:** the Monday 08:00 scheduled digest run itself (code path proven, schedule not observed).
- **C10:** NtSuspendProcess via PowerShell on real Windows.
- **C14:** live `netstat -ano` parsing on real Windows (regex verified against real-shaped output).
- Tray native right-click render still needs Brody's PC check (unchanged from v1.2.2).
