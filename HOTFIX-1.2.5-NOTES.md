# BamBoost 1.2.5 hotfix — "nothing loads" (2026-11-27)

## What Brody saw (video `test.mp4`, 58 s, after installing 1.2.4)

The app opens and pages render, but live system data never loads:

- Toast on the Security page: **"Something went wrong — loadHardware is not defined"**
- Sidebar footer stuck on **"This PC: Detecting system…"** on every page
- Network page: Adapters card empty; "Scanning nearby networks…" and
  "Reading listening ports…" stuck forever
- Repair Centre: "Reading device state…" stuck
- Clicking in-page controls (buttons, toggles) seemingly did nothing —
  while sidebar navigation (pure renderer/DOM, no IPC) worked fine
- Meanwhile Task Manager showed BamBoost at 0–0.8% CPU with 1–2
  PowerShells at 0% — the app was stalled **idle**, not spinning.
  That points at promises that never resolve, not a busy loop.

## Root causes (two, both real)

### R1 — the persistent PowerShell shell can wedge, and nothing times out (the big one)

1.2.4 made every `systeminformation` query share ONE persistent
powershell.exe (`si.powerShellStart()`). That fixed the CPU storm —
but `si` has **no timeout anywhere**: a queued command that never
answers leaves its promise pending **forever**. Two ways that happens
on Brody's PC:

- a WMI/CIM query hangs (a known Windows failure mode, and this is a
  loaded 8 GB machine), or
- the shell dies with commands still queued — AVG kills powershell.exe
  on this PC, and si's `close` handler never resolves the queued
  commands (`_psCmds` entries just sit there).

Then the wedge spreads, because `telemetry.js` `cached()` pins the
in-flight promise: every later caller for that key shares the same
hung promise. One hung `si.osInfo()` → `system()` never resolves
(footer stuck), `overview()` never resolves (dashboard tick dead),
`network()` never resolves (adapters empty), `wifiConnections()` never
resolves (Wi-Fi scan stuck), `networkInterfaces()` never resolves
("Scan my network" stuck). In 1.2.3 the same hung query only killed
its own one-shot process; sharing one shell turned an isolated hang
into a global wedge.

**Was it in 1.2.3 too?** The wedge itself is new in 1.2.4 (the shared
shell is new). The *missing function* below is not — it was already
broken in 1.2.3.

### R2 — `loadHardware` was called but never defined (pre-existing, since 1.2.3)

`src/renderer/app.js` line 1515 calls `loadHardware()` when the
Security page opens, and no definition exists anywhere in `src/` —
verified against the 1.2.3 zip too (same call, no definition). Opening
Security threw `ReferenceError: loadHardware is not defined`, which
the global `unhandledrejection` handler (app.js:120) toasted as
"Something went wrong". It only fires when the Security page opens,
which is presumably why it went unnoticed in 1.2.3.

### What was NOT the cause

- The main process is **not** blocked: Time Machine entries rendered
  from the store (an IPC round-trip that works), and navigation works.
- The one-shot `execFile` loaders (Repair Centre, ports, shadow
  copies, hardware check) already have 30–60 s timeouts and resolve on
  their own — on the 58 s video they simply hadn't waited long enough
  (Repair Centre's first call allows 60 s; the Network page had only
  been open ~8 s). The Wi-Fi scan's `si.wifiConnections()` leg was
  the unbounded part, now fixed.
- "Plant canary files" needs no shell at all (filesystem + a native
  confirm dialog) — if it truly did nothing on click, that is a
  separate report to re-check on his PC; it is not explained by the
  shell wedge.

## What changed

### `src/lib/telemetry.js` (the fix core)

- NEW `timedSi(promise)`: races any si call against a **10 s timeout**.
  On timeout it recycles the persistent shell (release + start, so the
  hung command stays behind in the old shell) and **rejects** — a
  rejection on purpose, because every existing call site already
  handles a rejected si call, so no caller had to learn a new null
  case. Timeout is `BAM_SI_TIMEOUT_MS` env-overridable (tests only).
- NEW `recycleShellSoon()`: throttled shell recycle (max once per 5 s)
  so parallel timeouts can't spawn shells in a loop.
- All **23** si call sites in telemetry.js wrapped in `timedSi()`
  (excluded on purpose: sync `si.time()`, and the shell lifecycle
  `powerShellStart`/`powerShellRelease`).
- `getSystemFresh()`: if **all three** reads fail it now returns
  `null` instead of an all-null object — a failed read is not a
  measured fact, and `cached()` never caches null, so the next caller
  retries on the recycled shell immediately instead of reading
  "System info unavailable" for the 10-minute TTL.
- Exports `timedSi` and `_debug` (`siTimeouts`, `shellRecycles`).

### Every other si call site in `src/lib` (same one-line wrap)

`lan.js` (3), `wifi.js` (1), `aimode.js` (4), `governor.js` (4),
`standby.js` (3), `sleepmode.js` (2), `hibernate.js` (2), `ssd.js` (1),
`ram.js` (1), `vram.js` (1), `idle.js` (1), `fan.js` (1), `energy.js` (1),
`mempressure.js` (1) — **22 sites**, all wrapped in `timedSi()`.
Every one already had a `.catch()` or `try/catch`, so timeout-as-
rejection flows into existing handling. One extra guard:
`lan.sweep()`'s bare `await si.networkInterfaces()` gained
`.catch(() => [])`, so a timeout reads as "no interfaces" instead of
a rejected sweep.

### `src/renderer/app.js`

- NEW `loadHardware()`: runs the same hardware-trust check the
  "Check my hardware trust" button runs (`runHardware()`), guarded so
  a failure renders "Hardware check unavailable" instead of throwing.
- Footer `catch` now sets **"System info unavailable"** instead of
  leaving "Detecting system…" forever.
- `loadHealth()` / `loadAccount()` guard against a null `system()`
  result (`|| {}`), matching the new `getSystemFresh()` contract.

### `package.json`

- Version **1.2.4 → 1.2.5** (only functional version reference).

### `scripts/verify-124-hotfix.mjs` (new)

- Part 1 (static): `loadHardware` defined + delegates to
  `runHardware`; a **called-but-undefined audit** over all of app.js
  (recursive scanner that understands strings, nested templates,
  comments and regex literals — this is the check that would have
  caught `loadHardware` in 1.2.3); all 45 si call sites in `src/lib`
  wrapped in `timedSi`, none unwrapped; `timedSi`/`_debug` exported;
  footer fallback text; version 1.2.5.
- Part 2 (live): `systeminformation` mocked to **never settle** (the
  wedged-shell condition) — `getSystem()`, `getOverview()` and
  `getNetwork()` still settle within the timeout, the timeout counter
  fires, throughput reads unknown (not 0), and the next call after
  the mock recovers returns real data (cache doesn't pin the hang).
  `lan.sweep()` and `lan.wifiSecurity()` settle honestly too. Zero
  unhandled rejections.

### Not changed

The CPU-fix design is untouched: the persistent shells, the queue,
the 15 s `runPs` timeout, the TTL caches, the `guarded()` intervals.
`verify-perf-spawns.mjs` still passes (see below).

## Verification (run twice — same result both times)

- `node scripts/verify-124-hotfix.mjs` — **23 passed, 0 failed** (×2)
- `node scripts/test-auth.js` — **55/55** (×2)
- `node scripts/test-updater.js` — **23/23** (×2)
- `node scripts/test-telemetry.js` — **exit 0** (×2)
- `node scripts/verify-perf-spawns.mjs` — **ALL CHECKS PASSED** (×2,
  no CPU-fix regression)
- `node --check` clean on all 17 touched files

## Still needs Brody's PC to prove

- That the footer resolves to real system info, Network adapters /
  Wi-Fi / ports load, and Security opens without the toast — all on
  real Windows (this VM has no persistent PowerShell shell to wedge;
  the wedge was reproduced with a never-settling si mock, not a live
  Windows shell).
- Whether "Plant canary files" genuinely does nothing on click
  (no shell involved — separate if it reproduces).
- Which exact command wedged the shell (hung WMI query vs AVG-killed
  shell) — the fix handles both, but the underlying trigger is
  unproven. If it wedges again, `%APPDATA%\bamboost\startup.log`
  plus a note of what was open may narrow it down.

## Known follow-ups (recorded, NOT fixed in this round)

- **N35** — `getGraphicsFresh()` returns an empty `{controllers: [],
  displays: []}` on a failed read, cached for 10 min: a transient
  wedge shows "No graphics controller reported" for up to 10 min.
  Same shape as the system fix (return null on all-failed + guard
  `loadHealth`'s `gfx.controllers` use).
- **N36** — `getBatteryFresh()` returns a structured
  `{hasBattery: false, reason}` on a failed read, cached 30 s: a
  transient wedge briefly reports "no battery". Short TTL; cosmetic.
- **N37** — `getSystemFresh()` returning null is now handled by the
  footer, Health, Account and the widget snapshot; any future
  `system()` caller must null-guard too.
- The bulk `timedSi` wrap rewrote `si.xxx()` mentions inside three
  code comments (telemetry.js ×3, governor.js ×1); reverted by hand
  after the transform. Future bulk edits should skip comments.
