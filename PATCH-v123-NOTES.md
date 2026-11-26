# BamBoost v1.2.3 — patch notes

## What happened (the problem)

After installing v1.2.2, BamBoost showed no window and no tray icon — only a
process in Task Manager. Brody's screenshots proved two things:

1. The install **did** happen — `%LOCALAPPDATA%\Programs\bamboost` exists
   with `BamBoost.exe` + `Uninstall BamBoost.exe`.
2. The **running** process is the **old portable copy**
   (`Downloads\bamboost-app\dist\win-unpacked\BamBoost.exe`), not the
   installed one.

Worse, v1.2.2 itself can start invisibly: if anything goes wrong before
the window opens, the app just sits there with no window, no tray icon
and no error at all. There was no record anywhere of what happened during
startup, so the cause could only be guessed at.

## What v1.2.3 fixes (plain words)

1. **The window can never be silently skipped.** Every startup step
   (load saved data → set up the updater → open the window) is now
   guarded on its own. If one step fails, the app logs it and carries on
   to the next step instead of dying quietly. The window is always
   attempted, and tried a second time if the first attempt fails.
2. **A startup log.** Every startup step writes one timestamped line to
   `%APPDATA%\bamboost\startup.log` (process start, data loaded, updater
   ready, window created, tray ready — plus any failure). It keeps the
   last ~300 lines so it never grows forever. If the app ever misbehaves
   again, that file says exactly where it got stuck — send it to Astro.
3. **One BamBoost at a time.** A single-instance lock: if BamBoost is
   already running (portable or installed — they share the same data
   folder), a second launch quits at once and the running copy shows its
   window instead. No more ghost processes from two copies.
4. **If the tray fails, the window opens instead.** If the tray icon
   cannot be created (or no usable icon file is found — now logged LOUDLY
   instead of silently), the main window opens so there is always a way
   in. Closing the window with no tray now really quits the app instead
   of hiding it into nothing.
5. **If saved data cannot be loaded**, the app still opens and tells you
   in plain words (a pop-up) instead of silently starting fresh.
6. **Any uncaught error** anywhere in the app is written to the startup
   log and the window is shown again — the app can never again sit
   invisible with no error and no way in.

Also in this build: everything from the Critical (14/14) and Important
(63/63) fix runs is already in the source, and the version is now 1.2.3.

## What is NOT in this patch

- **Minor tier (87 items)** — the list is with Brody, nothing fixed until
  he says go.
- **N9** (KeyValues editor for CS2/Apex settings) and **N10** (Elden Ring
  and Minecraft values) — both still await his decisions.

## Install steps (Brody — do these in order)

1. **End task the running BamBoost FIRST.** Task Manager → Processes →
   right-click BamBoost → End task. (This matters: the old copy is still
   running, and the installer cannot replace it while it runs.)
2. Unzip this file **over** the old `bamboost-app` folder (same as before).
3. In PowerShell (admin, as before), one command at a time:
   - `npm.cmd run dist`
4. Run `dist\BamBoost-Setup-1.2.3.exe` once.
5. BamBoost should open its window. If it does not, look for the tray
   icon — and if there is still nothing, send Astro the file
   `%APPDATA%\bamboost\startup.log` (it will say exactly where startup
   stopped).

Your account and settings carry over untouched (same `%APPDATA%\bamboost`
folder as the portable and the installed copy).

## Tests (all green, headless, on this machine)

- test-auth: **55/55**
- test-updater: **23/23**
- test-tray: **11/11**
- verify-v123 (real app, 3 scenarios): **22/22**
- **Total: 111/111**

The startup log was also read back from the real app's test runs: every
step logged (process → ready → store → updater → window created
(visible=true) → tray ready). The loud tray-icon warning was proven too
(missing icon folder → LOUD log line, empty image, no crash).

## Files changed

- `src/main.js` — single-instance lock, uncaught-error net, per-step
  startup guards, window-always-attempted (with retry + error dialog),
  tray-failure → show window, close-with-no-tray really quits, startup
  logging at each step.
- `src/lib/startup-log.js` — NEW. The startup log (capped ~300 lines).
- `src/lib/tray-menu.js` — a missing/unusable tray icon is now logged
  LOUDLY instead of silently returning an empty image.
- `package.json` — version 1.2.2 → 1.2.3.
- `scripts/verify-v123.mjs` — NEW (replaces verify-v122.mjs; same 22
  checks, bumped: current version 1.2.3, feed newer version 1.2.4).
- `scripts/verify-v122.mjs` — removed (superseded).
- `scripts/test-tray.js`, `scripts/test-updater.js`, `README.md` —
  version references updated to v1.2.3 / verify-v123.

## Still unknown (needs Brody's PC)

- The exact trigger that made v1.2.2 start invisibly on his PC. The
  patch fixes the whole failure class (window always attempted + logged),
  so if it happens again the startup log will name the step.
- Why the running process was the portable copy while the installed copy
  sat unused. The NSIS installer DOES check for a running BamBoost.exe
  (by name — the portable counts) and tries to close it, escalating from
  a polite close to a force-kill. Note: BamBoost's close-to-tray feature
  ignores a polite close (it hides instead of quitting), so the
  installer's first attempt can never work — it has to force-kill. The
  installer also DOES launch the installed app after installing
  (RUN_AFTER_FINISH is on for this build). The installed copy's
  `locales`/`resources` folders are dated 10:26 AM, which suggests the
  installer ran again around then — worth asking Brody if he re-ran the
  setup. Either way, v1.2.3's single-instance lock stops two copies
  from running side by side.
- Live proof on his PC is still needed: window opens, tray icon appears,
  right-click shows the menu (Open / Run ThreatDNA Scan / Quit).
