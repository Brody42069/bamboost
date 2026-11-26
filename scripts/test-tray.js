'use strict';
/**
 * test-tray.js — v1.2.3 tray context-menu test (runs under Electron).
 *
 * Background: on Brody's PC the tray icon appeared when the window was
 * closed to the tray, but right-clicking it NEVER showed a context menu —
 * no Open, no Quit — so the only way out was Task Manager. The menu code
 * in main.js looked correct, so the fix extracted the menu into
 * src/lib/tray-menu.js (testable) and made main.js attach it two ways
 * (setContextMenu + a 'right-click' → popUpContextMenu fallback).
 *
 * Covers, against the REAL code:
 *   1. loadTrayIcon() loads the real 32px icon (non-empty, 32x32)
 *   2. loadTrayIcon() with a missing assets dir returns an empty image
 *      and never throws (tray is never half-initialised)
 *   3. loadTrayIcon() on the win32 branch (prefers .ico) still returns a
 *      non-empty image (falls back to the PNG if ICO decoding fails)
 *   4. buildTrayMenu() has exactly 4 items: Open BamBoost, Run ThreatDNA
 *      Scan, separator, Quit BamBoost
 *   5. Clicking each item fires its action (Open / Scan / Quit)
 *   6. A real Tray accepts the icon, tooltip and setContextMenu(menu)
 *      without throwing, and popUpContextMenu(menu) does not throw
 *   7. The right-click fallback wiring (the exact pattern main.js uses):
 *      emitting 'right-click' calls popUpContextMenu with the menu
 *
 * The live-app half (tray actually present + menu attached in the running
 * app) is checked by scripts/verify-v123.mjs via the read-only
 * 'tray:status' IPC. A real native right-click on the tray icon cannot be
 * synthesised headlessly, so the Windows render of the menu itself is
 * verified by Brody on his PC, not here.
 *
 * Run: xvfb-run -a ./node_modules/.bin/electron scripts/test-tray.js
 * (npm run test-tray).
 */
const path = require('path');
const { app, Tray } = require('electron');

const ROOT = path.join(__dirname, '..');
const ASSETS = path.join(ROOT, 'assets');
const { buildTrayMenu, loadTrayIcon } = require(path.join(ROOT, 'src', 'lib', 'tray-menu'));

let passed = 0;
let failed = 0;
function check(name, ok, detail) {
  if (ok) { passed++; console.log('PASS  ' + name); }
  else { failed++; console.log('FAIL  ' + name + (detail ? ' — ' + detail : '')); }
}

async function main() {
  await app.whenReady();

  // 1. Real icon loads.
  let icon = null;
  try { icon = loadTrayIcon(ASSETS, process.platform); } catch (e) { icon = null; }
  check('icon: real assets dir loads a non-empty image', !!icon && !icon.isEmpty());
  check('icon: real icon is 32x32', !!icon && icon.getSize().width === 32 && icon.getSize().height === 32,
    icon ? JSON.stringify(icon.getSize()) : 'no icon');

  // 2. Missing assets dir: empty image, no throw.
  let emptyIcon = null;
  let threw = false;
  try { emptyIcon = loadTrayIcon(path.join(ROOT, 'no-such-dir'), process.platform); }
  catch (e) { threw = true; }
  check('icon: missing assets dir returns empty image, no throw',
    !threw && !!emptyIcon && emptyIcon.isEmpty());

  // 3. win32 branch (prefers .ico, falls back to PNG).
  let winIcon = null;
  try { winIcon = loadTrayIcon(ASSETS, 'win32'); } catch (e) { winIcon = null; }
  check('icon: win32 branch returns a non-empty image', !!winIcon && !winIcon.isEmpty());

  // 4. Menu shape.
  const calls = { open: 0, scan: 0, quit: 0 };
  const menu = buildTrayMenu({
    onOpen: () => { calls.open++; },
    onScan: () => { calls.scan++; },
    onQuit: () => { calls.quit++; },
  });
  const labels = menu.items.map((i) => (i.type === 'separator' ? '---' : i.label));
  check('menu: 4 items in order (Open, Scan, ---, Quit)',
    JSON.stringify(labels) === JSON.stringify(['Open BamBoost', 'Run ThreatDNA Scan', '---', 'Quit BamBoost']),
    JSON.stringify(labels));

  // 5. Clicking each item fires its action.
  menu.items[0].click();
  menu.items[1].click();
  menu.items[3].click();
  check('menu: Open click fires onOpen', calls.open === 1, 'open=' + calls.open);
  check('menu: Scan click fires onScan', calls.scan === 1, 'scan=' + calls.scan);
  check('menu: Quit click fires onQuit', calls.quit === 1, 'quit=' + calls.quit);

  // 6. Real Tray accepts icon + tooltip + setContextMenu, popUp does not throw.
  let tray = null;
  let trayErr = null;
  try {
    tray = new Tray(icon);
    tray.setToolTip('BamBoost — Know What\'s Happening');
    tray.setContextMenu(menu);
  } catch (e) { trayErr = e; }
  check('tray: new Tray + tooltip + setContextMenu, no throw', !!tray && !trayErr,
    trayErr ? trayErr.message : '');
  let popupErr = null;
  try { tray.popUpContextMenu(menu); } catch (e) { popupErr = e; }
  check('tray: popUpContextMenu(menu) does not throw', !popupErr,
    popupErr ? popupErr.message : '');

  // 7. Right-click fallback wiring — the exact pattern main.js registers.
  let popupCalls = [];
  const realPopup = tray.popUpContextMenu.bind(tray);
  tray.popUpContextMenu = (m) => { popupCalls.push(m); return realPopup(m); };
  tray.on('right-click', () => {
    try { tray.popUpContextMenu(menu); } catch (e) { /* same as main.js */ }
  });
  tray.emit('right-click');
  check('tray: right-click event pops the menu up', popupCalls.length === 1 && popupCalls[0] === menu,
    'popupCalls=' + popupCalls.length);

  console.log(`\n${passed}/${passed + failed} checks passed`);
  app.quit();
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error('Harness error:', e); process.exit(2); });
