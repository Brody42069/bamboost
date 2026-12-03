'use strict';
/**
 * tray-menu.js — the BamBoost system-tray icon + context menu.
 *
 * Extracted from main.js so the tray can be unit-tested on its own.
 *
 * Background (v1.2.2): on Brody's PC the tray icon appears when the window
 * is closed to the tray, but right-clicking it NEVER showed a context menu
 * — no Open, no Quit — so the only way out was Task Manager. The inline
 * menu in main.js looked correct, so the build is now defensive in three
 * ways:
 *   1. The menu is built by buildTrayMenu() here, and main.js keeps a
 *      module-level reference to it (so nothing can drop it).
 *   2. main.js attaches it with tray.setContextMenu(menu) — the standard
 *      path, which on Windows shows the menu natively on right-click.
 *   3. main.js ALSO listens for the tray 'right-click' event and calls
 *      tray.popUpContextMenu(menu). Per Electron's own Windows source
 *      (shell/browser/ui/win/notify_icon.cc, HandleClickEvent), when a
 *      context menu is set the native code shows it and the 'right-click'
 *      event is NOT emitted — so the fallback can never double-show on
 *      Windows. It only fires when no menu is attached, which is exactly
 *      the broken state we are guarding against (and on platforms where
 *      the native show does not happen).
 *   4. The icon is loaded from bytes (loadTrayIcon), never from a bare
 *      path: createFromPath can silently fail on a packaged (asar) path,
 *      and a half-initialised tray is worse than no tray. Every step has
 *      a fallback, so the tray is never left without an icon.
 *
 * Menu items: Open BamBoost, Run ThreatDNA Scan, separator, Quit BamBoost.
 * Quit must fully exit the app (the main process sets isQuitting, then
 * app.quit()).
 */
const fs = require('fs');
const path = require('path');
const { Menu, nativeImage } = require('electron');
const startupLog = require('./startup-log');

function loadTrayIcon(assetsDir, platform) {
  // On Windows prefer the .ico (Electron's own recommendation for tray
  // icons); everywhere else use the 32px PNG. Never throws: returns an
  // empty image if nothing loads, so createTray() always has an icon.
  const candidates = platform === 'win32'
    ? ['icon.ico', 'icon-32.png']
    : ['icon-32.png'];
  for (const name of candidates) {
    try {
      const img = nativeImage.createFromBuffer(fs.readFileSync(path.join(assetsDir, name)));
      if (img && !img.isEmpty()) return img;
    } catch (e) { /* try the next candidate */ }
  }
  try {
    const img = nativeImage.createFromPath(path.join(assetsDir, 'icon-32.png'));
    if (img && !img.isEmpty()) return img;
  } catch (e) { /* fall through to the empty image */ }
  // v1.2.3: LOUD — every candidate failed, so the caller gets an empty
  // image, which makes an invisible tray icon nobody can see or click.
  // Logged to startup.log (not swallowed) so a missing tray on a real
  // PC can be diagnosed instead of guessed at. main.js treats an empty
  // icon as a tray failure and shows the window instead.
  try { startupLog.log('tray', 'LOUD: no usable tray icon in ' + assetsDir + ' (tried ' + candidates.join(', ') + ') — tray icon will be EMPTY/invisible'); } catch (e) { /* logging never throws */ }
  return nativeImage.createEmpty();
}

function buildTrayMenu(actions) {
  const { onOpen, onScan, onQuit, miccamLabel } = actions || {};
  const items = [
    { label: 'Open BamBoost', click: () => { if (onOpen) onOpen(); } },
    {
      label: 'Run ThreatDNA Scan',
      click: () => { if (onScan) onScan(); },
    },
  ];
  // Ideas build (F1): live mic/cam indicator — a disabled label line
  // ("Mic in use: Zoom" / "Mic & camera idle"), refreshed by main.js
  // from the 60 s checker only when it changes. It is a label, not a
  // button: clicking it opens BamBoost, where the Privacy page has
  // the block buttons.
  if (typeof miccamLabel === 'string' && miccamLabel) {
    items.push({ type: 'separator' });
    items.push({ label: miccamLabel, enabled: false });
  }
  items.push({ type: 'separator' });
  items.push({ label: 'Quit BamBoost', click: () => { if (onQuit) onQuit(); } });
  return Menu.buildFromTemplate(items);
}

module.exports = { buildTrayMenu, loadTrayIcon };
