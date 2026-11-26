'use strict';
/**
 * startup-log.js — v1.2.3 startup log.
 *
 * Brody's PC ran v1.2.2 with no window and no tray icon — only a Task
 * Manager process — and there was NO record anywhere of what happened
 * during startup, so the cause could only be guessed at. This module
 * is the record: every startup step appends one timestamped line to
 * <userData>/startup.log (on Brody's PC: %APPDATA%\bamboost\startup.log),
 * capped at roughly the last 300 lines so it never grows forever.
 *
 * Design rules:
 *   - Pure Node (fs/path only, never Electron) so plain-node tests and
 *     src/lib/tray-menu.js can use it too.
 *   - Logging must NEVER crash the app: every file operation is guarded.
 *   - Lines logged before init() (e.g. from tray-menu under tests) are
 *     buffered in memory and flushed once init() sets the file.
 *   - Each line is also console.log'd, so the existing headless
 *     harnesses keep seeing startup progress on stdout.
 */

const fs = require('fs');
const path = require('path');

const MAX_LINES = 300;

let logFile = null;
let buffer = [];

/** One timestamped line. */
function formatLine(step, detail) {
  const ts = new Date().toISOString();
  return '[' + ts + '] [' + step + '] ' + (detail == null ? '' : String(detail));
}

function appendToFile(text) {
  if (!logFile) return;
  try {
    let existing = '';
    try { existing = fs.readFileSync(logFile, 'utf8'); } catch (e) { /* no file yet */ }
    const lines = (existing ? existing.split('\n') : []).filter((l) => l.length > 0);
    lines.push(text);
    const kept = lines.slice(-MAX_LINES);
    fs.mkdirSync(path.dirname(logFile), { recursive: true });
    fs.writeFileSync(logFile, kept.join('\n') + '\n', 'utf8');
  } catch (e) { /* logging must never crash the app */ }
}

/** Append a timestamped line (and mirror it to the console). Never throws. */
function log(step, detail) {
  const text = formatLine(step, detail);
  try { console.log('[bamboost-startup] ' + text); } catch (e) { /* ignore */ }
  if (logFile) appendToFile(text);
  else buffer.push(text);
}

/**
 * Point the log at <userDataDir>/startup.log and flush anything that
 * was buffered before init. Returns true when the file is set.
 * Safe to call before the app is ready; safe to call twice.
 */
function init(userDataDir) {
  try {
    if (!userDataDir) return false;
    logFile = path.join(userDataDir, 'startup.log');
    const pending = buffer;
    buffer = [];
    for (const text of pending) appendToFile(text);
    return true;
  } catch (e) {
    return false;
  }
}

function getLogFile() { return logFile; }

module.exports = { log, init, getLogFile, MAX_LINES };
