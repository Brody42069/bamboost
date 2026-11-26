'use strict';
/**
 * process-info.js — "Why is this running?" knowledge.
 *
 * A built-in dictionary for well-known Windows processes. For anything not
 * in the dictionary, BamBoost explains what it CAN verify from the real
 * executable (publisher, path, whether the path looks genuine) and says
 * plainly when it does not know more. It never invents a purpose.
 *
 * `protected`: true means BamBoost will NEVER offer to end it — these are
 * critical Windows components. Ending them can crash or destabilise the PC.
 */

const KNOWN = {
  'svchost.exe': {
    purpose: 'Service Host — a generic container Windows uses to run system services. Many services share a small number of svchost.exe processes.',
    why: 'Windows groups background services (networking, updates, audio, etc.) inside svchost.exe so they share memory instead of each running separately.',
    safeToClose: false,
    note: 'Ending svchost.exe can stop Windows services and destabilise the system. The genuine file lives in C:\\Windows\\System32. A copy anywhere else is suspicious.',
  },
  'explorer.exe': {
    purpose: 'Windows Explorer — the desktop, taskbar, Start menu and file windows.',
    why: 'It draws everything you see on the desktop and manages file browsing.',
    safeToClose: false,
    note: 'Closing it hides the taskbar and desktop (Windows restarts it automatically). Genuine location: C:\\Windows.',
  },
  'dwm.exe': {
    purpose: 'Desktop Window Manager — draws windows, transparency and animations.',
    why: 'Every window on screen is composed by dwm.exe.',
    safeToClose: false,
    note: 'Critical Windows component. Genuine location: C:\\Windows\\System32.',
  },
  'csrss.exe': {
    purpose: 'Client Server Runtime — a core Windows process that manages console windows and shutdown.',
    why: 'Windows cannot run without it.',
    safeToClose: false,
    note: 'Critical. Genuine location: C:\\Windows\\System32.',
  },
  'winlogon.exe': {
    purpose: 'Windows Logon — handles sign-in, lock screen and secure attention (Ctrl+Alt+Del).',
    why: 'It manages your user session.',
    safeToClose: false,
    note: 'Critical. Genuine location: C:\\Windows\\System32.',
  },
  'wininit.exe': {
    purpose: 'Windows Start-Up Application — starts core services during boot.',
    why: 'It launches the service manager and other early-boot components.',
    safeToClose: false,
    note: 'Critical. Genuine location: C:\\Windows\\System32.',
  },
  'services.exe': {
    purpose: 'Services and Controller — starts, stops and manages Windows services.',
    why: 'Almost every background service is controlled from here.',
    safeToClose: false,
    note: 'Critical. Genuine location: C:\\Windows\\System32.',
  },
  'lsass.exe': {
    purpose: 'Local Security Authority — verifies passwords and creates security tokens.',
    why: 'Every sign-in and permission check passes through it.',
    safeToClose: false,
    note: 'Critical. Genuine location: C:\\Windows\\System32. Malware often impersonates this name from other folders.',
  },
  'smss.exe': {
    purpose: 'Session Manager — the first user-mode process started by Windows at boot.',
    why: 'It sets up user sessions and starts winlogon.',
    safeToClose: false,
    note: 'Critical. Genuine location: C:\\Windows\\System32.',
  },
  'system': {
    purpose: 'The Windows kernel and core drivers.',
    why: 'This is the operating system itself, not an application.',
    safeToClose: false,
    note: 'Cannot and must not be ended.',
  },
  'registry': {
    purpose: 'The Windows Registry process — holds the registry in memory.',
    why: 'Windows settings live here.',
    safeToClose: false,
    note: 'Cannot be ended.',
  },
  'searchindexer.exe': {
    purpose: 'Windows Search indexer — builds the index that makes Start-menu and file search fast.',
    why: 'It scans files so searches return instantly.',
    safeToClose: true,
    note: 'Safe to end; Windows restarts it. If it uses a lot of CPU it is usually indexing new files — it settles on its own. Disabling it makes search slower.',
  },
  'spoolsv.exe': {
    purpose: 'Print Spooler — manages print jobs.',
    why: 'It queues documents for your printer.',
    safeToClose: true,
    note: 'Safe to end if you are not printing. Windows restarts it when needed.',
  },
  'audiodg.exe': {
    purpose: 'Windows Audio Device Graph — processes audio effects for your sound device.',
    why: 'It runs audio enhancements (e.g. equaliser, spatial sound).',
    safeToClose: true,
    note: 'Ending it stops audio effects until sound restarts. Genuine location: C:\\Windows\\System32.',
  },
  'conhost.exe': {
    purpose: 'Console Window Host — draws the window for command-line programs (Command Prompt, PowerShell).',
    why: 'Every terminal window gets its own conhost.exe.',
    safeToClose: true,
    note: 'Safe to end only if you close the terminal window it belongs to. Genuine location: C:\\Windows\\System32.',
  },
  'fontdrvhost.exe': {
    purpose: 'Font Driver Host — renders fonts for the system.',
    why: 'Windows loads fonts through this isolated process for security.',
    safeToClose: false,
    note: 'Critical Windows component.',
  },
  'sihost.exe': {
    purpose: 'Shell Infrastructure Host — handles Start menu, Action Center and shell notifications.',
    why: 'It powers parts of the Windows shell.',
    safeToClose: false,
    note: 'Ending it breaks the Start menu until it restarts. Genuine location: C:\\Windows\\System32.',
  },
  'taskhostw.exe': {
    purpose: 'Task Host — runs scheduled Windows tasks (maintenance, updates, diagnostics).',
    why: 'Windows runs background maintenance through it.',
    safeToClose: true,
    note: 'Ending it stops the task it is currently running; Windows may restart it. Genuine location: C:\\Windows\\System32.',
  },
  'runtimebroker.exe': {
    purpose: 'Runtime Broker — manages permissions for apps from the Microsoft Store.',
    why: 'It checks what Store apps are allowed to access (microphone, location, etc.).',
    safeToClose: true,
    note: 'Safe to end; it restarts when a Store app needs it. Genuine location: C:\\Windows\\System32.',
  },
  'chrome.exe': {
    purpose: 'Google Chrome web browser.',
    why: 'You (or a website) opened Chrome. Each tab and extension runs as its own process.',
    safeToClose: true,
    note: 'Safe to end — you lose unsaved work in open tabs. High memory use is normal for Chrome with many tabs.',
  },
  'firefox.exe': {
    purpose: 'Mozilla Firefox web browser.',
    why: 'You opened Firefox. Tabs and extensions share a small number of processes.',
    safeToClose: true,
    note: 'Safe to end — you lose unsaved work in open tabs. Memory grows with long sessions; restarting Firefox frees it.',
  },
  'msedge.exe': {
    purpose: 'Microsoft Edge web browser.',
    why: 'You opened Edge, or Windows opened it for a link, widget or web view.',
    safeToClose: true,
    note: 'Safe to end. Edge also runs background processes for widgets and web search — they restart when needed.',
  },
  'discord.exe': {
    purpose: 'Discord — chat and voice for communities and gaming.',
    why: 'You opened Discord (or it started with Windows).',
    safeToClose: true,
    note: 'Safe to end. Voice calls disconnect.',
  },
  'steam.exe': {
    purpose: 'Steam — game store and launcher.',
    why: 'You opened Steam (or it started with Windows).',
    safeToClose: true,
    note: 'Safe to end. Running games keep running, but Steam features stop.',
  },
  'spotify.exe': {
    purpose: 'Spotify — music streaming.',
    why: 'You opened Spotify (or it started with Windows).',
    safeToClose: true,
    note: 'Safe to end. Music stops.',
  },
  'onedrive.exe': {
    purpose: 'Microsoft OneDrive — syncs your files to the cloud.',
    why: 'You signed in to OneDrive; it keeps your files backed up and in sync.',
    safeToClose: true,
    note: 'Safe to end — syncing pauses until it restarts. Files stay on your PC.',
  },
  'code.exe': {
    purpose: 'Visual Studio Code — code editor.',
    why: 'You opened VS Code.',
    safeToClose: true,
    note: 'Safe to end — unsaved files are usually recovered, but save first.',
  },
  'notepad.exe': {
    purpose: 'Notepad — simple text editor.',
    why: 'You opened Notepad.',
    safeToClose: true,
    note: 'Safe to end — save your text first.',
  },
};

/** Processes BamBoost will NEVER kill, suspend, or deprioritise. */
const PROTECTED = new Set([
  'system', 'registry', 'smss.exe', 'csrss.exe', 'wininit.exe',
  'winlogon.exe', 'services.exe', 'lsass.exe', 'svchost.exe',
  'dwm.exe', 'explorer.exe', 'fontdrvhost.exe', 'sihost.exe',
  'memory compression', 'secure system',
]);

/** Genuine locations for common Windows system executables.
 *  A process with one of these names running from anywhere else is a
 *  real, observable red flag — ThreatDNA checks exactly this. */
const GENUINE_PATHS = {
  'svchost.exe': /\\windows\\system32$/i,
  'explorer.exe': /\\windows$/i,
  'csrss.exe': /\\windows\\system32$/i,
  'winlogon.exe': /\\windows\\system32$/i,
  'lsass.exe': /\\windows\\system32$/i,
  'dwm.exe': /\\windows\\system32$/i,
  'services.exe': /\\windows\\system32$/i,
  'smss.exe': /\\windows\\system32$/i,
  'wininit.exe': /\\windows\\system32$/i,
  'spoolsv.exe': /\\windows\\system32$/i,
  'searchindexer.exe': /\\windows\\system32$/i,
  'sihost.exe': /\\windows\\system32$/i,
};

function lookup(name) {
  const key = (name || '').toLowerCase();
  return KNOWN[key] || null;
}

function isProtected(name) {
  return PROTECTED.has((name || '').toLowerCase());
}

/** Returns { ok, reason } — is the exe running from its genuine location? */
function genuineLocationCheck(name, exePath) {
  const re = GENUINE_PATHS[(name || '').toLowerCase()];
  if (!re) return { ok: null, reason: 'No known genuine location for this process name.' };
  if (!exePath) return { ok: null, reason: 'Executable path is not available.' };
  const dir = exePath.replace(/\\[^\\]*$/, '');
  return re.test(dir)
    ? { ok: true, reason: `Running from its genuine Windows location (${dir}).` }
    : { ok: false, reason: `Running from ${dir} — the genuine ${name} lives in a Windows system folder. This is a real impersonation signal.` };
}

module.exports = { KNOWN, PROTECTED, GENUINE_PATHS, lookup, isProtected, genuineLocationCheck };
