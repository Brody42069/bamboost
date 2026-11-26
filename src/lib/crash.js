'use strict';
/**
 * crash.js — Crash Translator.
 *
 * Blue screens and app crashes, translated into plain English.
 * Reads the real Windows logs:
 *   - Event ID 1001 (System log) = Windows Error Reporting / bugcheck
 *     reports, including the stop code (e.g. 0x00000050).
 *   - Event ID 1000 (Application log) = application crashes, including
 *     the faulting module.
 * Maps the 20 most common stop codes to a plain-language cause and ONE
 * fix action. When the cause genuinely can't be determined, it says so —
 * "I don't know yet, here's what we do know" is part of the feature.
 */

const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 60000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

// Stop code (hex, as it appears in the 1001 event) -> plain English.
const STOP_CODES = {
  '0x50': { name: 'PAGE_FAULT_IN_NONPAGED_AREA', cause: 'Windows tried to read memory that wasn\'t there. Usually a faulty driver or bad RAM.', fix: 'run-sfc', fixLabel: 'Run System File Checker' },
  '0x7e': { name: 'SYSTEM_THREAD_EXCEPTION_NOT_HANDLED', cause: 'A system process crashed with an error it couldn\'t handle. Usually a driver.', fix: 'update-drivers', fixLabel: 'Check for driver updates' },
  '0x3b': { name: 'SYSTEM_SERVICE_EXCEPTION', cause: 'A Windows service crashed. Often a driver or a recent update.', fix: 'update-drivers', fixLabel: 'Check for driver updates' },
  '0x1e': { name: 'KMODE_EXCEPTION_NOT_HANDLED', cause: 'A kernel-mode program did something illegal. Usually a driver.', fix: 'update-drivers', fixLabel: 'Check for driver updates' },
  '0xd1': { name: 'DRIVER_IRQL_NOT_LESS_OR_EQUAL', cause: 'A driver tried to access memory at the wrong time. This is almost always a driver bug.', fix: 'update-drivers', fixLabel: 'Check for driver updates' },
  '0x133': { name: 'DPC_WATCHDOG_VIOLATION', cause: 'A driver took too long to finish a job. Often a storage or SSD driver.', fix: 'update-drivers', fixLabel: 'Check for driver updates' },
  '0x139': { name: 'KERNEL_SECURITY_CHECK_FAILURE', cause: 'Windows caught something corrupting its own data. Often a driver, sometimes bad RAM or a failing drive.', fix: 'run-sfc', fixLabel: 'Run System File Checker' },
  '0xef': { name: 'CRITICAL_PROCESS_DIED', cause: 'A process Windows cannot run without (like the login screen) died. Often disk corruption or a bad update.', fix: 'run-sfc', fixLabel: 'Run System File Checker' },
  '0x9f': { name: 'DRIVER_POWER_STATE_FAILURE', cause: 'A driver didn\'t wake up properly from sleep. Usually a graphics or network driver.', fix: 'update-drivers', fixLabel: 'Check for driver updates' },
  '0x124': { name: 'WHEA_UNCORRECTABLE_ERROR', cause: 'Your hardware reported an unfixable error — usually the CPU or RAM. This one is hardware, not software.', fix: 'hardware', fixLabel: 'What to check' },
  '0x1a': { name: 'MEMORY_MANAGEMENT', cause: 'Windows found corruption in memory management. Often bad RAM.', fix: 'memory', fixLabel: 'Test your memory' },
  '0x4e': { name: 'PFN_LIST_CORRUPT', cause: 'Windows\' memory bookkeeping got corrupted. Often a driver, sometimes bad RAM.', fix: 'memory', fixLabel: 'Test your memory' },
  '0xa': { name: 'IRQL_NOT_LESS_OR_EQUAL', cause: 'A driver or Windows component accessed memory it shouldn\'t have. Usually a driver.', fix: 'update-drivers', fixLabel: 'Check for driver updates' },
  '0x7f': { name: 'UNEXPECTED_KERNEL_MODE_TRAP', cause: 'The CPU hit an error Windows didn\'t expect. Often hardware (RAM, CPU heat) or a driver.', fix: 'hardware', fixLabel: 'What to check' },
  '0xc5': { name: 'DRIVER_CORRUPTED_EXPOOL', cause: 'A driver corrupted Windows\' memory pools. A driver problem.', fix: 'update-drivers', fixLabel: 'Check for driver updates' },
  '0x8e': { name: 'KERNEL_MODE_EXCEPTION_NOT_HANDLED', cause: 'A kernel program crashed. Usually a driver.', fix: 'update-drivers', fixLabel: 'Check for driver updates' },
  '0x24': { name: 'NTFS_FILE_SYSTEM', cause: 'Windows found a problem in the NTFS file system on a drive. The drive may be failing.', fix: 'disk', fixLabel: 'Check the disk' },
  '0x7b': { name: 'INACCESSIBLE_BOOT_DEVICE', cause: 'Windows couldn\'t read the drive it boots from. Often a storage driver or a failing drive.', fix: 'disk', fixLabel: 'Check the disk' },
  '0xc000021a': { name: 'STATUS_SYSTEM_PROCESS_TERMINATED', cause: 'A critical Windows process (like the login screen) was stopped. Often a bad update or disk problem.', fix: 'run-sfc', fixLabel: 'Run System File Checker' },
  '0x116': { name: 'VIDEO_TDR_FAILURE', cause: 'Your graphics driver stopped responding and Windows couldn\'t restart it. Update the graphics driver.', fix: 'update-drivers', fixLabel: 'Check for driver updates' },
};

const FIX_ADVICE = {
  'run-sfc': 'Run System File Checker (sfc /scannow) from Rescue Mode — it repairs damaged Windows files.',
  'update-drivers': 'Check the Health page → "Update everything" for driver updates, especially graphics and storage drivers.',
  'hardware': 'Check temperatures (Health page) and run Windows Memory Diagnostic (search "Windows Memory Diagnostic" in Start). If crashes keep happening, the hardware may need a repair shop.',
  'memory': 'Run Windows Memory Diagnostic: press Win+R, type mdsched, press Enter, and restart when it asks. It tests your RAM.',
  'disk': 'Check the drive health on the Health page. If SMART shows warnings, back up now — a failing drive is the one thing you can\'t undo.',
};

function translateStopCode(code) {
  if (!code) return null;
  const norm = code.toLowerCase().replace(/^0x0+/, '0x');
  const hit = STOP_CODES[code.toLowerCase()] || STOP_CODES[norm] || null;
  if (hit) return { ...hit, known: true, fixAdvice: FIX_ADVICE[hit.fix] };
  return {
    known: false,
    name: code,
    cause: "I don't know what's causing this yet. This stop code isn't one of the 20 BamBoost recognizes, so it won't guess. What we do know is below — the faulting module and the time are real.",
    fix: null, fixLabel: null, fixAdvice: null,
  };
}

/** Coerce an IPC-supplied day count into a safe number, or null if it is not one. */
function validDays(days, fallback) {
  if (days == null) return fallback;
  if (typeof days !== 'number' && typeof days !== 'string') return null;
  if (typeof days === 'string' && days.trim() === '') return null;
  const d = Number(days);
  if (!Number.isFinite(d) || d < 0 || d > 3650) return null;
  return d;
}

async function recentCrashes(days) {
  if (process.platform !== 'win32') return { available: false, reason: 'Event Viewer crash logs are a Windows feature.' };
  const d = validDays(days, 30);
  if (d == null) return { available: false, reason: 'The number of days to look back must be a number between 0 and 3650.' };
  const ps = `
$start = (Get-Date).AddDays(-${d})
$evts = Get-WinEvent -FilterHashtable @{ LogName='System'; Id=1001; StartTime=$start } -MaxEvents 20 -ErrorAction SilentlyContinue
$out = @()
foreach ($e in $evts) {
  $msg = $e.Message
  $code = $null
  if ($msg -match '0x[0-9a-fA-F]+') { $code = $Matches[0] }
  $out += @{ Time = $e.TimeCreated.ToString('o'); Code = $code; Message = ($msg -split "\n")[0] }
}
$app = Get-WinEvent -FilterHashtable @{ LogName='Application'; Id=1000; StartTime=$start } -MaxEvents 20 -ErrorAction SilentlyContinue
foreach ($e in $app) {
  $m = $e.Message
  $fault = $null
  if ($m -match 'Faulting module name:\s*(\S+)') { $fault = $Matches[1] }
  $appName = $null
  if ($m -match 'Faulting application name:\s*(\S+)') { $appName = $Matches[1] }
  $out += @{ Time = $e.TimeCreated.ToString('o'); Code = $null; App = $appName; Module = $fault; Message = ($m -split "\n")[0] }
}
$out | Sort-Object Time -Descending | ConvertTo-Json -Depth 2 -Compress
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 60000);
  if (err) return { available: false, reason: 'Could not read the crash logs.' };
  try {
    // Empty output means "no crashes found", not an error.
    let arr = JSON.parse(stdout || '[]');
    if (!arr) return { available: true, crashes: [] };
    if (!Array.isArray(arr)) arr = [arr];
    return {
      available: true,
      crashes: arr.map((c) => {
        const t = c.Code ? translateStopCode(c.Code) : null;
        return {
          time: c.Time, code: c.Code, app: c.App || null, module: c.Module || null,
          message: (c.Message || '').slice(0, 200),
          translation: t,
          what: t ? t.cause : (c.App ? `${c.App} crashed${c.Module ? ` in ${c.Module}` : ''}. Usually a bug in that app or a bad update — updating or reinstalling it normally fixes it.` : 'An app crashed.'),
        };
      }),
    };
  } catch (e) {
    return { available: false, reason: 'Crash data came back unreadable.' };
  }
}

module.exports = { recentCrashes, translateStopCode, STOP_CODES, validDays };
