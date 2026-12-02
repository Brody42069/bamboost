'use strict';
/**
 * repair.js — Repair Centre (batch 3, added scope).
 *
 * Device & driver diagnostics and guided, snapshot-first fixes.
 *
 * The motivating case: a Bluetooth mouse that lights up but will not
 * connect via its USB dongle or Bluetooth after a driver/Windows
 * update. The Repair Centre must be able to diagnose exactly that:
 * a missing or failed driver (Code 28 / Code 10 / Code 43), a
 * stopped Bluetooth Support Service, or a failed device — and walk
 * the user through the fix.
 *
 * How it works:
 *  1. DIAGNOSE — Win32_PnPEntity with ConfigManagerErrorCode != 0
 *     (PowerShell), plus the Bluetooth service state and the USB
 *     hub list. Each problem device gets a plain-English explanation
 *     of its code, the evidence (device name, error code, driver
 *     version/date, last update), and "I don't know yet" when the
 *     cause is not determinable from the data.
 *  2. FIX, SNAPSHOT-FIRST — before ANY fix, the Driver Time Capsule
 *     exports the current drivers (pnputil) and a Time Machine restore
 *     entry is recorded. Every fix is confirmed by the user first,
 *     logged with before/after, and one-click undoable via Time
 *     Machine. Fixes: disable + re-enable, roll back driver (only
 *     when a previous driver exists — checked in the driver store,
 *     never assumed), reinstall from the driver store, restart the
 *     device's service, disable a Bluetooth device (it does NOT
 *     remove the pairing — Windows has no scriptable unpair, and the
 *     label says so), reset the USB hub.
 *  3. BACKGROUND QUEUE — built (2026-12-02, src/lib/repairqueue.js):
 *     a persisted queue of approved safe fixes the Repair Centre can
 *     apply in the background. Only fixes the user already approved,
 *     or genuinely safe + reversible + snapshot-first kinds
 *     (restart-service, enable-device), may enter it; destructive
 *     fixes need explicit user approval, and the runner re-checks
 *     that before anything runs. Fixes that need a restart are held
 *     for the user's say-so (heldForRestart) or, once run, sit in
 *     'waiting-for-restart' — the queue never restarts the PC itself.
 *     Every applied fix is one-click undoable via its driver capsule
 *     snapshot. diagnose() and runFix() still only run inside IPC
 *     handlers while the user watches; the queue runner is the
 *     background path, driven from the Control Centre checker loop
 *     (main.js) when the machine is idle, and gated on the
 *     repairBackground toggle.
 *
 * NO virtual machines or sandboxes: driver repair goes through
 * Windows' own driver stack (pnputil, Device Manager APIs, the
 * driver store). No VM is needed and none is built — a VM cannot
 * touch the host's drivers anyway, so building one would be theatre.
 *
 * Foundation: Rescue Mode (crash-log diagnostics, runSfc) and the
 * Driver Time Capsule (snapshot/restore) are reused, not duplicated.
 * The Capsule's snapshot() is called before a fix; Time Machine
 * restore entries are recorded by main.js (it owns the store).
 */

const { execFile } = require('child_process');
const path = require('path');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 60000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

/** Service names are plain identifiers — anything else is rejected, never interpolated. */
const SERVICE_NAME_RE = /^[A-Za-z0-9_.-]+$/;

/** Escape a value for a single-quoted PowerShell string ('' is an escaped '). */
function psEscape(value) {
  return String(value == null ? '' : value).replace(/'/g, "''");
}

/**
 * M44: WMI driver dates arrive as CIM datetimes like
 * "20240101000000.000000-000" — slicing the first 10 characters gave
 * "2024010100", not a date. Parse the leading YYYYMMDD into YYYY-MM-DD;
 * an already-ISO value passes through, an unparseable one is null
 * (the callers' fallback). Exported for tests.
 */
function formatDriverDate(v) {
  if (v == null) return null;
  const s = String(v);
  if (/^\d{4}-\d{2}-\d{2}/.test(s)) return s.slice(0, 10);
  const m = /^(\d{4})(\d{2})(\d{2})/.exec(s);
  if (!m) return null;
  const mo = parseInt(m[2], 10), d = parseInt(m[3], 10);
  if (mo < 1 || mo > 12 || d < 1 || d > 31) return null;
  return `${m[1]}-${m[2]}-${m[3]}`;
}

/** Escape a value for a PowerShell -like pattern (wildcards become literals). */
function psLikeEscape(value) {
  return psEscape(value).replace(/([*?[\]])/g, '[$1]');
}

/** Fixes that change device/driver state. A failed snapshot must stop these. */
const DESTRUCTIVE_FIXES = new Set(['rollback-driver', 'uninstall-rescan', 'disable-bt-device', 'remove-bt-device', 'reset-usb-hub']);
function isDestructiveFix(kind) { return DESTRUCTIVE_FIXES.has(kind); }

/** Compare dotted version strings numerically (1.2.10 > 1.2.9). */
function compareVersions(a, b) {
  const pa = String(a == null ? '0' : a).split('.').map((x) => parseInt(x, 10) || 0);
  const pb = String(b == null ? '0' : b).split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d !== 0) return d;
  }
  return 0;
}

/** Parse `pnputil /enum-drivers` text into [{ published, original, provider, className, date, version }]. */
function parseEnumDrivers(text) {
  const drivers = [];
  let cur = null;
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) { if (cur) { drivers.push(cur); cur = null; } continue; }
    const m = /^([^:]+):\s*(.*)$/.exec(line);
    if (!m) continue;
    const key = m[1].trim().toLowerCase();
    const val = m[2].trim();
    if (key === 'published name') { if (cur) drivers.push(cur); cur = { published: val }; }
    else if (cur) {
      if (key === 'original name') cur.original = val;
      else if (key === 'provider name') cur.provider = val;
      else if (key === 'class name') cur.className = val;
      else if (key === 'driver date and version') {
        const vm = /^(\d{1,2}\/\d{1,2}\/\d{4})\s+(.+)$/.exec(val);
        cur.date = vm ? vm[1] : null;
        cur.version = vm ? vm[2].trim() : val;
      }
    }
  }
  if (cur) drivers.push(cur);
  return drivers;
}

/**
 * Pre-scan the driver store for a real rollback (Brody's decision, 2026-11-25):
 * a previous driver is another package for the SAME original .inf with an
 * older version than the one installed. The current driver's published name
 * (oemNN.inf) is looked up in the store to find its original .inf name,
 * then every package sharing that original name is a candidate.
 * Returns { available, current, previous[], newer[], hasPrevious, closestOption }.
 * `closestOption` is a plain-English description of the best alternative
 * when no previous driver exists (a newer store version, else reinstalling
 * the current driver). No capsule API exists to answer this per-device —
 * capsule.snapshot() backs up the whole store and capsule.restore() puts
 * ALL of it back — so the store itself is the source of truth here.
 */
async function preScanRollback(deviceId) {
  if (process.platform !== 'win32') return { available: false, error: 'Driver rollback checks are Windows-only.' };
  if (!deviceId) return { available: false, error: 'No device was given.' };
  const ps = `Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceID='${psEscape(deviceId)}'" -ErrorAction SilentlyContinue | Select-Object -First 1 | Select-Object InfName, DriverVersion, DriverDate, DriverProviderName | ConvertTo-Json -Compress`;
  const cur = await execFileP('powershell', ['-NoProfile', '-Command', ps], 60000);
  if (cur.err) return { available: false, error: 'Could not read the current driver: ' + cur.err.message };
  let current = null;
  try { current = JSON.parse(cur.stdout || 'null'); } catch (e) {
    return { available: false, error: 'Current driver data came back unreadable.' };
  }
  if (!current || !current.InfName) {
    return { available: false, error: 'No signed driver was found for this device, so the driver store cannot be checked for a previous version.' };
  }
  const en = await execFileP('pnputil', ['/enum-drivers'], 60000);
  if (en.err) return { available: false, error: 'Could not list the driver store: ' + (en.stderr || en.err.message || '').trim().slice(-200) };
  const storeDrivers = parseEnumDrivers(en.stdout);
  const a = analyseRollbackStore(current, storeDrivers);
  const curVer = String(current.DriverVersion || '0');
  return {
    available: true,
    deviceId,
    current: {
      infName: current.InfName,
      originalName: a.originalName || null,
      version: curVer,
      date: current.DriverDate ? formatDriverDate(current.DriverDate) : null,
      provider: current.DriverProviderName || null,
    },
    previous: a.previous,
    newer: a.newer,
    hasPrevious: a.hasPrevious,
    closestOption: a.closestOption,
    storeCount: storeDrivers.length,
  };
}

/** True when a failed/missing snapshot must stop this fix (destructive fixes only). */
function snapshotBlocksFix(fix, snap) {
  const snapFailed = !snap || !snap.ok;
  return isDestructiveFix(fix.kind) && snapFailed && fix.allowWithoutSnapshot !== true;
}

/** The capsule id is the last segment of its folder path (capsuleDir(userData, id)) — the fallback when the caller did not pass the id explicitly. */
function snapshotIdFromPath(snapshotPath) {
  if (!snapshotPath || typeof snapshotPath !== 'string') return null;
  const base = path.basename(snapshotPath.replace(/\\/g, '/'));
  return base || null;
}

const SNAPSHOT_BLOCK_MESSAGE = 'The driver snapshot failed';
function snapshotBlockError(snapError) {
  return SNAPSHOT_BLOCK_MESSAGE + ' (' + snapError + '), so this fix was NOT run. Destructive fixes need a working snapshot first so they can be undone — BamBoost may need to run as administrator. Try again once that is fixed.';
}

/** Build the restart-service command. Rejects anything that is not a plain service name. */
function restartServiceCommand(svc) {
  // N12: reject non-string input up front. The old code ran the regex
  // straight on the value, and null coerces to the string "null" —
  // which passes the name check — so restartServiceCommand(null)
  // returned ok with a command for a service called "null".
  if (typeof svc !== 'string' || !svc.trim()) {
    return { ok: false, error: 'No service name was given — refusing to run. A service name must be plain text (letters, numbers, dash, dot and underscore only).' };
  }
  if (!SERVICE_NAME_RE.test(svc)) {
    return { ok: false, error: 'Refusing to restart the service ' + JSON.stringify(svc) + ': that is not a valid service name (letters, numbers, dash, dot and underscore only).' };
  }
  return { ok: true, command: `Restart-Service -Name '${psEscape(svc)}' -Force -ErrorAction Stop; (Get-Service -Name '${psEscape(svc)}').Status` };
}

/** Build the disable-Bluetooth-device command. Refuses an empty name (it used to match every device). */
function disableBtCommand(name) {
  const clean = String(name || '').trim();
  if (!clean) {
    return { ok: false, error: 'No Bluetooth device name was given — refusing to run. Without a name this would match every Bluetooth device.' };
  }
  const pattern = psLikeEscape(clean);
  return {
    ok: true,
    command: `$devs = @(Get-PnpDevice -Class Bluetooth -ErrorAction Stop | Where-Object { $_.FriendlyName -like '*${pattern}*' }); if ($devs.Count -eq 0) { throw 'No Bluetooth device with that name was found.' }; $failed = 0; foreach ($d in $devs) { try { Disable-PnpDevice -InstanceId $d.InstanceId -Confirm:$false -ErrorAction Stop } catch { $failed++ } }; if ($failed -eq $devs.Count) { throw 'Could not disable any matching Bluetooth device.' }; "$($devs.Count - $failed) of $($devs.Count) matching Bluetooth device(s) disabled"`,
  };
}

/** pnputil's exit code is the verdict — never pipe to Out-Null and print 'ok'. */
function reinstallDriverCommand() {
  return `pnputil /scan-devices; if ($LASTEXITCODE -ne 0) { throw "pnputil /scan-devices failed with exit code $LASTEXITCODE" }; 'ok'`;
}

function resetUsbHubCommand() {
  return `$hubs = @(Get-PnpDevice -Class USB -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -match 'Hub|Root' }); $disabled = 0; $enabled = 0; foreach ($h in $hubs) { try { Disable-PnpDevice -InstanceId $h.InstanceId -Confirm:$false -ErrorAction Stop; $disabled++ } catch { } }; Start-Sleep -Seconds 3; foreach ($h in $hubs) { try { Enable-PnpDevice -InstanceId $h.InstanceId -Confirm:$false -ErrorAction Stop; $enabled++ } catch { } }; if ($hubs.Count -eq 0) { throw 'No USB hubs were found.' }; if ($disabled -eq 0) { throw 'Could not disable any USB hub.' }; if ($enabled -lt $disabled) { throw "$($disabled - $enabled) USB hub(s) were disabled but could not be re-enabled — they may need a restart or manual re-enable in Device Manager." }; "$enabled of $($hubs.Count) USB hub(s) reset"`;
}

/** The rollback command for a pre-scanned device: remove the current package, rescan, report the new version. */
function rollbackCommand(scan, deviceId) {
  return `$d = Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceID='${psEscape(deviceId)}'" -ErrorAction Stop | Select-Object -First 1; `
    + `pnputil /delete-driver '${psEscape(scan.current.infName)}' /uninstall; if ($LASTEXITCODE -ne 0) { throw "pnputil /delete-driver failed with exit code $LASTEXITCODE" }; `
    + `pnputil /scan-devices; if ($LASTEXITCODE -ne 0) { throw "pnputil /scan-devices failed with exit code $LASTEXITCODE" }; `
    + `Start-Sleep -Seconds 3; $n = Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceID='${psEscape(deviceId)}'" -ErrorAction SilentlyContinue | Select-Object -First 1; `
    + `[PSCustomObject]@{ DriverVersion = $n.DriverVersion; InfName = $n.InfName } | ConvertTo-Json -Compress`;
}

/** Pure store analysis for a rollback pre-scan (testable without Windows). */
function analyseRollbackStore(current, storeDrivers) {
  const currentEntry = (storeDrivers || []).find((d) => d.published && d.published.toLowerCase() === String(current.InfName).toLowerCase());
  const originalName = currentEntry ? currentEntry.original : null;
  const siblings = originalName
    ? (storeDrivers || []).filter((d) => d.original && d.original.toLowerCase() === originalName.toLowerCase()
      && d.published.toLowerCase() !== String(current.InfName).toLowerCase())
    : [];
  const curVer = String(current.DriverVersion || '0');
  const previous = siblings
    .filter((d) => compareVersions(d.version, curVer) < 0)
    .sort((a, b) => compareVersions(b.version, a.version));
  const newer = siblings
    .filter((d) => compareVersions(d.version, curVer) > 0)
    .sort((a, b) => compareVersions(b.version, a.version));
  let closestOption = null;
  if (!previous.length) {
    closestOption = newer.length
      ? 'install the newer driver version ' + newer[0].version + ' already in the driver store (that would be an update, not a rollback)'
      : 'reinstall the current driver version ' + curVer + ' from the driver store';
  }
  return { originalName, previous, newer, hasPrevious: previous.length > 0, closestOption };
}

/** Plain-English explanations for ConfigManagerErrorCode values. */
const ERROR_CODES = {
  1: { title: 'Device is not configured correctly', detail: 'Windows knows the device is there but has no working configuration for it. Usually a driver problem — reinstalling the driver is the fix.' },
  3: { title: 'Driver is corrupted or missing', detail: 'The driver for this device is damaged or Windows cannot load it. Reinstalling from the driver store usually fixes it.' },
  10: { title: 'Device cannot start', detail: 'Windows tried to start the device and it failed. This is the classic sign of a bad or mismatched driver — often after a Windows update replaced a working driver with a wrong one. Roll back or reinstall the driver.' },
  12: { title: 'Not enough free resources', detail: 'The device needs system resources (IRQ, memory range) that are already in use. Rare on modern PCs — try unplugging the device and plugging it into a different port.' },
  14: { title: 'Device needs a restart', detail: 'Windows has a change pending for this device that only takes effect after a restart. Restart when you are ready — nothing else will fix it.' },
  18: { title: 'Driver needs reinstalling', detail: 'Windows says the driver must be reinstalled. Use the reinstall fix below.' },
  19: { title: 'Registry information is damaged', detail: 'The registry entries for this device are incomplete or damaged. Uninstalling the device (which removes the registry entries) and rescanning usually fixes it.' },
  21: { title: 'Windows is removing the device', detail: 'The device is mid-removal. Wait a moment and run the scan again.' },
  22: { title: 'Device is disabled', detail: 'The device is switched off in Device Manager. It is not broken — it just needs enabling.' },
  24: { title: 'Device is not present', detail: 'Windows remembers this device but it is not plugged in right now. If it IS plugged in, try a different USB port — the port or cable may be the problem.' },
  28: { title: 'Driver is not installed', detail: 'Windows found the hardware but has no driver for it. This is the most common case after a fresh install or a bad update. Reinstalling from the driver store, or letting Windows Update find the driver, is the fix.' },
  31: { title: 'Device is not working properly', detail: 'Windows cannot load the driver — often a driver that does not match this Windows version. Roll back or reinstall.' },
  32: { title: 'Driver is disabled', detail: 'The driver has been disabled. Re-enable it or reinstall.' },
  39: { title: 'Driver is missing or corrupted', detail: 'Windows cannot find or load the driver files. Reinstalling from the driver store is the fix.' },
  43: { title: 'Device has stopped', detail: 'Windows stopped this device because it reported a problem — often a hardware fault or a driver crash. Try the device in another port or PC: if it fails everywhere, the device itself is the problem, not the driver.' },
  45: { title: 'Device is not connected', detail: 'Windows thinks this hardware is disconnected. Check the cable, the port, and whether the device has power.' },
  47: { title: 'Device was prepared for safe removal', detail: 'The device was ejected for safe removal but is still plugged in. Unplug it and plug it back in.' },
  48: { title: 'Driver software was blocked', detail: 'Windows blocked this driver — usually because it is unsigned or known to be incompatible. Check the vendor\u2019s site for a newer signed driver.' },
  52: { title: 'Driver is unsigned', detail: 'Windows cannot verify the driver\u2019s signature. Only install drivers from the vendor\u2019s own site — never from a random download.' },
};

function explainCode(code) {
  const c = ERROR_CODES[code];
  if (c) return c;
  return { title: 'Unknown error (code ' + code + ')', detail: 'Windows reports an error code BamBoost has no plain-English explanation for. The code itself is the evidence — look it up in Device Manager, or ask BamBoost\u2019s Rescue Mode to translate the crash log.' };
}

function classOf(device) {
  const cls = (device.pnpClass || '').toLowerCase();
  const name = (device.name || '').toLowerCase();
  if (cls === 'bluetooth' || name.includes('bluetooth')) return 'Bluetooth';
  if (cls === 'usb' || name.includes('usb')) return 'USB';
  if (cls === 'media' || cls === 'audioendpoint' || name.includes('audio') || name.includes('speaker') || name.includes('microphone')) return 'Audio';
  if (cls === 'net' || name.includes('wi-fi') || name.includes('wifi') || name.includes('ethernet') || name.includes('network')) return 'Network';
  if (cls === 'display' || name.includes('display') || name.includes('graphics') || name.includes('monitor')) return 'Display';
  return device.pnpClass || 'Other';
}

/** Enumerate problem devices via Win32_PnPEntity. */
async function diagnose() {
  if (process.platform !== 'win32') {
    return { available: false, reason: 'Device & driver diagnostics read Windows Plug-and-Play state — they are not available on this platform.' };
  }
  const ps = `
$devs = Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -ne 0 } | ForEach-Object {
  $drv = Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceID='$($_.DeviceID.Replace("'","''"))'" -ErrorAction SilentlyContinue | Select-Object -First 1
  [PSCustomObject]@{
    Name = $_.Name; DeviceID = $_.DeviceID; Class = $_.PNPClass; Status = $_.Status
    ErrorCode = $_.ConfigManagerErrorCode
    DriverVersion = $drv.DriverVersion; DriverDate = $drv.DriverDate; DriverProvider = $drv.DriverProviderName
  }
}
$bt = Get-Service -Name bthserv -ErrorAction SilentlyContinue | Select-Object -First 1
$btStatus = if ($bt) { $bt.Status.ToString() } else { $null }
$usb = Get-CimInstance Win32_USBHub -ErrorAction SilentlyContinue | ForEach-Object { [PSCustomObject]@{ Name = $_.Name; DeviceID = $_.DeviceID; Status = $_.Status } }
[PSCustomObject]@{ Devices = @($devs); BluetoothService = $btStatus; UsbHubs = @($usb) } | ConvertTo-Json -Depth 3 -Compress
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 60000);
  if (err) return { available: false, reason: 'Could not read device state: ' + err.message };
  let data = {};
  try { data = JSON.parse(stdout); } catch (e) {
    return { available: false, reason: 'Device data came back unreadable.' };
  }
  const problems = (data.Devices || []).map((d) => {
    const ex = explainCode(d.ErrorCode);
    return {
      name: d.Name || '(unnamed device)',
      deviceId: d.DeviceID || null,
      category: classOf({ name: d.Name, pnpClass: d.Class }),
      errorCode: d.ErrorCode,
      title: ex.title,
      detail: ex.detail,
      driverVersion: d.DriverVersion || null,
      driverDate: d.DriverDate ? formatDriverDate(d.DriverDate) : null,
      driverProvider: d.DriverProvider || null,
      status: d.Status || null,
      fixable: [1, 3, 10, 18, 19, 22, 28, 31, 32, 39].includes(d.ErrorCode),
      likelyCause: [10, 28, 31, 39].includes(d.ErrorCode)
        ? 'Most likely a driver problem — the driver is missing, wrong, or corrupted. The fix is to reinstall or roll back the driver.'
        : [43].includes(d.ErrorCode)
          ? 'Could be the driver, or the device itself. Try the device in another port or another PC before replacing the driver.'
          : [22].includes(d.ErrorCode)
            ? 'The device is disabled, not broken. Enabling it is the fix.'
            : [14].includes(d.ErrorCode)
              ? 'A restart is pending for this device. Nothing else will fix it until Windows restarts.'
              : 'I don\u2019t know yet — the error code does not point to one cause. The evidence above is what Windows reports.',
    };
  });
  const bt = data.BluetoothService;
  const bluetooth = {
    service: bt || null,
    serviceRunning: bt === 'Running',
    note: bt === 'Running'
      ? 'The Bluetooth Support Service is running.'
      : bt
        ? 'The Bluetooth Support Service is ' + bt.toLowerCase() + ' — Bluetooth cannot work while its service is stopped. Restarting the service is a safe fix (no restart needed).'
        : 'No Bluetooth Support Service was found — this PC may have no Bluetooth hardware.',
  };
  // The mouse case, stated plainly: a mouse that lights up but will
  // not connect is either a failed/missing driver, a stopped
  // Bluetooth service, or a failed device. The diagnosis above covers
  // all three — the UI walks the user through them in order.
  return {
    available: true,
    problems,
    bluetooth,
    usbHubs: (data.UsbHubs || []).map((h) => ({ name: h.Name || 'USB hub', deviceId: h.DeviceID || null, status: h.Status || null })),
    summary: problems.length
      ? problems.length + ' problem device(s) found.' + (bt && bt !== 'Running' ? ' The Bluetooth service is also not running.' : '')
      : 'No problem devices found.' + (bt && bt !== 'Running' ? ' The Bluetooth Support Service is ' + bt.toLowerCase() + ', though — that alone can break Bluetooth devices.' : ' Every device reports no error.'),
  };
}

/**
 * Run one fix. `ctx` carries the shared helpers from main.js:
 *  { capsuleSnapshot: async () => ({ok, path}), logRepair: (entry) => void }
 * Every fix: snapshot first, run, log before/after, return the result.
 * The caller (main.js) confirms with the user BEFORE calling this.
 */
async function runFix(ctx, fix) {
  if (process.platform !== 'win32') return { ok: false, error: 'Driver fixes are Windows-only.' };
  const log = (entry) => { try { if (ctx && typeof ctx.logRepair === 'function') ctx.logRepair(entry); } catch (e) {} };
  // Snapshot first — Driver Time Capsule + Time Machine entry.
  let snap = null;
  try {
    if (ctx && typeof ctx.capsuleSnapshot === 'function') snap = await ctx.capsuleSnapshot();
  } catch (e) { snap = { ok: false, error: e.message }; }
  const startedAt = new Date().toISOString();
  // Snapshot failure (or no snapshot at all) stops every destructive fix.
  // The snapshot is what makes a fix undoable; running without it would
  // break the "snapshot-first" promise. The caller can pass
  // fix.allowWithoutSnapshot === true as an explicit override.
  const snapFailed = !snap || !snap.ok;
  const snapError = snap ? (snap.error || 'snapshot failed') : 'no snapshot was taken';
  let result;

  const psFor = (deviceId) => psEscape(deviceId);

  if (snapshotBlocksFix(fix, snap)) {
    result = { ok: false, snapshotFailed: true, error: snapshotBlockError(snapError) };
  } else if (fix.kind === 'restart-service') {
    const svc = fix.service || 'bthserv';
    const built = restartServiceCommand(svc);
    if (!built.ok) {
      result = { ok: false, error: built.error };
    } else {
      const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', built.command], 60000);
      result = err
        ? { ok: false, error: 'Could not restart the service: ' + (err.message || 'unknown error') }
        : { ok: true, detail: 'Service restarted. New status: ' + (stdout || '').trim() + '.', needsRestart: false };
    }
  } else if (fix.kind === 'enable-device') {
    const { err } = await execFileP('powershell', ['-NoProfile', '-Command',
      `Enable-PnpDevice -InstanceId '${psFor(fix.deviceId)}' -Confirm:$false -ErrorAction Stop`], 60000);
    result = err ? { ok: false, error: 'Could not enable the device: ' + err.message } : { ok: true, detail: 'Device enabled.', needsRestart: false };
  } else if (fix.kind === 'disable-device') {
    // The honest inverse of enable-device, used by the background
    // queue's lightweight undo (repairqueue.undoEntryLight): a capsule
    // restore is heavy for a fix that just switched a device on, and
    // disabling it again IS the prior state. Deliberately NOT in
    // DESTRUCTIVE_FIXES: it touches no driver files and is instantly
    // reversible by enabling the device again, so a failed snapshot
    // must not block it — the snapshot rule exists to protect driver
    // state, and there is none here. fixesFor() never offers it; it
    // only runs as an undo, or from an explicit user-approved queue
    // entry. A missing device id is refused outright: without one,
    // the command would match nothing useful, and guessing is worse.
    if (!fix.deviceId) {
      result = { ok: false, error: 'No device was given — refusing to disable a device without an exact device id.' };
    } else {
      const { err } = await execFileP('powershell', ['-NoProfile', '-Command',
        `Disable-PnpDevice -InstanceId '${psFor(fix.deviceId)}' -Confirm:$false -ErrorAction Stop`], 60000);
      result = err ? { ok: false, error: 'Could not disable the device: ' + err.message } : { ok: true, detail: 'Device disabled again — back to how it was before the enable fix.', needsRestart: false };
    }
  } else if (fix.kind === 'uninstall-rescan') {
    const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command',
      `Disable-PnpDevice -InstanceId '${psFor(fix.deviceId)}' -Confirm:$false -ErrorAction Stop; Start-Sleep -Seconds 2; Enable-PnpDevice -InstanceId '${psFor(fix.deviceId)}' -Confirm:$false -ErrorAction Stop; 'ok'`], 90000);
    result = err
      ? { ok: false, error: 'Could not disable and re-enable the device: ' + err.message }
      : { ok: true, detail: 'Device was disabled and re-enabled so Windows redetects it. If the driver is still missing, reinstall it from the driver store next.', needsRestart: false };
  } else if (fix.kind === 'rollback-driver') {
    // REAL rollback (Brody's decision, 2026-11-25): the driver store is
    // pre-scanned for an older package of the same .inf. If none exists,
    // the current driver is left untouched and the closest option is
    // named. Otherwise the current package is removed with
    // pnputil /delete-driver /uninstall, Windows rescans and installs
    // the remaining older package, and the installed version is then
    // verified — the fix only reports success if the version changed.
    // The snapshot taken before this fix backs up the current driver,
    // so a bad rollback can be undone from the capsule.
    if (!fix.deviceId) {
      result = { ok: false, error: 'No device was given for the driver rollback.' };
    } else {
      const scan = await preScanRollback(fix.deviceId);
      if (!scan.available) {
        result = { ok: false, error: 'Could not check the driver store for a previous driver: ' + (scan.error || 'unknown error') + ' The current driver was left untouched.', rollbackInfo: scan };
      } else if (!scan.hasPrevious) {
        result = { ok: false, error: 'No previous driver exists in the driver store for this device (current driver version ' + scan.current.version + '). Closest option: ' + scan.closestOption + '. The current driver was left untouched.', rollbackInfo: scan };
      } else {
        const prev = scan.previous[0];
        const ps = rollbackCommand(scan, fix.deviceId);
        const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 180000);
        if (err) {
          result = { ok: false, error: 'Could not roll back the driver: ' + err.message + ' The snapshot taken before this fix can restore the current driver.', rollbackInfo: scan };
        } else {
          let now = null;
          try { now = JSON.parse(stdout || 'null'); } catch (e) { now = null; }
          if (now && now.DriverVersion && String(now.DriverVersion) === String(prev.version)) {
            result = { ok: true, detail: 'Driver rolled back from version ' + scan.current.version + ' to version ' + prev.version + ' (' + (prev.published || prev.original || 'driver store') + '). The previous driver is now installed.', needsRestart: true, restartNote: 'A restart may be needed for the rolled-back driver to take effect. Windows requires it for some driver installs.', rollbackInfo: scan };
          } else if (now && now.DriverVersion) {
            result = { ok: false, error: 'Windows did not switch to the previous driver — the device still reports driver version ' + now.DriverVersion + ' (expected ' + prev.version + '). The snapshot taken before this fix can restore the current driver.', rollbackInfo: scan };
          } else {
            result = { ok: false, error: 'The rollback ran but the installed driver version could not be verified afterwards, so success is not claimed. Check Device Manager — the snapshot taken before this fix can restore the current driver.', rollbackInfo: scan };
          }
        }
      }
    }
  } else if (fix.kind === 'reinstall-driver') {
    // pnputil's exit code is the verdict — the old code piped to
    // Out-Null and printed 'ok' unconditionally, so a failure was
    // reported as success.
    const { err } = await execFileP('powershell', ['-NoProfile', '-Command', reinstallDriverCommand()], 120000);
    result = err
      ? { ok: false, error: 'Could not rescan for drivers: ' + err.message }
      : { ok: true, detail: 'Windows rescanned for drivers (pnputil reported success). If the driver is in the driver store, the device should come back now. If it does not, the driver is not in the store — check the vendor\u2019s site.', needsRestart: false };
  } else if (fix.kind === 'disable-bt-device' || fix.kind === 'remove-bt-device') {
    // This DISABLES the device in Device Manager — it does not remove
    // the pairing (Windows has no scriptable unpair). The label says
    // so now. A missing name used to build a match-everything pattern
    // ('**') and disable ALL Bluetooth devices; it is refused instead.
    // Wildcards in the name are escaped so a name can only match itself.
    const built = disableBtCommand(fix.name);
    if (!built.ok) {
      result = { ok: false, error: built.error };
    } else {
      const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', built.command], 60000);
      result = err
        ? { ok: false, error: 'Could not disable the Bluetooth device: ' + err.message }
        : { ok: true, detail: (stdout || '').trim() + '. The device is switched off in Device Manager — this does not remove the pairing. To remove it fully, use Settings > Bluetooth & devices.', needsRestart: false };
    }
  } else if (fix.kind === 'reset-usb-hub') {
    // Each hub is counted: the fix only reports success if at least one
    // hub was actually disabled AND re-enabled. A hub disabled but not
    // re-enabled is reported as a failure, not hidden.
    const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', resetUsbHubCommand()], 90000);
    result = err
      ? { ok: false, error: 'Could not reset the USB hub: ' + err.message }
      : { ok: true, detail: (stdout || '').trim() + '. USB devices should reconnect now — if a device does not come back, unplug it and plug it into a different port.', needsRestart: false };
  } else {
    result = { ok: false, error: 'Unknown fix kind: ' + fix.kind };
  }

  const entry = {
    at: startedAt,
    kind: fix.kind,
    device: fix.deviceName || fix.deviceId || fix.service || null,
    snapshot: snap && snap.ok ? (snap.path || 'capsule snapshot') : null,
    // The capsule id, explicitly when the snapshot caller passed it
    // (repairCapsuleSnapshot returns it alongside the path), else
    // recovered from the path basename — the queue used to do that
    // recovery itself; the log now carries the id so nothing has to.
    snapshotId: snap && snap.ok ? (snap.capsuleId || snapshotIdFromPath(snap.path)) : null,
    snapshotError: snapFailed ? snapError : null,
    snapshotFailed: snapFailed,
    ok: !!result.ok,
    detail: result.detail || result.error || null,
    needsRestart: !!result.needsRestart,
    restartNote: result.restartNote || null,
  };
  log(entry);
  return { ...result, log: entry };
}

/** Fixes offered for a problem device (the UI shows these as buttons).
 * `rollbackInfo` is the optional result of preScanRollback(deviceId):
 * when it is passed in, the rollback button is labelled with what the
 * pre-scan actually found, so the answer is ready before Brody asks.
 * Without it the button is still offered, but the note says the store
 * is checked at run time and a missing previous driver is reported
 * honestly instead of removing the current one. */
function fixesFor(problem, rollbackInfo) {
  const fixes = [];
  const code = problem.errorCode;
  if (code === 22) fixes.push({ kind: 'enable-device', label: 'Enable the device', note: 'The device is disabled, not broken. This just switches it on.' });
  if ([1, 3, 10, 18, 19, 28, 31, 32, 39, 43].includes(code)) {
    fixes.push({ kind: 'uninstall-rescan', label: 'Disable and re-enable device', note: 'Switches the device off and back on so Windows redetects it. This does not uninstall the driver. A snapshot is taken first.' });
    fixes.push({ kind: 'reinstall-driver', label: 'Reinstall from driver store', note: 'Asks Windows to reinstall the driver it already has. Safe — nothing is downloaded.' });
  }
  if ([10, 31, 43].includes(code)) {
    if (rollbackInfo && rollbackInfo.available && rollbackInfo.hasPrevious) {
      fixes.push({ kind: 'rollback-driver', label: 'Roll back driver', note: 'A previous driver (version ' + rollbackInfo.previous[0].version + ') is in the driver store. The current driver is backed up first; may need a restart.', needsRestart: true, rollbackInfo });
    } else if (rollbackInfo && rollbackInfo.available) {
      fixes.push({ kind: 'rollback-driver', label: 'Roll back driver', note: 'No previous driver exists in the driver store — the closest option is to ' + rollbackInfo.closestOption + '. Running this will say so instead of removing the current driver.', needsRestart: true, rollbackInfo });
    } else {
      fixes.push({ kind: 'rollback-driver', label: 'Roll back driver', note: 'Restores the previous driver — BamBoost checks the driver store first, and if no previous driver exists it says so instead of removing the current one. May need a restart.', needsRestart: true });
    }
  }
  if (problem.category === 'Bluetooth') {
    fixes.push({ kind: 'disable-bt-device', label: 'Disable the Bluetooth device', name: problem.name, note: 'Switches the device off in Device Manager. This does NOT remove the pairing — to fully remove it, use Settings > Bluetooth & devices, then pair it again.' });
    fixes.push({ kind: 'restart-service', label: 'Restart Bluetooth service', note: 'Restarts the Bluetooth Support Service. No restart needed.' });
  }
  if (problem.category === 'USB') {
    fixes.push({ kind: 'reset-usb-hub', label: 'Reset the USB hub', note: 'Disables and re-enables the USB hubs. USB devices reconnect — a dongle that stopped responding often comes back.' });
  }
  return fixes;
}

module.exports = { diagnose, runFix, fixesFor, explainCode, ERROR_CODES, preScanRollback, parseEnumDrivers, analyseRollbackStore, compareVersions, isDestructiveFix, snapshotBlocksFix, snapshotIdFromPath, restartServiceCommand, disableBtCommand, reinstallDriverCommand, resetUsbHubCommand, rollbackCommand, SERVICE_NAME_RE, formatDriverDate };
