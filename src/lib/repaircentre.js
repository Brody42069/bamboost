'use strict';
/**
 * repaircentre.js — Repair Centre: per-class diagnosis + guided fixes.
 *
 * repair.js already diagnoses problem devices (Win32_PnPEntity with
 * ConfigManagerErrorCode != 0) and runs snapshot-first fixes. This
 * module is the CENTRE on top of it:
 *
 *   1. DIAGNOSE BY CLASS — one PowerShell read lists every device in
 *      each class (Bluetooth, USB, audio, network, display) with its
 *      real status and error code, plus the service each class depends
 *      on (Bluetooth Support Service, Windows Audio, DHCP Client) and,
 *      for network, whether an adapter that is up actually has an IP
 *      address. A class with no errors reports OK; a class with no
 *      hardware at all reports "absent", not broken; a read that fails
 *      reports available: false + reason, never a fabricated "all
 *      clear". A device that reads fine is reported fine — never
 *      invent a problem to fill the list.
 *   2. GUIDE — guideFor() turns one problem device into ordered steps:
 *      the simple checks first (cable, port, power), then the fixes
 *      repair.fixesFor() offers, in safest-first order, then a final
 *      honest verdict (e.g. "if it fails on another PC too, the device
 *      itself is likely faulty"). Manual steps are labelled manual;
 *      fix steps carry the fix object so the renderer can run it
 *      through the existing repair:run-fix path (confirm dialog +
 *      snapshot first, as before).
 *
 * Settings-free by design: the toggle check lives at the IPC layer
 * (main.js), not here. diagnoseCentre() reuses repair.diagnose() for
 * the problem-device list instead of duplicating that query.
 */

const { execFile } = require('child_process');
const repair = require('./repair');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 60000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

/** Centre class -> Win32_PnPEntity PNPClass values that belong to it. */
const CLASS_MAP = {
  Bluetooth: ['Bluetooth'],
  USB: ['USB'],
  Audio: ['Media', 'AudioEndpoint'],
  Network: ['Net'],
  Display: ['Display'],
};
/** Centre class -> Windows service the class depends on (null: none). */
const CLASS_SERVICES = {
  Bluetooth: { name: 'bthserv', label: 'Bluetooth Support Service' },
  USB: null,
  Audio: { name: 'Audiosrv', label: 'Windows Audio' },
  Network: { name: 'Dhcp', label: 'DHCP Client' },
  Display: null,
};
const CLASS_ORDER = ['Bluetooth', 'USB', 'Audio', 'Network', 'Display'];

/**
 * Diagnose every class. Returns:
 *   { available, at, problems, bluetooth, usbHubs, classes, summary }
 * classes: { Bluetooth: { devices, service, verdict, notes }, ... }
 *   verdict: 'ok' | 'attention' | 'problem' | 'absent' | 'unknown'
 *   - 'ok': devices report no error and the service (if any) runs.
 *   - 'attention': nothing reports an error, but something looks off
 *     (e.g. a network adapter is up with no IP address) — worth a
 *     look, not a diagnosis.
 *   - 'problem': a device reports an error, or a service the class
 *     needs is stopped.
 *   - 'absent': no devices in this class at all — the PC has no such
 *     hardware. Not a problem.
 *   - 'unknown': the state could not be read.
 * A failed read anywhere returns available: false + reason.
 */
async function diagnoseCentre() {
  const at = new Date().toISOString();
  if (process.platform !== 'win32') {
    return { available: false, at, reason: 'Device & driver diagnostics read Windows Plug-and-Play state — they are not available on this platform.' };
  }
  // The problem-device list comes from repair.js — one source of truth.
  const base = await repair.diagnose();
  if (!base.available) return { available: false, at, reason: base.reason };

  const ps = `
$wanted = @('Bluetooth','USB','Media','AudioEndpoint','Net','Display')
$all = Get-CimInstance Win32_PnPEntity -ErrorAction Stop | Where-Object { $wanted -contains $_.PNPClass } | ForEach-Object {
  [PSCustomObject]@{ Name = $_.Name; DeviceID = $_.DeviceID; Class = $_.PNPClass; Status = $_.Status; ErrorCode = $_.ConfigManagerErrorCode }
}
$svcNames = @('bthserv','Audiosrv','Dhcp')
$svcs = @{}
foreach ($n in $svcNames) { $s = Get-Service -Name $n -ErrorAction SilentlyContinue; $svcs[$n] = if ($s) { $s.Status.ToString() } else { $null } }
$netUp = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $_.Name })
$netIp = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254*' } | ForEach-Object { $_.InterfaceAlias })
[PSCustomObject]@{ Devices = @($all); Services = $svcs; NetUp = @($netUp); NetWithIp = @($netIp) } | ConvertTo-Json -Depth 3 -Compress
`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 60000);
  if (err) return { available: false, at, reason: 'Could not read per-class device state: ' + err.message };
  let data = null;
  try { data = JSON.parse(stdout); } catch (e) {
    return { available: false, at, reason: 'Device data came back unreadable.' };
  }

  const allDevices = Array.isArray(data.Devices) ? data.Devices : [];
  const services = data.Services || {};
  const netUp = Array.isArray(data.NetUp) ? data.NetUp : [];
  const netWithIp = Array.isArray(data.NetWithIp) ? data.NetWithIp : [];

  const classes = {};
  for (const centre of CLASS_ORDER) {
    const wanted = CLASS_MAP[centre];
    const devices = allDevices
      .filter((d) => wanted.includes(d.Class))
      .map((d) => ({
        name: d.Name || '(unnamed device)',
        deviceId: d.DeviceID || null,
        pnpClass: d.Class || null,
        status: d.Status || null,
        errorCode: typeof d.ErrorCode === 'number' ? d.ErrorCode : null,
        ok: (d.ErrorCode === 0 || d.ErrorCode == null) && d.Status === 'OK',
      }));
    const svc = CLASS_SERVICES[centre];
    const service = svc
      ? { name: svc.name, label: svc.label, status: services[svc.name] || null, running: services[svc.name] === 'Running' }
      : null;
    const notes = [];
    let verdict = 'ok';
    if (!devices.length) {
      verdict = 'absent';
      notes.push(`No ${centre.toLowerCase()} hardware was found on this PC.`
        + (service ? ` The ${service.label} is installed${service.running ? ' and running' : ' but ' + String(service.status || 'not running').toLowerCase()} — with no hardware, it has nothing to drive.` : ''));
    } else {
      const broken = devices.filter((d) => !d.ok);
      if (broken.length) {
        verdict = 'problem';
        notes.push(`${broken.length} device${broken.length === 1 ? '' : 's'} report${broken.length === 1 ? 's' : ''} an error.`);
      }
      if (service && service.status == null) {
        notes.push(`The ${service.label} state could not be read.`);
        if (verdict === 'ok') verdict = 'unknown';
      } else if (service && !service.running) {
        verdict = 'problem';
        notes.push(`The ${service.label} is ${String(service.status || 'not running').toLowerCase()} — ${centre} cannot work while it is stopped. Restarting the service is a safe fix (no restart needed).`);
      }
      if (centre === 'Network' && verdict !== 'problem') {
        const noIp = netUp.filter((name) => !netWithIp.includes(name));
        if (netUp.length && noIp.length) {
          verdict = 'attention';
          notes.push(`Adapter${noIp.length === 1 ? '' : 's'} ${noIp.map((n) => '"' + n + '"').join(', ')} ${noIp.length === 1 ? 'is' : 'are'} up but ${noIp.length === 1 ? 'has' : 'have'} no IPv4 address — check the cable, the router, or whether DHCP is working. (A 169.254 address counts as no address.)`);
        } else if (!netUp.length && devices.length) {
          verdict = 'attention';
          notes.push('No network adapter is up right now — check the cable, Wi-Fi switch, or flight mode.');
        }
      }
      if (verdict === 'ok' && !notes.length) {
        notes.push(devices.length === 1 ? '1 device, reporting no error.' : `${devices.length} devices, all reporting no error.`);
        if (service) notes.push(`The ${service.label} is running.`);
      }
    }
    classes[centre] = { devices, service, verdict, notes };
  }

  const problemCount = base.problems.length;
  const verdictWords = CLASS_ORDER.map((c) => `${c}: ${classes[c].verdict}`).join(', ');
  const summary = (problemCount
    ? `${problemCount} problem device${problemCount === 1 ? '' : 's'} found. `
    : 'No problem devices found. ')
    + verdictWords + '.'
    + (base.bluetooth && base.bluetooth.service && base.bluetooth.service !== 'Running'
      ? ' The Bluetooth Support Service is not running.'
      : '');

  return {
    available: true,
    at,
    problems: base.problems,
    bluetooth: base.bluetooth,
    usbHubs: base.usbHubs,
    classes,
    summary,
  };
}

/** Manual first steps per category — the simple checks before any fix. */
function manualFirstSteps(problem) {
  const cat = problem.category || 'Other';
  const steps = {
    Bluetooth: 'Check the device has power and is in pairing range. If it connects by a USB dongle, try the dongle in a different USB port — a port that stopped working looks exactly like a broken device.',
    USB: 'Unplug the device and plug it into a different USB port. If it works in the other port, the first port (or its hub) is the problem, not the device.',
    Audio: 'Check the cable and the volume, and that the right output is picked in Settings > System > Sound. A device that reads fine but is not the default output looks broken when it is just not selected.',
    Network: 'Check the cable is clicked in (or Wi-Fi is on and flight mode is off), and that the router has power. Try another cable or another Wi-Fi network if you can.',
    Display: 'Check the monitor cable is seated at both ends and the monitor is on the right input. Try a different cable or port if you have one.',
    Other: 'If the device unplugs, try it in a different port. If it has power, check it is switched on.',
  };
  return steps[cat] || steps.Other;
}

/** Final honest verdict step per error code. */
function finalVerdictStep(problem) {
  const code = problem.errorCode;
  if (code === 43) return 'If the device fails on another PC too, the device itself is likely faulty — no driver fix will help, and replacing the device is the honest next step.';
  if (code === 14) return 'This device is waiting on a restart. Restart the PC when you are ready — nothing else will clear this error.';
  if (code === 28) return 'If the driver is not in the driver store, BamBoost cannot invent one: get it from the device vendor\u2019s own site, or let Windows Update find it (Settings > Windows Update).';
  if (code === 22) return 'The device was disabled, not broken. Enabling it (step above) is the whole fix.';
  if (code === 24 || code === 45 || code === 47) return 'Windows thinks this device is not connected. If it IS plugged in, the cable, port, or the device\u2019s own power is the problem — not the driver.';
  return 'If none of these steps help, the diagnosis above is what Windows reports — Device Manager will show the same error code. The Repair Centre log records everything tried, so a repair shop (or a later BamBoost check) starts from facts, not guesses.';
}

/**
 * Ordered step-by-step guide for one problem device. Pure.
 * `problem` is one entry from repair.diagnose().problems.
 * `fixes` is the array from repair.fixesFor(problem, rollbackInfo?)
 * (the renderer gets it from the existing repair:fixes-for channel).
 * Steps: [{ n, title, detail, action }] where action is null (a
 * manual step or a verdict), { type: 'fix', fix } (run through the
 * existing repair:run-fix path — confirm dialog + snapshot first),
 * or { type: 'manual', text }. Fix steps run in safest-first order:
 * enable, disable+re-enable, restart service, reinstall, reset hub,
 * roll back last (it removes the current driver).
 */
function guideFor(problem, fixes) {
  const p = problem || {};
  const list = Array.isArray(fixes) ? fixes : [];
  const byKind = (kind) => list.find((f) => f.kind === kind);
  const steps = [];
  let n = 0;
  const add = (title, detail, action) => { steps.push({ n: ++n, title, detail, action: action || null }); };

  add('Check the simple things first', manualFirstSteps(p), { type: 'manual', text: manualFirstSteps(p) });

  const enable = byKind('enable-device');
  if (enable) add('Enable the device', 'The device is disabled, not broken. This just switches it on.', { type: 'fix', fix: enable });
  const rescan = byKind('uninstall-rescan');
  if (rescan) add('Disable and re-enable the device', 'Switches the device off and back on so Windows redetects it. This does not uninstall the driver. A snapshot is taken first.', { type: 'fix', fix: rescan });
  const svc = byKind('restart-service');
  if (svc) add('Restart the Bluetooth service', 'Restarts the Bluetooth Support Service. No restart needed.', { type: 'fix', fix: svc });
  const reinstall = byKind('reinstall-driver');
  if (reinstall) add('Reinstall from the driver store', 'Asks Windows to reinstall the driver it already has. Safe — nothing is downloaded.', { type: 'fix', fix: reinstall });
  const hub = byKind('reset-usb-hub');
  if (hub) add('Reset the USB hub', 'Disables and re-enables the USB hubs. USB devices reconnect — a dongle that stopped responding often comes back.', { type: 'fix', fix: hub });
  const rollback = byKind('rollback-driver');
  if (rollback) add('Roll back the driver', rollback.note || 'Restores the previous driver — BamBoost checks the driver store first, and if no previous driver exists it says so instead of removing the current one. May need a restart.', { type: 'fix', fix: rollback });
  const disableBt = byKind('disable-bt-device');
  if (disableBt) add('Disable the Bluetooth device', 'Switches the device off in Device Manager. This does NOT remove the pairing — to fully remove it, use Settings > Bluetooth & devices, then pair it again.', { type: 'fix', fix: disableBt });

  if (!list.length) {
    add('No automatic fix for this error', 'BamBoost offers no automatic fix for this error code — the manual step above, and the verdict below, are what there is. Nothing will be changed on your PC.', null);
  }
  add('Still broken?', finalVerdictStep(p), { type: 'verdict', text: finalVerdictStep(p) });

  return {
    device: p.name || '(unnamed device)',
    deviceId: p.deviceId || null,
    category: p.category || 'Other',
    errorCode: p.errorCode != null ? p.errorCode : null,
    title: p.title || 'Device problem',
    detail: p.detail || '',
    likelyCause: p.likelyCause || '',
    steps,
  };
}

module.exports = { diagnoseCentre, guideFor, CLASS_ORDER, CLASS_MAP, CLASS_SERVICES };
