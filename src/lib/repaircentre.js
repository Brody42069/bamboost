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
 *      address. Two measured checks ride on top of that read:
 *      NETWORK gets a real DNS lookup (checkDns, via the system
 *      resolver) — but only when an adapter is up WITH an address, so
 *      "no DNS" is never confused with "no adapter"; AUDIO gets the
 *      real default playback device + mute state from the Windows
 *      Core Audio APIs (checkAudioOutput, via the shared PowerShell
 *      shell). A class with no errors reports OK; a class with no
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
const dns = require('dns');
const powershell = require('./powershell');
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

/** NCSI host — its whole purpose is connectivity probing. */
const DNS_CHECK_HOST = 'dns.msftncsi.com';
const DNS_CHECK_TIMEOUT_MS = 10000;

/**
 * A real DNS lookup, measured. `lookupFn` defaults to
 * dns.promises.lookup (the system resolver — a genuine resolution
 * attempt, not a guess) and is injectable for tests. Returns
 * { ok, host, address, family, ms } or { ok: false, host, ms, error }.
 * A failed lookup is a MEASURED failure: names did not resolve on
 * this PC right now. It never means "no adapter" — the caller only
 * runs this when an adapter is up WITH an IP address, so a failure
 * here is a DNS problem, not a missing connection.
 */
async function checkDns(lookupFn) {
  const lookup = lookupFn || dns.promises.lookup;
  const started = Date.now();
  try {
    const res = await Promise.race([
      lookup(DNS_CHECK_HOST),
      new Promise((_, reject) => setTimeout(() => reject(new Error('DNS lookup timed out after 10 seconds')), DNS_CHECK_TIMEOUT_MS)),
    ]);
    return { ok: true, host: DNS_CHECK_HOST, address: (res && res.address) || null, family: (res && res.family) || null, ms: Date.now() - started };
  } catch (e) {
    return { ok: false, host: DNS_CHECK_HOST, ms: Date.now() - started, error: (e && e.message) || 'DNS lookup failed' };
  }
}

/**
 * Pure verdict for a measured DNS result. Only called when an adapter
 * is up with an IP (see checkDns) — a failure there means browsing
 * will fail even though the connection looks up, so it is a problem,
 * not an "attention". A success is just a note, never a claim that
 * the whole internet works: DNS resolving is one check, not a
 * guarantee about the router or the ISP.
 */
function dnsVerdict(dnsCheck) {
  if (!dnsCheck) return { downgrade: null, note: null };
  if (dnsCheck.ok) {
    return { downgrade: null, note: `DNS lookup OK — ${dnsCheck.host} resolved to ${dnsCheck.address || 'an address'} in ${dnsCheck.ms} ms.` };
  }
  return { downgrade: 'problem', note: `DNS lookup failed (${dnsCheck.error}) — the adapter is up and has an address, but names do not resolve. Check the DNS server in the adapter settings, or the router's DNS. Browsing will fail even though the connection looks up.` };
}

/**
 * Default playback device + mute state, from the real Windows audio
 * APIs (Core Audio: MMDeviceEnumerator / IAudioEndpointVolume), via
 * a small C# probe compiled once in the shared PowerShell shell.
 * The C# returns one pipe-separated line — "OK|id|state|muted|
 * muteKnown|volume" or "ERR|message" — so no JSON has to be escaped
 * through two languages; PowerShell splits it and reads the friendly
 * name from the MMDevices registry key for that device id.
 * The Add-Type is guarded exactly as powershell.js requires, so
 * repeat calls reuse the compiled type instead of redefining it.
 * Returns { available, name, deviceId, state, muted, volumePct } or
 * { available: false, reason }. Unreadable is unknown, never "ok":
 * a failed probe says the output could not be checked, and the
 * device/service evidence still stands on its own.
 * `runPsFn` defaults to powershell.runPs and is injectable for tests.
 */
const AUDIO_PROBE_CS = `
using System;
using System.Runtime.InteropServices;
public static class BamAudioProbe {
  [ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")]
  private class MMDeviceEnumerator { }
  [Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  private interface IMMDeviceEnumerator {
    [PreserveSig] int EnumAudioEndpoints(int dataFlow, int dwStateMask, out IntPtr ppDevices);
    [PreserveSig] int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice ppDevice);
  }
  [Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  private interface IMMDevice {
    [PreserveSig] int Activate(ref Guid iid, uint dwClsCtx, IntPtr pActivationParams, out IAudioEndpointVolume ppInterface);
    [PreserveSig] int OpenPropertyStore(int stgmAccess, out IntPtr ppProperties);
    [PreserveSig] int GetId(out string ppstrId);
    [PreserveSig] int GetState(out int pdwState);
  }
  [Guid("5CDF2C82-841E-4546-9722-0CF74078229A"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  private interface IAudioEndpointVolume {
    [PreserveSig] int RegisterControlChangeNotify(IntPtr pNotify);
    [PreserveSig] int UnregisterControlChangeNotify(IntPtr pNotify);
    [PreserveSig] int GetChannelCount(out uint pnChannelCount);
    [PreserveSig] int SetMasterVolumeLevel(float fLevelDB, ref Guid pguidEventContext);
    [PreserveSig] int SetMasterVolumeLevelScalar(float fLevel, ref Guid pguidEventContext);
    [PreserveSig] int GetMasterVolumeLevel(out float pfLevelDB);
    [PreserveSig] int GetMasterVolumeLevelScalar(out float pfLevel);
    [PreserveSig] int SetChannelVolumeLevel(uint nChannel, float fLevelDB, ref Guid pguidEventContext);
    [PreserveSig] int SetChannelVolumeLevelScalar(uint nChannel, float fLevel, ref Guid pguidEventContext);
    [PreserveSig] int GetChannelVolumeLevel(uint nChannel, out float pfLevelDB);
    [PreserveSig] int GetChannelVolumeLevelScalar(uint nChannel, out float pfLevel);
    [PreserveSig] int SetMute(bool bMute, ref Guid pguidEventContext);
    [PreserveSig] int GetMute(out bool pbMute);
    [PreserveSig] int GetVolumeStepInfo(out uint pnStep, out uint pnStepCount);
    [PreserveSig] int VolumeStepUp(ref Guid pguidEventContext);
    [PreserveSig] int VolumeStepDown(ref Guid pguidEventContext);
    [PreserveSig] int QueryHardwareSupport(out uint pdwHardwareSupportMask);
  }
  public static string Probe() {
    try {
      var enumerator = (IMMDeviceEnumerator)new MMDeviceEnumerator();
      IMMDevice device;
      int hr = enumerator.GetDefaultAudioEndpoint(0, 1, out device);
      if (hr != 0 || device == null) return "ERR|No default playback device was found.";
      string id = null;
      device.GetId(out id);
      int state = 0;
      device.GetState(out state);
      Guid iid = typeof(IAudioEndpointVolume).GUID;
      IAudioEndpointVolume vol = null;
      hr = device.Activate(ref iid, 23, IntPtr.Zero, out vol);
      bool muted = false;
      bool muteKnown = false;
      float level = -1;
      if (hr == 0 && vol != null) {
        bool m = false;
        if (vol.GetMute(out m) == 0) { muted = m; muteKnown = true; }
        float l = 0;
        if (vol.GetMasterVolumeLevelScalar(out l) == 0) level = l;
      }
      return "OK|" + (id ?? "") + "|" + state + "|" + (muted ? "1" : "0") + "|" + (muteKnown ? "1" : "0") + "|" + level.ToString(System.Globalization.CultureInfo.InvariantCulture);
    } catch (System.Exception ex) {
      return "ERR|" + ex.Message;
    }
  }
}
`;

function audioProbeScript() {
  return `$cs = @'
${AUDIO_PROBE_CS}
'@
if (-not ([System.Management.Automation.PSTypeName]'BamAudioProbe').Type) {
  Add-Type -TypeDefinition $cs
}
$raw = [BamAudioProbe]::Probe()
$parts = $raw.Split('|', 6)
if ($parts[0] -eq 'OK' -and $parts.Count -ge 6) {
  $id = $parts[1]
  $name = $null
  if ($id) {
    $propPath = "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render\\$id\\Properties"
    $name = (Get-ItemProperty -Path $propPath -ErrorAction SilentlyContinue).'{a45c254e-df1c-4efd-8020-67d146a850e0},2'
  }
  [PSCustomObject]@{ ok = $true; id = $id; name = $name; state = [int]$parts[2]; muted = ($parts[3] -eq '1'); muteKnown = ($parts[4] -eq '1'); volume = [float]$parts[5]; error = $null } | ConvertTo-Json -Compress
} else {
  $msg = if ($parts.Count -ge 2) { ($parts[1..($parts.Count-1)] -join '|') } else { 'Audio probe returned no result.' }
  [PSCustomObject]@{ ok = $false; id = $null; name = $null; state = $null; muted = $null; muteKnown = $false; volume = $null; error = $msg } | ConvertTo-Json -Compress
}
`;
}

async function checkAudioOutput(runPsFn) {
  const runPs = runPsFn || powershell.runPs;
  let out = null;
  try { out = await runPs(audioProbeScript(), { timeoutMs: 30000 }); } catch (e) { out = null; }
  if (out == null) return { available: false, reason: 'The audio check could not run — PowerShell did not answer.' };
  let data = null;
  try { data = JSON.parse(out); } catch (e) {
    return { available: false, reason: 'Audio data came back unreadable.' };
  }
  if (!data || !data.ok) {
    return { available: false, reason: (data && data.error) || 'No default playback device was found.' };
  }
  return {
    available: true,
    name: data.name || null,
    deviceId: data.id || null,
    state: typeof data.state === 'number' ? data.state : null,
    muted: data.muteKnown ? !!data.muted : null,
    volumePct: (typeof data.volume === 'number' && data.volume >= 0) ? Math.round(data.volume * 100) : null,
  };
}

/**
 * Pure verdict for a measured audio-output check.
 * Returns { downgrade, note } — downgrade is null (no change to the
 * class verdict, just a note), 'attention', or 'problem'. A failed
 * probe never downgrades anything: unreadable is unknown, and the
 * device/service evidence stands on its own.
 *   - default device not active (disabled / not present / unplugged)
 *     -> problem: sound has nowhere to go.
 *   - default device muted -> attention: everything works, it is
 *     just switched off.
 *   - otherwise -> a note naming the default device, its volume and
 *     its mute state (or that the mute state could not be read).
 */
function audioVerdict(audio) {
  if (!audio || !audio.available) {
    return { downgrade: null, note: 'Default playback device could not be checked: ' + ((audio && audio.reason) || 'unknown error') + ' The devices and service above are still what Windows reports.' };
  }
  const name = audio.name || audio.deviceId || 'unnamed device';
  if (audio.state !== 1) {
    const stateWord = { 2: 'disabled', 4: 'not present', 8: 'unplugged' }[audio.state]
      || ('in state ' + String(audio.state));
    return { downgrade: 'problem', note: `Default playback device "${name}" is ${stateWord} — sound has nowhere to go. Check the cable, or pick a working output in Settings > System > Sound.` };
  }
  if (audio.muted === true) {
    return { downgrade: 'attention', note: `Default playback device "${name}" is muted — sound is fine, it is just switched off. Unmute it in Settings > System > Sound or the volume mixer.` };
  }
  const vol = audio.volumePct != null ? ` (volume ${audio.volumePct}%)` : '';
  const muteNote = audio.muted === null ? ', mute state could not be read' : ', not muted';
  return { downgrade: null, note: `Default playback device: "${name}"${vol}${muteNote}.` };
}

/** Verdict severity, for applying a downgrade only when it is worse than the verdict the devices already earned. */
const VERDICT_SEVERITY = { ok: 0, absent: 0, unknown: 1, attention: 2, problem: 3 };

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

  // Real connectivity, measured: a DNS lookup — but only when an
  // adapter is up WITH an address. Without that, a failed lookup
  // would blame DNS for a missing connection; the "no adapter" /
  // "no IP" notes below already cover those cases honestly.
  const upWithIp = netUp.filter((name) => netWithIp.includes(name));
  const dnsCheck = upWithIp.length ? await checkDns() : null;
  // Real audio output, measured: only when audio hardware exists at
  // all — with no audio devices the class is 'absent' and there is
  // nothing to probe.
  const hasAudioHardware = allDevices.some((d) => CLASS_MAP.Audio.includes(d.Class));
  const audioCheck = hasAudioHardware ? await checkAudioOutput() : null;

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
      // Measured DNS result (only ran when an adapter is up with an
      // IP — see above). A failure downgrades to 'problem' only when
      // the devices had not already earned a worse verdict.
      if (centre === 'Network' && dnsCheck) {
        const dv = dnsVerdict(dnsCheck);
        if (dv.note) notes.push(dv.note);
        if (dv.downgrade && (VERDICT_SEVERITY[dv.downgrade] || 0) > (VERDICT_SEVERITY[verdict] || 0)) verdict = dv.downgrade;
      }
      // Measured audio-output result (only ran when audio hardware
      // exists). Same rule: a downgrade only applies when it is worse
      // than the verdict the devices already earned; a failed probe
      // never downgrades anything — its note says so.
      if (centre === 'Audio' && audioCheck) {
        const av = audioVerdict(audioCheck);
        if (av.note) notes.push(av.note);
        if (av.downgrade && (VERDICT_SEVERITY[av.downgrade] || 0) > (VERDICT_SEVERITY[verdict] || 0)) verdict = av.downgrade;
      }
      if (verdict === 'ok' && !notes.length) {
        notes.push(devices.length === 1 ? '1 device, reporting no error.' : `${devices.length} devices, all reporting no error.`);
        if (service) notes.push(`The ${service.label} is running.`);
      }
    }
    classes[centre] = { devices, service, verdict, notes };
    // The measured checks ride on their class entry so the renderer
    // (and the coordinator) can show the raw numbers, not just the
    // note: classes.Network.dns, classes.Audio.audio.
    if (centre === 'Network' && dnsCheck) classes[centre].dns = dnsCheck;
    if (centre === 'Audio' && audioCheck) classes[centre].audio = audioCheck;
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

module.exports = { diagnoseCentre, guideFor, checkDns, dnsVerdict, checkAudioOutput, audioVerdict, audioProbeScript, CLASS_ORDER, CLASS_MAP, CLASS_SERVICES, DNS_CHECK_HOST };
