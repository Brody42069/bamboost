'use strict';
/**
 * hardware.js — Hardware trust check (AI Threat Shield #8).
 *
 * One screen showing the hardware root of trust: TPM 2.0 present,
 * Secure Boot on, HVCI on, VBS isolating security functions, firmware
 * version — and whether ENFORCEMENT is actually active, not just
 * whether a patch is installed.
 *
 * Why this matters: BlackX worked in 2026 because a patch was
 * installed but its enforcement was never deployed. The checkbox
 * looked done and wasn't. That is a BamBoost-shaped problem: verify,
 * don't assume. Microsoft's own Defender for Endpoint now ships
 * "AI-Readiness" recommendations for exactly these four items
 * (TPM 2.0, VBS, HVCI, LAPS) — the industry agrees they matter, and
 * no consumer program shows them in plain English.
 *
 * What BamBoost checks (Windows only, PowerShell + WMI + registry):
 *  - TPM: Get-Tpm (present / ready / enabled) + Win32_Tpm SpecVersion
 *    (2.0 or not).
 *  - Secure Boot: Confirm-SecureBootUEFI — True means the boot chain
 *    is verified; errors on non-UEFI machines (reported honestly).
 *  - HVCI: registry ...\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled
 *    (configured) AND Win32_DeviceGuard.SecurityServicesRunning bit 2
 *    (actually running). Configured-but-not-running is flagged as
 *    "installed but not enforcing" — the BlackX pattern.
 *  - VBS: Win32_DeviceGuard.VirtualizationBasedSecurityStatus
 *    (0 = not enabled, 1 = enabled but not running, 2 = enabled and
 *    running).
 *  - Firmware: Win32_BIOS manufacturer + version + release date,
 *    checked against the Baton Drop family (CVE-2022-21894 — InsydeH2O
 *    firmware with a release date before the 2022 fix). A match is a
 *    SIGN ("may be affected — check with your vendor"), never a
 *    verdict, because the exact affected versions are vendor-specific.
 *  - LAPS: an enterprise feature — not applicable to a home PC, and
 *    the UI says so rather than showing a red X for something that
 *    was never meant to be there.
 *  - BitLocker / Device Encryption: Get-BitLockerVolume for every
 *    fixed drive — ProtectionStatus 1 is on, 0 is installed-but-off,
 *    and a missing cmdlet means BitLocker is not installed on this
 *    PC at all. Same enforcement-vs-installed logic as the rest of
 *    this screen: encryption is never reported as on when it cannot
 *    be read. (Home edition reports Device Encryption through the
 *    same cmdlet when the hardware supports it.)
 *  - Firmware updates: firmwareUpdateCheck() asks Windows Update
 *    itself (Microsoft.Update.Session COM search) whether the vendor
 *    has published a firmware update for this PC — an honest "your
 *    vendor says an update exists" beats the Baton Drop date
 *    heuristic. It is a SLOW one-shot query (up to 2 minutes), so it
 *    runs in its own powershell.exe, never in the shared shell, and
 *    only when the user asks for it — never on a schedule and never
 *    inside check(). If Windows Update does not answer, the result is
 *    "unknown", never an invented update. A vendor support-page link
 *    is included either way, for updates published outside Windows
 *    Update.
 *
 * Non-Windows: every check reports "Not available on this platform".
 *
 * PowerShell runs through the shared persistent shell (lib/powershell.js)
 * — one shell for the session, not a cold powershell.exe per call. A
 * read that does not answer reports its check as "unknown", never as
 * a pass or a fail: an unreadable check is not evidence either way.
 */

const { execFile } = require('child_process');
const { runPs } = require('./powershell');

/** Run a script through the shared shell; null when it did not answer. */
async function runScript(script) {
  return runPs(script, { timeoutMs: 30000 });
}

/**
 * One deliberate one-shot powershell.exe — used ONLY for the firmware
 * update check. The Windows Update COM search is slow (tens of seconds
 * to ~2 minutes) and must never run inside the shared shell, where it
 * would block every other read behind it, and never on a loop. Returns
 * stdout, or null when PowerShell did not answer within the timeout.
 * Never throws.
 */
function runOneShotPs(script, timeoutMs) {
  return new Promise((resolve) => {
    if (process.platform !== 'win32') return resolve(null);
    execFile('powershell', ['-NoProfile', '-Command', script],
      { windowsHide: true, timeout: timeoutMs || 120000 }, (err, stdout) => {
        resolve(err ? null : (stdout || ''));
      });
  });
}

/** Vendor support page for BIOS/firmware updates, from a manufacturer string. Null when the vendor is not recognised — the caller says so instead of linking nowhere. */
function vendorSupportUrl(manufacturer) {
  const m = (manufacturer || '').toLowerCase();
  if (m.includes('lenovo')) return 'https://support.lenovo.com';
  if (m.includes('hewlett') || m.includes('hp inc') || m === 'hp') return 'https://support.hp.com';
  if (m.includes('dell')) return 'https://www.dell.com/support';
  if (m.includes('asus')) return 'https://www.asus.com/support';
  if (m.includes('acer')) return 'https://www.acer.com/support';
  if (m.includes('msi')) return 'https://www.msi.com/support';
  if (m.includes('microsoft')) return 'https://support.microsoft.com/surface';
  if (m.includes('samsung')) return 'https://www.samsung.com/support';
  if (m.includes('gigabyte')) return 'https://www.gigabyte.com/Support';
  if (m.includes('toshiba') || m.includes('dynabook')) return 'https://support.dynabook.com';
  return null;
}

/**
 * Pure builder: the BitLocker / Device Encryption check from the
 * Get-BitLockerVolume data check() read. Distinguishes "not installed"
 * (the cmdlet does not exist on this PC), "installed but off"
 * (ProtectionStatus 0 on a fixed drive) and "on" (ProtectionStatus 1).
 * A volume still encrypting (under 100%) is "warn", not "good"; a
 * volume whose status cannot be read is "unknown", never "on".
 * Removable drives are not scored — only the OS + fixed data drives.
 */
function buildBitLockerCheck(info) {
  const base = { id: 'bitlocker', name: 'BitLocker / Device Encryption' };
  const vols = info.BitLockerVolumes == null
    ? null
    : Array.isArray(info.BitLockerVolumes) ? info.BitLockerVolumes : [info.BitLockerVolumes];
  if (vols == null) {
    const err = (info.BitLockerError || '').toString();
    const notInstalled = /not recognized|command .* not found|module .* could not be loaded/i.test(err);
    return {
      ...base,
      state: 'unknown',
      detail: notInstalled
        ? 'BitLocker is not installed on this PC — the BitLocker commands are not available (Windows 11 Home without Device Encryption, or the feature is not installed). There is nothing to switch on, and BamBoost will not pretend otherwise.'
        : 'BitLocker / Device Encryption state could not be read (' + (err || 'unknown error') + '). That is not evidence encryption is off — the read itself failed.',
      evidence: { installed: notInstalled ? false : null, volumes: null, error: err || null },
    };
  }
  if (vols.length === 0) {
    return {
      ...base,
      state: 'unknown',
      detail: 'BitLocker answered but reported no volumes, so BamBoost cannot tell whether any drive is encrypted.',
      evidence: { installed: true, volumes: [] },
    };
  }
  const fixed = vols.filter((v) => {
    const t = String(v.VolumeType || '').toLowerCase();
    return t === 'operatingsystem' || t === 'fixeddata' || t === 'fixed';
  });
  const scored = fixed.length ? fixed : vols;
  const evidenceVols = scored.map((v) => ({
    mount: v.MountPoint != null ? String(v.MountPoint) : null,
    type: v.VolumeType != null ? String(v.VolumeType) : null,
    protection: v.ProtectionStatus == null ? null : Number(v.ProtectionStatus),
    percent: v.EncryptionPercentage == null ? null : Number(v.EncryptionPercentage),
    locked: v.LockStatus != null ? String(v.LockStatus) : null,
  }));
  const off = evidenceVols.filter((v) => v.protection === 0);
  const on = evidenceVols.filter((v) => v.protection === 1);
  const unknown = evidenceVols.filter((v) => v.protection !== 0 && v.protection !== 1);
  const encrypting = on.filter((v) => v.percent != null && v.percent < 100);
  const describe = (v) => (v.mount || 'drive') + (v.percent != null ? ' (' + v.percent + '% encrypted)' : '');
  if (off.length > 0) {
    return {
      ...base,
      state: 'bad',
      detail: 'Drive encryption is OFF on ' + off.map(describe).join(', ') + ' — the drives are readable by anyone who takes them out of this PC. Switch it on in Settings > Privacy & security > Device encryption (Home) or Settings > Privacy & security > BitLocker (Pro).'
        + (on.length ? ' Encrypted already: ' + on.map(describe).join(', ') + '.' : '')
        + (unknown.length ? ' Could not be read: ' + unknown.map(describe).join(', ') + '.' : ''),
      evidence: { installed: true, volumes: evidenceVols },
    };
  }
  if (unknown.length > 0 && on.length === 0) {
    return {
      ...base,
      state: 'unknown',
      detail: 'BitLocker answered, but the protection state of ' + unknown.map(describe).join(', ') + ' could not be read — BamBoost will not report encryption as on when it cannot be read.',
      evidence: { installed: true, volumes: evidenceVols },
    };
  }
  if (encrypting.length > 0) {
    return {
      ...base,
      state: 'warn',
      detail: 'Drive encryption is ON but still encrypting on ' + encrypting.map(describe).join(', ') + ' — the drive is not fully protected yet. Leave the PC on until it reaches 100%.',
      evidence: { installed: true, volumes: evidenceVols },
    };
  }
  return {
    ...base,
    state: 'good',
    detail: 'Drive encryption is ON for ' + on.map(describe).join(', ') + ' — the contents are unreadable without this PC\u2019s unlock.'
      + (unknown.length ? ' Could not be read: ' + unknown.map(describe).join(', ') + '.' : ''),
    evidence: { installed: true, volumes: evidenceVols },
  };
}

/**
 * Ask Windows Update whether the vendor has published a firmware
 * update for this PC. SLOW one-shot (see runOneShotPs) — call it only
 * from a button the user taps, never on a schedule and never inside
 * check(). The COM search lists pending updates; firmware ones are
 * the ones whose title or category mentions firmware, and their titles
 * name the vendor ("Lenovo Ltd. - Firmware - ..."), so a hit is
 * literally the vendor saying an update exists. No hit means no
 * firmware update published THROUGH Windows Update — the vendor may
 * still offer one on its support site, and the result links there.
 * If Windows Update does not answer, the result is "unknown".
 */
async function firmwareUpdateCheck() {
  if (process.platform !== 'win32') {
    return { available: false, reason: 'Firmware update checks read Windows Update — they are not available on this platform.' };
  }
  const ps = `
$out = @{ searched = $false; updates = @(); error = $null }
try { $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop; $out.BiosManufacturer = $bios.Manufacturer; $out.BiosVersion = $bios.SMBIOSBIOSVersion; $out.BiosDate = $bios.ReleaseDate } catch { $out.BiosError = $_.Exception.Message }
try { $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop; $out.SystemManufacturer = $cs.Manufacturer; $out.SystemModel = $cs.Model } catch { $out.SystemManufacturer = $null; $out.SystemModel = $null }
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $result = $searcher.Search("IsInstalled=0")
  $out.searched = $true
  foreach ($u in $result.Updates) {
    $title = [string]$u.Title
    $cats = @($u.Categories | ForEach-Object { [string]$_.Name })
    if ($title -match 'firmware' -or ($cats -match 'firmware')) {
      $out.updates += @{ title = $title; categories = $cats }
    }
  }
} catch { $out.error = $_.Exception.Message }
$out | ConvertTo-Json -Depth 3 -Compress
`;
  const stdout = await runOneShotPs(ps, 120000);
  if (stdout == null) {
    return { available: false, reason: 'Windows Update did not answer within 2 minutes — the firmware check could not run. Try again later; nothing was changed.' };
  }
  let info = {};
  try { info = JSON.parse(stdout); } catch (e) {
    return { available: false, reason: 'The firmware update check came back unreadable.' };
  }
  const biosDate = parseBiosDate(info.BiosDate);
  const vendor = info.SystemManufacturer || info.BiosManufacturer || null;
  const supportUrl = vendorSupportUrl(vendor);
  const currentBios = {
    manufacturer: info.BiosManufacturer || null,
    version: info.BiosVersion || null,
    releaseDate: biosDate ? biosDate.toISOString().slice(0, 10) : null,
    systemManufacturer: info.SystemManufacturer || null,
    systemModel: info.SystemModel || null,
  };
  if (!info.searched) {
    return {
      available: false,
      reason: 'Windows Update could not be searched (' + (info.error || 'unknown error') + '). BamBoost cannot say whether a firmware update exists — the vendor source did not answer.',
      currentBios, vendor, vendorSupportUrl: supportUrl,
    };
  }
  const updates = Array.isArray(info.updates) ? info.updates : [];
  if (updates.length > 0) {
    return {
      available: true,
      status: 'update-available',
      updates: updates.map((u) => ({ title: String(u.title || ''), categories: Array.isArray(u.categories) ? u.categories.map(String) : [] })),
      currentBios, vendor, vendorSupportUrl: supportUrl,
      detail: 'Your vendor has published a firmware update through Windows Update: ' + updates.map((u) => '"' + u.title + '"').join('; ') + '. Install it from Settings > Windows Update.',
    };
  }
  return {
    available: true,
    status: 'up-to-date',
    updates: [],
    currentBios, vendor, vendorSupportUrl: supportUrl,
    detail: 'Windows Update lists no firmware update for this PC (current firmware ' + (info.BiosVersion || 'unknown version') + (biosDate ? ', released ' + biosDate.toISOString().slice(0, 10) : '') + '). That only covers updates published through Windows Update — your vendor may still offer one on its support site' + (supportUrl ? ': ' + supportUrl + '.' : ' (BamBoost could not identify the vendor from this PC).'),
  };
}

/**
 * Honest one-line summary strings for the Monday Threat Intel Digest.
 * Pure: takes the stored check result (store.data.lastHardwareCheck,
 * or null when no check has run yet) and returns lines of text. The
 * coordinator wires these into the digest — threatdigest.js itself is
 * not touched. Never invents a finding: no check means it says so.
 */
function auditDigestLines(last) {
  if (!last || typeof last !== 'object') {
    return ['Hardware trust: no check has run yet — open the Security page to run it.'];
  }
  if (last.available === false) {
    return ['Hardware trust: could not be read — ' + (last.reason || 'unknown error') + '.'];
  }
  const checks = Array.isArray(last.checks) ? last.checks : [];
  const bad = checks.filter((c) => c.state === 'bad' || c.state === 'warn');
  const lines = [];
  if (bad.length === 0) {
    lines.push('Hardware trust: TPM 2.0, Secure Boot, HVCI, VBS and drive encryption all check out.');
  } else {
    lines.push('Hardware trust: ' + bad.map((c) => c.name).join(', ') + ' need' + (bad.length === 1 ? 's' : '') + ' attention — see the Security page.');
  }
  const bitlocker = checks.find((c) => c.id === 'bitlocker');
  if (bitlocker) {
    if (bitlocker.state === 'good') lines.push('Drive encryption (BitLocker / Device Encryption) is on.');
    else if (bitlocker.state === 'unknown' && bitlocker.evidence && bitlocker.evidence.installed === false) lines.push('Drive encryption: BitLocker is not installed on this PC.');
    else if (bitlocker.state === 'unknown') lines.push('Drive encryption: state could not be read.');
  }
  return lines;
}

/** Vendors known to ship InsydeH2O-based firmware (Baton Drop family). */
const BATON_DROP_VENDORS = ['lenovo', 'hp', 'hewlett', 'fujitsu', 'toshiba', 'dynabook', 'insyde'];

/**
 * Parse a BIOS release date into a real Date, or null if it cannot be read.
 *
 * WMI/CIM dates arrive in shapes `new Date()` cannot parse, which used to
 * make this whole check throw (an Invalid Date is truthy, so
 * `toISOString()` threw a RangeError):
 *  - PowerShell `ConvertTo-Json` serialises a DateTime as "/Date(ms)/"
 *    (ms since the Unix epoch, UTC; an optional "+0000"-style offset may
 *    follow the number).
 *  - A raw WMI datetime string: "yyyymmddhhmmss.mmmmmm+uuu"
 *    (e.g. "20210115000000.000000+000").
 *  - A plain ISO string, or a bare millisecond number.
 * Anything else returns null — never an Invalid Date — so callers can
 * honestly report "release date unknown" instead of crashing.
 */
function parseBiosDate(value) {
  if (value == null || value === '') return null;
  if (typeof value === 'number' && Number.isFinite(value)) {
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  const s = String(value).trim();
  // "/Date(1609459200000)/" or "/Date(1609459200000+0000)/".
  let m = /^\/Date\((-?\d+)(?:[+-]\d{4})?\)\/$/.exec(s);
  if (m) {
    const d = new Date(parseInt(m[1], 10));
    return Number.isNaN(d.getTime()) ? null : d;
  }
  // N14: validate the ranges before building the date. The old code
  // handed the parts straight to Date.UTC / new Date, which ROLL OVER
  // out-of-range values instead of failing — month 13 became January
  // of the next year, Feb 30 became March 2 — so an impossible date
  // read as a real one. Anything out of range is now null.
  const daysInMonth = (y, mo) => [31, ((y % 4 === 0 && y % 100 !== 0) || y % 400 === 0) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  const inRange = (y, mo, d, h, mi, se) =>
    mo >= 1 && mo <= 12 && d >= 1 && d <= daysInMonth(y, mo) && h >= 0 && h <= 23 && mi >= 0 && mi <= 59 && se >= 0 && se <= 59;
  // Raw WMI datetime: "20210115000000.000000+000" (fraction + offset optional).
  m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?(?:[+-]\d+)?$/.exec(s);
  if (m) {
    const [y, mo, d, h, mi, se] = m.slice(1).map(Number);
    if (!inRange(y, mo, d, h, mi, se)) return null;
    return new Date(Date.UTC(y, mo - 1, d, h, mi, se));
  }
  // ISO string: validate the parts the same way (new Date rolls Feb 30
  // over to March 2 too), then build it directly.
  m = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/.exec(s);
  if (m) {
    const y = +m[1], mo = +m[2], d = +m[3], h = m[4] != null ? +m[4] : 0, mi = m[5] != null ? +m[5] : 0, se = m[6] != null ? +m[6] : 0;
    if (!inRange(y, mo, d, h, mi, se)) return null;
    const parsed = new Date(s);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
  }
  // Anything else Date understands.
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? null : d;
}

async function check() {
  if (process.platform !== 'win32') {
    return { available: false, reason: 'Hardware trust checks read Windows firmware and security state — they are not available on this platform.' };
  }
  const ps = `
$out = @{}
try { $t = Get-Tpm -ErrorAction Stop; $out.TpmPresent = $t.TpmPresent; $out.TpmReady = $t.TpmReady; $out.TpmEnabled = $t.TpmEnabled; $out.TpmActivated = $t.TpmActivated } catch { $out.TpmError = $_.Exception.Message }
try { $s = (Get-CimInstance -Namespace root/cimv2/security/microsofttpm -ClassName Win32_Tpm -ErrorAction Stop).SpecVersion; $out.TpmSpec = $s } catch { $out.TpmSpec = $null }
try { $out.SecureBoot = Confirm-SecureBootUEFI -ErrorAction Stop } catch { $out.SecureBootError = $_.Exception.Message }
try { $dg = Get-CimInstance Win32_DeviceGuard -ErrorAction Stop; $out.VbsStatus = $dg.VirtualizationBasedSecurityStatus; $out.SecurityServicesRunning = $dg.SecurityServicesRunning; $out.SecurityServicesConfigured = $dg.SecurityServicesConfigured } catch { $out.DeviceGuardError = $_.Exception.Message }
try { $hvci = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity' -ErrorAction Stop).Enabled; $out.HvciConfigured = $hvci } catch { $out.HvciConfigured = $null }
try { $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop; $out.BiosManufacturer = $bios.Manufacturer; $out.BiosVersion = $bios.SMBIOSBIOSVersion; $out.BiosDate = $bios.ReleaseDate } catch { $out.BiosError = $_.Exception.Message }
try { $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop; $out.SystemManufacturer = $cs.Manufacturer; $out.SystemModel = $cs.Model } catch { $out.SystemManufacturer = $null; $out.SystemModel = $null }
try { $bl = @(Get-BitLockerVolume -ErrorAction Stop | Select-Object MountPoint, VolumeType, ProtectionStatus, EncryptionPercentage, LockStatus); $out.BitLockerVolumes = $bl } catch { $out.BitLockerError = $_.Exception.Message }
$out | ConvertTo-Json -Depth 2 -Compress
`;
  const stdout = await runScript(ps);
  if (stdout == null) return { available: false, reason: 'Could not read hardware trust state — PowerShell did not answer. Try again; if it keeps failing, restart BamBoost.' };
  let info = {};
  try { info = JSON.parse(stdout); } catch (e) {
    return { available: false, reason: 'Hardware trust data came back unreadable.' };
  }

  const checks = [];

  // TPM — a failed read is "unknown", not "no TPM": Get-Tpm throwing
  // (no permission, WMI error) says nothing about the chip.
  const tpmSpec = (info.TpmSpec || '').toString();
  const tpm2 = tpmSpec.split(',').some((v) => v.trim().startsWith('2.'));
  const tpmReadFailed = info.TpmPresent == null && info.TpmError;
  checks.push({
    id: 'tpm', name: 'TPM 2.0',
    state: tpmReadFailed ? 'unknown' : info.TpmPresent && tpm2 ? 'good' : info.TpmPresent ? 'warn' : 'bad',
    detail: tpmReadFailed
      ? 'TPM state could not be read (' + (info.TpmError || 'unknown error') + '). That is not evidence of a missing TPM — the read itself failed.'
      : info.TpmPresent
      ? 'TPM is present' + (tpm2 ? ' and is version 2.0' : ' but reports spec version "' + (tpmSpec || 'unknown') + '" — TPM 2.0 is what Windows 11 and modern security features expect') + (info.TpmReady ? ', ready and enabled.' : ', but it is not ready — check the BIOS/UEFI setting.')
      : 'No TPM was found. Some older PCs and custom builds have none; Windows 11 expects one.',
    evidence: { present: info.TpmPresent == null ? null : !!info.TpmPresent, ready: !!info.TpmReady, enabled: !!info.TpmEnabled, spec: tpmSpec || null },
  });

  // Secure Boot
  const sb = info.SecureBoot;
  checks.push({
    id: 'secureboot', name: 'Secure Boot',
    state: sb === true ? 'good' : sb === false ? 'bad' : 'unknown',
    detail: sb === true
      ? 'Secure Boot is on — the boot chain is verified before Windows starts.'
      : sb === false
        ? 'Secure Boot is OFF. Anything can boot this PC, including a tampered bootloader. Switch it on in your BIOS/UEFI settings (usually under Security or Boot).'
        : 'Secure Boot state could not be read (' + (info.SecureBootError || 'unknown error') + '). This usually means the PC boots in legacy BIOS mode, not UEFI — Secure Boot only exists on UEFI.',
    evidence: { on: sb === true ? true : sb === false ? false : null, error: info.SecureBootError || null },
  });

  // HVCI — configured vs actually running (the BlackX lesson).
  // When the running state cannot be read at all, a configured HVCI
  // is "unknown", not "configured but not running": the read failing
  // is not evidence that enforcement is off.
  const hvciConfigured = info.HvciConfigured === 1;
  const hvciRunning = info.SecurityServicesRunning != null && (info.SecurityServicesRunning & 2) === 2;
  const hvciRunningUnknown = info.SecurityServicesRunning == null;
  checks.push({
    id: 'hvci', name: 'HVCI (Memory Integrity)',
    state: hvciRunning ? 'good' : hvciConfigured && hvciRunningUnknown ? 'unknown' : hvciConfigured ? 'warn' : 'bad',
    detail: hvciRunning
      ? 'HVCI is on and actually running — unsigned kernel code cannot load.'
      : hvciConfigured && hvciRunningUnknown
        ? 'HVCI is configured on, but BamBoost could not read whether it is actually running (' + (info.DeviceGuardError || 'no running-state data') + '). That is the question that matters — check Windows Security > Device security > Core isolation to confirm it by hand.'
        : hvciConfigured
        ? 'HVCI is CONFIGURED but NOT RUNNING — the setting is on, the protection is not. This is exactly the BlackX pattern: a patch installed, enforcement never activated. Check Windows Security > Device security > Core isolation, or your BIOS virtualization setting (Intel VT-x / AMD-V must be on).'
        : 'HVCI is off. Switch it on in Windows Security > Device security > Core isolation > Memory integrity. It costs a small amount of gaming performance (about 5% in some tests) — that is the honest tradeoff.',
    evidence: { configured: hvciConfigured, running: hvciRunningUnknown ? null : hvciRunning },
  });

  // VBS
  const vbs = info.VbsStatus;
  checks.push({
    id: 'vbs', name: 'Virtualization-Based Security (VBS)',
    state: vbs === 2 ? 'good' : vbs === 1 ? 'warn' : vbs === 0 ? 'bad' : 'unknown',
    detail: vbs === 2
      ? 'VBS is enabled and running — security functions are isolated from the rest of Windows.'
      : vbs === 1
        ? 'VBS is enabled but NOT RUNNING — same story as HVCI: configured, not enforcing. Check your BIOS virtualization setting.'
        : vbs === 0
          ? 'VBS is off. It isolates security functions (like Credential Guard) from normal Windows. Switch it on in Windows Security > Device security > Core isolation.'
          : 'VBS state could not be read.',
    evidence: { status: vbs },
  });

  // Firmware / Baton Drop.
  const biosDate = parseBiosDate(info.BiosDate);
  const biosVendor = (info.BiosManufacturer || '').toLowerCase();
  const batonVendor = BATON_DROP_VENDORS.some((v) => biosVendor.includes(v));
  const batonOld = biosDate && biosDate.getTime() < new Date('2022-02-01').getTime();
  const batonSign = batonVendor && batonOld;
  checks.push({
    id: 'firmware', name: 'Firmware (BIOS/UEFI)',
    state: batonSign ? 'warn' : 'good',
    detail: 'Firmware ' + (info.BiosVersion || 'unknown version') + ' from ' + (info.BiosManufacturer || 'unknown vendor') + (biosDate ? ', released ' + biosDate.toISOString().slice(0, 10) : ', release date unknown') + '.'
      + (batonSign
        ? ' This firmware is from a vendor family affected by Baton Drop (CVE-2022-21894) and predates the 2022 fix — it MAY be vulnerable. That is a sign, not a verdict: only your vendor knows the exact affected versions. Check your vendor\u2019s support page for a BIOS update.'
        : ' No known-vulnerable firmware pattern matched.'),
    evidence: { manufacturer: info.BiosManufacturer || null, version: info.BiosVersion || null, releaseDate: biosDate ? biosDate.toISOString().slice(0, 10) : null, batonDropSign: !!batonSign },
  });

  // BitLocker / Device Encryption — same enforcement-vs-installed
  // logic as the rest of this screen: "not installed", "installed
  // but off" and "on" are three different answers, and an unreadable
  // state is never reported as on.
  checks.push(buildBitLockerCheck(info));

  const bad = checks.filter((c) => c.state === 'bad').length;
  const warn = checks.filter((c) => c.state === 'warn').length;
  const good = checks.filter((c) => c.state === 'good').length;
  return {
    available: true,
    checks,
    lapsNote: 'LAPS (Local Administrator Password Solution) is an enterprise feature for managed PCs — it does not apply to a home PC, so BamBoost does not score it.',
    summary: good + ' of ' + checks.length + ' hardware checks are good' + (warn ? ', ' + warn + ' need attention' : '') + (bad ? ', ' + bad + ' are off' : '') + '.',
    note: 'The point of this screen is enforcement, not installation: a protection that is configured but not running is flagged, not praised.',
  };
}

module.exports = { check, BATON_DROP_VENDORS, parseBiosDate, buildBitLockerCheck, vendorSupportUrl, firmwareUpdateCheck, auditDigestLines };
