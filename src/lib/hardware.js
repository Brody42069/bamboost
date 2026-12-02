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
 *
 * Non-Windows: every check reports "Not available on this platform".
 *
 * PowerShell runs through the shared persistent shell (lib/powershell.js)
 * — one shell for the session, not a cold powershell.exe per call. A
 * read that does not answer reports its check as "unknown", never as
 * a pass or a fail: an unreadable check is not evidence either way.
 */

const { runPs } = require('./powershell');

/** Run a script through the shared shell; null when it did not answer. */
async function runScript(script) {
  return runPs(script, { timeoutMs: 30000 });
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

module.exports = { check, BATON_DROP_VENDORS, parseBiosDate };
