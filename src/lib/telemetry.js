'use strict';
/**
 * telemetry.js — real system telemetry via the `systeminformation` package.
 *
 * Every function returns REAL measured values, or `null` with a `reason`
 * when the OS does not expose the metric. BamBoost NEVER invents a number:
 * the renderer shows "Not available" plus the reason in that case.
 *
 * systeminformation works on Windows, macOS and Linux, so the same code
 * runs on Brody's PC and on this Linux build machine.
 */

const os = require('os');
const si = require('systeminformation');

/**
 * TTL cache for telemetry reads (perf fix, 2026-11-27).
 *
 * The dashboard tick re-asked for the same slow data every 2 seconds —
 * Defender state, startup entries, disk layout, CPU model — and every
 * ask cold-started a powershell.exe. These reads barely change, so
 * each one now has a TTL matched to how fast it can honestly change:
 * static facts (CPU model, OS, graphics, system) 10 min, disks 60 s,
 * battery 30 s, network 5 s, process list 3 s, overview 1.5 s (just
 * long enough to dedupe the overview+score pair the renderer fires
 * back-to-back every tick — the live cadence stays 2 s).
 *
 * The cache stores the in-flight promise, so concurrent callers share
 * one read instead of each spawning their own. A null result or a
 * rejection is NEVER cached — the next caller retries for real instead
 * of reading "unknown" for the whole TTL. (A structured "no hardware"
 * answer, e.g. battery { hasBattery: false } with no reason, IS a real
 * measured answer and is cached for its TTL; a failed read returns
 * null instead, so "unknown" and "genuinely absent" never share a
 * shape.) Cached results are read-only: no caller mutates them.
 * A slow read that outlives its TTL may be replaced by a newer entry
 * while still in flight — the settle handler below only evicts the
 * entry if it is still THIS promise, so a late failure can never
 * evict a newer good read (or a newer in-flight read).
 */
const _ttlCache = new Map();
function cached(key, ttlMs, fn) {
  const now = Date.now();
  const hit = _ttlCache.get(key);
  if (hit && now - hit.at < ttlMs) return hit.promise;
  const promise = Promise.resolve().then(fn);
  _ttlCache.set(key, { at: now, promise });
  promise.then(
    (v) => { if (v == null && _ttlCache.get(key) && _ttlCache.get(key).promise === promise) _ttlCache.delete(key); },
    () => { if (_ttlCache.get(key) && _ttlCache.get(key).promise === promise) _ttlCache.delete(key); },
  );
  return promise;
}

/**
 * systeminformation's persistent PowerShell (perf fix, 2026-11-27).
 *
 * si 5.33.26 ships util.powerShellStart(), which keeps ONE
 * powershell.exe alive and queues commands into it — but nothing in
 * the library ever calls it, so every si powershell query was
 * cold-starting its own powershell.exe. Start it once at app launch
 * (Windows only) and every si query becomes a cheap queued command
 * in that one shell instead of a fresh process. If the shell dies,
 * si's queries resolve empty (honest "unknown"); recyclePersistentShell
 * (called every 30 min from main) restarts it, so a dead shell can
 * never wedge telemetry for a whole session. Both are no-ops off
 * Windows and never throw.
 */
function startPersistentShell() {
  if (process.platform !== 'win32') return false;
  try { si.powerShellStart(); return true; } catch (e) { return false; }
}
function recyclePersistentShell() {
  if (process.platform !== 'win32') return false;
  try { si.powerShellRelease(); si.powerShellStart(); return true; } catch (e) { return false; }
}
function stopPersistentShell() {
  if (process.platform !== 'win32') return;
  try { si.powerShellRelease(); } catch (e) { /* already gone */ }
}

/**
 * Timeout for systeminformation calls (hotfix 1.2.5, 2026-11-27).
 *
 * ROOT CAUSE of the 1.2.4 "nothing loads" bug: si's persistent shell
 * has NO timeout anywhere. A queued command that never answers — a
 * hung WMI/CIM query, or a shell that died (AVG kills powershell.exe
 * on this PC) with commands still queued — leaves its promise pending
 * FOREVER. And cached() pins the in-flight promise, so every later
 * caller for that key shares the same hung promise: system() never
 * resolves (footer stuck on "Detecting system…"), overview() never
 * resolves (dashboard tick dead), network() never resolves (Network
 * adapters empty), and every other si-backed loader hangs with it —
 * while the app sits idle at ~0% CPU, because nothing is spinning,
 * everything is just awaiting a promise that will never settle.
 * (In 1.2.3 the same hung query only killed its own one-shot process;
 * sharing one shell turned an isolated hang into a global wedge.)
 *
 * timedSi() bounds every si call: on timeout it recycles the shell
 * (release + start — the hung command stays behind in the old shell)
 * and rejects, so the caller's existing .catch()/try handling turns
 * the read into "unknown" instead of a hang, the cache drops the
 * entry, and the next call retries on a fresh shell. Timeout is a
 * rejection on purpose: every existing call site already handles a
 * rejected si call, so no caller has to learn a new null case.
 * 10 s is generous — a healthy WMI query answers in well under 2 s.
 * BAM_SI_TIMEOUT_MS overrides it for tests only.
 */
const SI_TIMEOUT_MS = Number(process.env.BAM_SI_TIMEOUT_MS) || 10000;
const SHELL_RECYCLE_MIN_GAP_MS = 5000;
let _lastShellRecycle = 0;
let _siTimeouts = 0;
let _shellRecycles = 0;

function recycleShellSoon() {
  if (process.platform !== 'win32') return;
  const now = Date.now();
  if (now - _lastShellRecycle < SHELL_RECYCLE_MIN_GAP_MS) return;
  _lastShellRecycle = now;
  _shellRecycles += 1;
  recyclePersistentShell();
}

function timedSi(promise) {
  const p = Promise.resolve(promise);
  p.catch(() => {}); // swallow a late rejection once the race has resolved
  let timer = null;
  const timeout = new Promise((resolve, reject) => {
    timer = setTimeout(() => {
      _siTimeouts += 1;
      recycleShellSoon();
      reject(new Error(`systeminformation call timed out after ${SI_TIMEOUT_MS} ms — the persistent PowerShell shell is wedged or dead, so it was recycled and the next call retries on a fresh shell`));
    }, SI_TIMEOUT_MS);
  });
  return Promise.race([
    p.then((v) => { if (timer) clearTimeout(timer); return v; },
      (e) => { if (timer) clearTimeout(timer); throw e; }),
    timeout,
  ]);
}

function bytesToGB(b) { return b == null ? null : b / 1024 ** 3; }

async function getOverviewFresh() {
  // On Windows, si.mem() returns exactly os.totalmem()/os.freemem()
  // plus one powershell call for pagefile numbers this function never
  // uses — so read memory in-process here and skip that spawn
  // entirely. (Verified against systeminformation 5.33.26 memory.js:
  // the win32 branch only adds swap figures; total/free/used/active/
  // available come from os.*.) Off Windows si.mem() stays — it reads
  // /proc/meminfo, which is also spawn-free.
  const memP = process.platform === 'win32'
    ? Promise.resolve({
        total: os.totalmem(), free: os.freemem(),
        active: os.totalmem() - os.freemem(), available: os.freemem(),
      })
    : timedSi(si.mem()).catch(() => null);
  // Disks + OS are cached (60 s / 10 min) — the live numbers here
  // are CPU, memory and network; disk-free and OS details do not
  // change every 2 seconds.
  const [cpu, mem, disks, osInfo, net] = await Promise.all([
    timedSi(si.currentLoad()).catch(() => null),
    memP,
    getDisks(),
    cached('osinfo', 10 * 60 * 1000, () => timedSi(si.osInfo()).catch(() => null)),
    timedSi(si.networkStats()).catch(() => null), // null = the call failed (M22) — distinct from [] (no interfaces)
  ]);
  // si.time() is synchronous in systeminformation.
  let time = null;
  try { time = si.time(); } catch (e) { time = null; }

  // Primary disk = the drive Windows is installed on (C:), else the largest.
  let primaryDisk = null;
  const disk = disks.filesystems || [];
  if (Array.isArray(disk) && disk.length) {
    primaryDisk = disk.find((d) => d.mount === 'C:' || d.mount === 'C:\\')
      || disk.find((d) => d.mount === '/')
      || disk.reduce((a, b) => (b.size > a.size ? b : a));
  }

  // Current network throughput across all non-loopback interfaces.
  // M22: if the network-stats call itself failed, the reading is
  // UNKNOWN (null) — not 0. A failed reading used to look exactly
  // like a quiet network. An empty interface list is a real 0.
  const netStatsOk = net != null;
  let netUp = null, netDown = null;
  if (netStatsOk) {
    netUp = 0; netDown = 0;
    for (const iface of net) {
      if (iface.iface && /loopback|lo0/i.test(iface.iface)) continue;
      netUp += iface.tx_sec || 0;
      netDown += iface.rx_sec || 0;
    }
  }

  return {
    cpuLoad: cpu ? cpu.currentLoad : null,
    cpuCores: cpu ? cpu.cpus.length : null,
    memUsed: mem ? mem.active : null,
    memTotal: mem ? mem.total : null,
    memFree: mem ? mem.available : null,
    diskFree: primaryDisk ? primaryDisk.available : null,
    diskTotal: primaryDisk ? primaryDisk.size : null,
    diskMount: primaryDisk ? primaryDisk.mount : null,
    uptimeSec: time ? time.uptime : null,
    os: osInfo ? { distro: osInfo.distro, release: osInfo.release, arch: osInfo.arch, hostname: osInfo.hostname } : null,
    netUpBps: netUp,
    netDownBps: netDown,
    collectedAt: new Date().toISOString(),
  };
}

/**
 * The live overview, cached for 1.5 s: the renderer fires overview()
 * and score:compute back-to-back every 2 s tick, and without this the
 * same five reads ran twice per tick. 1.5 s is shorter than the tick,
 * so the dashboard still refreshes every 2 s — the second call inside
 * one tick just reuses the first call's numbers.
 */
function getOverview() {
  return cached('overview', 1500, getOverviewFresh);
}

async function getCpuDetail() {
  // CPU model/cores/speed never change while the app runs — cache the
  // static half for 10 min. Temperature + load stay live every call.
  const [cpu, temp, load] = await Promise.all([
    cached('cpu-static', 10 * 60 * 1000, () => timedSi(si.cpu()).catch(() => null)),
    timedSi(si.cpuTemperature()).catch(() => null),
    timedSi(si.currentLoad()).catch(() => null),
  ]);
  return {
    model: cpu ? `${cpu.manufacturer} ${cpu.brand}` : null,
    cores: cpu ? cpu.cores : null,
    physicalCores: cpu ? cpu.physicalCores : null,
    speedGHz: cpu ? cpu.speed : null,
    temperatureC: temp && temp.main != null ? temp.main : null,
    tempAvailable: !!(temp && temp.main != null),
    tempReason: temp && temp.main == null
      ? 'This system does not expose a CPU temperature sensor to the OS.'
      : null,
    load: load ? load.currentLoad : null,
    loadUser: load ? load.currentLoadUser : null,
    loadSystem: load ? load.currentLoadSystem : null,
  };
}

async function getMemDetail() {
  // Memory-module layout is static hardware — cache it 10 min.
  const [mem, layout] = await Promise.all([
    timedSi(si.mem()).catch(() => null),
    // An empty layout is a failed read, not "no memory modules" — a
    // machine always has at least one. Return null so the cache does
    // not pin "no modules" for 10 min; getMemDetail maps null to [].
    cached('mem-layout', 10 * 60 * 1000, () => timedSi(si.memLayout()).then((l) => (l && l.length ? l : null)).catch(() => null)),
  ]);
  return {
    total: mem ? mem.total : null,
    used: mem ? mem.active : null,
    free: mem ? mem.available : null,
    swapTotal: mem ? mem.swaptotal : null,
    swapUsed: mem ? mem.swapused : null,
    modules: (layout || []).map((m) => ({
      size: m.size, type: m.type, speedMHz: m.clockSpeed, manufacturer: m.manufacturer,
    })),
  };
}

async function getDisks() {
  // A failed read resolves null and is NOT cached (see getDisksFresh);
  // callers still get the empty shape they always got, so no caller
  // has to learn a new null case — the next call retries for real.
  const d = await cached('disks', 60 * 1000, getDisksFresh);
  return d || { filesystems: [], devices: [], smartAvailable: false, smart: [] };
}

async function getDisksFresh() {
  // Note: systeminformation v5 has no si.smart() — SMART status comes
  // from diskLayout's smartStatus field when the drive exposes it.
  const [fs, disks] = await Promise.all([
    timedSi(si.fsSize()).catch(() => []),
    timedSi(si.diskLayout()).catch(() => []),
  ]);
  const devices = (disks || []).map((d) => ({
    device: d.device, type: d.type, name: d.name,
    sizeGB: bytesToGB(d.size), interface: d.interfaceType,
    smartStatus: d.smartStatus,
  }));
  // A machine always has at least one filesystem — an empty list here
  // means the read itself failed. Return null so the cache does not
  // store "no disks" for 60 s; the next caller retries for real.
  if (!fs || !fs.length) return null;
  return {
    filesystems: (fs || []).map((d) => ({
      fs: d.fs, type: d.type, mount: d.mount, size: d.size,
      used: d.used, available: d.available, usePct: d.use,
    })),
    devices,
    smartAvailable: devices.some((d) => d.smartStatus),
    smart: [],
  };
}

async function getBattery() {
  return cached('battery', 30 * 1000, getBatteryFresh);
}

async function getBatteryFresh() {
  const bat = await timedSi(si.battery()).catch(() => null);
  // N36: a failed read is UNKNOWN, not "no battery". Returning null
  // keeps it out of the 30 s cache (cached() never caches null), so
  // the next caller retries for real instead of the Health page
  // briefly reporting "no battery" on a laptop. A resolved read with
  // hasBattery: false is the genuine no-battery answer (desktop) and
  // IS cached — the two cases no longer share a shape. Callers must
  // null-guard: battery.js batteryInfo() already does, loadHealth and
  // health-report.js do since this fix, widget/coach already did.
  if (!bat) return null;
  return {
    hasBattery: bat.hasBattery,
    isCharging: bat.isCharging,
    percent: bat.percent,
    designedCapacity: bat.designedCapacity,   // mWh
    maxCapacity: bat.maxCapacity,             // mWh — compare for health
    currentCapacity: bat.currentCapacity,
    healthPct: bat.designedCapacity && bat.maxCapacity
      ? Math.round((bat.maxCapacity / bat.designedCapacity) * 100) : null,
    cycleCount: bat.cycleCount,
    timeRemainingMin: bat.timeRemaining,
    acConnected: bat.acConnected,
    model: bat.model,
  };
}

async function getGraphics() {
  return cached('graphics', 10 * 60 * 1000, getGraphicsFresh);
}

async function getGraphicsFresh() {
  const gfx = await timedSi(si.graphics()).catch(() => null);
  // N35: a failed read is UNKNOWN, not "no graphics controller".
  // Return null so the 10 min cache does not pin an empty result —
  // the next caller retries for real. A Windows desktop always has
  // at least one video controller, so resolving with no controllers
  // AND no displays on win32 also means the CIM queries came back
  // empty (wedged shell / WMI down), not a measured "no GPU".
  // Off Windows an empty result is real — a headless Linux VM
  // genuinely has no GPU — so the empty shape is kept there.
  if (!gfx) return null;
  if (process.platform === 'win32' && !(gfx.controllers || []).length && !(gfx.displays || []).length) return null;
  return {
    controllers: (gfx.controllers || []).map((c) => ({
      vendor: c.vendor, model: c.model, vramMB: c.vram,
      driverVersion: c.driverVersion, bus: c.bus,
    })),
    displays: (gfx.displays || []).map((d) => ({
      model: d.model, resolutionX: d.resolutionX, resolutionY: d.resolutionY,
      main: d.main, connection: d.connection,
    })),
  };
}

async function getProcesses() {
  // A failed read resolves null and is NOT cached (see
  // getProcessesFresh); callers still get the empty shape they always
  // got, so no caller has to learn a new null case — the next call
  // retries for real.
  const p = await cached('processes', 3000, getProcessesFresh);
  return p || { list: [], all: 0 };
}

async function getProcessesFresh() {
  const procs = await timedSi(si.processes()).catch(() => null);
  // A machine always has processes — a null read here means the read
  // itself failed. Return null so the cache does not store "no
  // processes" for 3 s; getProcesses() maps it to the empty shape.
  if (!procs) return null;
  const list = (procs.list || []).map((p) => ({
    pid: p.pid, ppid: p.parentPid, name: p.name, cpu: p.cpu,
    // systeminformation reports memRss in KiB on every platform —
    // normalise to bytes so the rest of the app can use one unit.
    mem: p.mem, memRss: (p.memRss || 0) * 1024, path: p.path, started: p.started,
    user: p.user, priority: p.priority,
  }));
  // Heaviest first — the ones a user actually cares about.
  list.sort((a, b) => (b.memRss || 0) - (a.memRss || 0));
  return { list, all: procs.all, running: procs.running, blocked: procs.blocked };
}

async function getNetwork() {
  // 5 s cache: the ping probe spawns ping.exe and the interface list
  // barely changes; the dashboard's live network line comes from
  // getOverview instead, so nothing the user watches goes stale.
  // A failed read resolves null and is NOT cached (see
  // getNetworkFresh); callers still get the shape they always got,
  // with null throughput (unknown, not 0) and no interfaces — the
  // next call retries for real.
  const n = await cached('network', 5000, getNetworkFresh);
  return n || { upBps: null, downBps: null, pingMs: null, pingAvailable: false, interfaces: [] };
}

async function getNetworkFresh() {
  const [stats, ifaces, latency] = await Promise.all([
    timedSi(si.networkStats()).catch(() => null), // null = the call failed (M22)
    timedSi(si.networkInterfaces()).catch(() => []),
    timedSi(si.inetLatency()).catch(() => null),
  ]);
  // All three legs failing is a failed read, not "no network" — return
  // null so the 5 s cache does not pin "no adapters". A partial
  // failure still returns a useful object (live legs real, dead legs
  // null/empty); an empty interface list from a SUCCEEDED call is a
  // real answer and is kept.
  if (stats == null && !(ifaces || []).length && latency == null) return null;
  // M22: a failed stats call is unknown (null), not 0 B/s. An empty
  // interface list is a real 0.
  let up = null, down = null;
  if (stats != null) {
    up = 0; down = 0;
    for (const i of stats) {
      if (/loopback|lo0/i.test(i.iface || '')) continue;
      up += i.tx_sec || 0; down += i.rx_sec || 0;
    }
  }
  return {
    upBps: up, downBps: down,
    pingMs: typeof latency === 'number' ? latency : null,
    pingAvailable: typeof latency === 'number',
    interfaces: (ifaces || []).filter((i) => !i.internal).map((i) => ({
      iface: i.iface, ip4: i.ip4, mac: i.mac, type: i.type,
      speedMbps: i.speed, dhcp: i.dhcp,
    })),
  };
}

async function getSystem() {
  return cached('system', 10 * 60 * 1000, getSystemFresh);
}

async function getSystemFresh() {
  const [sys, os, cpu] = await Promise.all([
    timedSi(si.system()).catch(() => null),
    timedSi(si.osInfo()).catch(() => null),
    timedSi(si.cpu()).catch(() => null),
  ]);
  // Hotfix 1.2.5: all three reads failing is NOT a measured fact —
  // it is a failed read (wedged shell, WMI down). Return null so
  // cached() does not pin "no system info" for 10 minutes; the next
  // caller retries on the (recycled) shell and the footer recovers
  // in seconds instead of at the next TTL expiry. Callers guard
  // against a null system (footer try/catch, loadHealth/loadAccount
  // fall back to {}).
  if (!sys && !os && !cpu) return null;
  return {
    manufacturer: sys ? sys.manufacturer : null,
    model: sys ? sys.model : null,
    serial: sys ? sys.serial : null,
    uuid: sys ? sys.uuid : null,
    os: os ? { distro: os.distro, release: os.release, build: os.build, arch: os.arch, hostname: os.hostname, uefi: os.uefi } : null,
    cpuBrand: cpu ? `${cpu.manufacturer} ${cpu.brand}` : null,
  };
}

/** Live history sample: one point for the charts (kept in the renderer). */
async function getSample() {
  const o = await getOverview();
  return {
    t: Date.now(),
    cpu: o.cpuLoad, memPct: o.memTotal ? (o.memUsed / o.memTotal) * 100 : null,
    netUp: o.netUpBps, netDown: o.netDownBps,
  };
}

module.exports = {
  getOverview, getCpuDetail, getMemDetail, getDisks, getBattery,
  getGraphics, getProcesses, getNetwork, getSystem, getSample,
  startPersistentShell, recyclePersistentShell, stopPersistentShell,
  timedSi,
  // Diagnostics (used by scripts/verify-124-hotfix.mjs):
  _debug: {
    get siTimeouts() { return _siTimeouts; },
    get shellRecycles() { return _shellRecycles; },
  },
};
