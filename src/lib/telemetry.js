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

const si = require('systeminformation');

function bytesToGB(b) { return b == null ? null : b / 1024 ** 3; }

async function getOverview() {
  const [cpu, mem, disk, os, net] = await Promise.all([
    si.currentLoad().catch(() => null),
    si.mem().catch(() => null),
    si.fsSize().catch(() => []),
    si.osInfo().catch(() => null),
    si.networkStats().catch(() => []),
  ]);
  // si.time() is synchronous in systeminformation.
  let time = null;
  try { time = si.time(); } catch (e) { time = null; }

  // Primary disk = the drive Windows is installed on (C:), else the largest.
  let primaryDisk = null;
  if (Array.isArray(disk) && disk.length) {
    primaryDisk = disk.find((d) => d.mount === 'C:' || d.mount === 'C:\\')
      || disk.find((d) => d.mount === '/')
      || disk.reduce((a, b) => (b.size > a.size ? b : a));
  }

  // Current network throughput across all non-loopback interfaces.
  let netUp = 0, netDown = 0;
  for (const iface of net || []) {
    if (iface.iface && /loopback|lo0/i.test(iface.iface)) continue;
    netUp += iface.tx_sec || 0;
    netDown += iface.rx_sec || 0;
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
    os: os ? { distro: os.distro, release: os.release, arch: os.arch, hostname: os.hostname } : null,
    netUpBps: netUp,
    netDownBps: netDown,
    collectedAt: new Date().toISOString(),
  };
}

async function getCpuDetail() {
  const [cpu, temp, load] = await Promise.all([
    si.cpu().catch(() => null),
    si.cpuTemperature().catch(() => null),
    si.currentLoad().catch(() => null),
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
  const [mem, layout] = await Promise.all([
    si.mem().catch(() => null),
    si.memLayout().catch(() => []),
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
  // Note: systeminformation v5 has no si.smart() — SMART status comes
  // from diskLayout's smartStatus field when the drive exposes it.
  const [fs, disks] = await Promise.all([
    si.fsSize().catch(() => []),
    si.diskLayout().catch(() => []),
  ]);
  const devices = (disks || []).map((d) => ({
    device: d.device, type: d.type, name: d.name,
    sizeGB: bytesToGB(d.size), interface: d.interfaceType,
    smartStatus: d.smartStatus,
  }));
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
  const bat = await si.battery().catch(() => null);
  if (!bat) return { hasBattery: false, reason: 'Battery information is not available on this system.' };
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
  const gfx = await si.graphics().catch(() => null);
  if (!gfx) return { controllers: [], displays: [] };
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
  const procs = await si.processes().catch(() => null);
  if (!procs) return { list: [], all: 0 };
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
  const [stats, ifaces, latency] = await Promise.all([
    si.networkStats().catch(() => []),
    si.networkInterfaces().catch(() => []),
    si.inetLatency().catch(() => null),
  ]);
  let up = 0, down = 0;
  for (const i of stats || []) {
    if (/loopback|lo0/i.test(i.iface || '')) continue;
    up += i.tx_sec || 0; down += i.rx_sec || 0;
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
  const [sys, os, cpu] = await Promise.all([
    si.system().catch(() => null),
    si.osInfo().catch(() => null),
    si.cpu().catch(() => null),
  ]);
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
};
