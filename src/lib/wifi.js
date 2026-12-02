'use strict';
/**
 * wifi.js — Wi-Fi Optimizer.
 *
 * Scans nearby networks, picks the least congested channel, and tells you
 * whether 5 GHz or 2.4 GHz is better where you're sitting.
 *
 * Real data (Windows): `netsh wlan show networks mode=bssid` lists every
 * nearby network with SSID, signal %, channel and band. BamBoost counts
 * networks per channel and recommends the emptiest one (2.4 GHz: 1, 6 or
 * 11 only — the non-overlapping channels; 5 GHz: the emptiest of the
 * scanned channels). It also compares your current band's signal against
 * the other band's networks nearby.
 *
 * Catch, stated honestly: BamBoost can't change your router's channel
 * itself. It tells you exactly where to click in your router settings,
 * and shows the before/after signal numbers so you can see if it helped.
 */

const { execFile } = require('child_process');
const si = require('systeminformation');
const { timedSi } = require('./telemetry');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 30000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

function parseNetsh(stdout) {
  const networks = [];
  let cur = null;
  for (const raw of stdout.split('\n')) {
    const line = raw.trim();
    const ssidM = /^SSID \d+ : (.*)$/.exec(line);
    if (ssidM) { cur = { ssid: ssidM[1].trim(), bssids: [] }; networks.push(cur); continue; }
    if (!cur) continue;
    const bssidM = /^BSSID \d+ : ([0-9a-f:]{17})$/i.exec(line);
    if (bssidM) { cur.bssids.push({ mac: bssidM[1] }); continue; }
    const sigM = /^Signal : (\d+)%$/.exec(line);
    if (sigM && cur.bssids.length) cur.bssids[cur.bssids.length - 1].signal = parseInt(sigM[1], 10);
    const chM = /^Channel : (\d+)$/.exec(line);
    if (chM && cur.bssids.length) cur.bssids[cur.bssids.length - 1].channel = parseInt(chM[1], 10);
  }
  return networks;
}

/**
 * M50: systeminformation reports signalLevel as a percentage on
 * Windows but in dBm (negative, e.g. -67) on other platforms — the
 * old code always stuck a '%' on it, so a -67 dBm reading showed as
 * "-67%". A negative value is dBm; 0–100 is a percent.
 */
function formatSignalLevel(v) {
  if (v == null || Number.isNaN(v)) return 'unknown';
  if (v < 0) return `${v} dBm`;
  return `${v}%`;
}

async function scan() {
  if (process.platform !== 'win32') return { available: false, reason: 'Nearby-network scanning uses netsh, a Windows tool.' };
  const { err, stdout } = await execFileP('netsh', ['wlan', 'show', 'networks', 'mode=bssid'], 30000);
  if (err) return { available: false, reason: 'Wi-Fi scan failed — Wi-Fi may be off, or there is no wireless adapter.' };
  const networks = parseNetsh(stdout);
  if (!networks.length) return { available: false, reason: 'No nearby networks found. Wi-Fi may be off.' };

  // Count networks per channel.
  const byChannel = {};
  for (const n of networks) {
    for (const b of n.bssids) {
      if (b.channel == null) continue;
      byChannel[b.channel] = (byChannel[b.channel] || 0) + 1;
    }
  }
  const ch24 = [1, 6, 11].map((c) => ({ channel: c, count: byChannel[c] || 0 })).sort((a, b) => a.count - b.count);
  const ch5 = Object.entries(byChannel)
    .filter(([c]) => parseInt(c, 10) >= 36)
    .map(([c, n]) => ({ channel: parseInt(c, 10), count: n }))
    .sort((a, b) => a.count - b.count);

  let current = null;
  try {
    const conns = await timedSi(si.wifiConnections());
    if (conns && conns.length) current = { ssid: conns[0].ssid, signalLevel: conns[0].signalLevel, frequency: conns[0].frequency };
  } catch (e) { /* ignore */ }

  const best24 = ch24[0];
  const best5 = ch5[0] || null;
  const recommendation = [];
  if (best24 && best24.count <= 1) recommendation.push(`2.4 GHz looks clear on channel ${best24.channel} (${best24.count} network(s) there).`);
  else if (best24) recommendation.push(`2.4 GHz is crowded everywhere — the least-bad channel is ${best24.channel} (${best24.count} networks).`);
  if (best5) recommendation.push(`5 GHz looks clearer on channel ${best5.channel} (${best5.count} network(s) there).`);
  if (current && current.frequency) {
    const ghz = current.frequency >= 5000 ? '5 GHz' : '2.4 GHz';
    recommendation.push(`You're currently on ${ghz} (${current.ssid || 'unknown network'}, signal ${formatSignalLevel(current.signalLevel)}). 5 GHz is faster at close range; 2.4 GHz reaches further through walls.`);
  }
  recommendation.push('To change the channel: open your router\'s admin page (usually 192.168.1.1 or 192.168.0.1 in a browser), go to Wireless Settings, and set the channel. BamBoost can\'t do this step for you — no app can, from outside the router.');

  return {
    available: true,
    networks: networks.map((n) => ({ ssid: n.ssid, bssids: n.bssids })),
    channelCounts: byChannel,
    best24, best5, current,
    recommendation,
  };
}

module.exports = { scan, formatSignalLevel, parseNetsh };
