'use strict';
/* Test the telemetry layer directly (no Electron needed).
   Prints real values from systeminformation so we can confirm the
   numbers BamBoost shows are measured, not invented. */
const t = require('../src/lib/telemetry');
const { computeScore, computeMood } = require('../src/lib/score');
const coach = require('../src/lib/coach');

(async () => {
  const o = await t.getOverview();
  console.log('== OVERVIEW ==');
  console.log('cpuLoad:', o.cpuLoad != null ? o.cpuLoad.toFixed(1) + '%' : 'n/a');
  console.log('mem:', (o.memUsed / 1024 ** 3).toFixed(2), 'GB of', (o.memTotal / 1024 ** 3).toFixed(2), 'GB');
  console.log('disk:', (o.diskFree / 1024 ** 3).toFixed(1), 'GB free of', (o.diskTotal / 1024 ** 3).toFixed(1), 'GB on', o.diskMount);
  console.log('uptimeSec:', o.uptimeSec);
  console.log('net down/up Bps:', Math.round(o.netDownBps), Math.round(o.netUpBps));
  console.log('os:', o.os.distro, o.os.release);

  const cpu = await t.getCpuDetail();
  console.log('\n== CPU ==');
  console.log('model:', cpu.model, '| cores:', cpu.cores, '| temp:', cpu.temperatureC, '| tempAvailable:', cpu.tempAvailable, '| reason:', cpu.tempReason);

  const bat = await t.getBattery();
  console.log('\n== BATTERY ==');
  console.log(JSON.stringify(bat));

  const procs = await t.getProcesses();
  console.log('\n== PROCESSES ==');
  console.log('total:', procs.all, 'running:', procs.running);
  console.log('top 5 by memory:', procs.list.slice(0, 5).map((p) => `${p.name} pid=${p.pid} mem=${Math.round((p.memRss || 0) / 1024 / 1024)}MB cpu=${(p.cpu || 0).toFixed(1)}%`).join(' | '));

  const net = await t.getNetwork();
  console.log('\n== NETWORK ==');
  console.log('pingMs:', net.pingMs, 'available:', net.pingAvailable, '| interfaces:', net.interfaces.length);

  const disks = await t.getDisks();
  console.log('\n== DISKS ==');
  console.log('filesystems:', disks.filesystems.map((d) => `${d.mount} ${d.usePct}%`).join(', '), '| smartAvailable:', disks.smartAvailable);

  const gfx = await t.getGraphics();
  console.log('\n== GRAPHICS ==');
  console.log('controllers:', gfx.controllers.length, gfx.controllers.map((c) => c.model).join(', ') || 'none');

  // Score + mood from real data
  const ctx = { overview: o, cpuDetail: cpu, disks, network: net, startup: { available: false, entries: [] }, defender: { available: false } };
  const s = computeScore(ctx);
  console.log('\n== SCORE ==');
  console.log('score:', s.score, '| penalties:', JSON.stringify(s.penalties), '| sub:', JSON.stringify(s.sub));
  console.log('mood:', JSON.stringify(computeMood(ctx, s.score)));

  // Coach on real data
  const mem = await t.getMemDetail();
  const recs = coach.evaluate({ ...ctx, memDetail: mem, processes: procs, battery: bat });
  console.log('\n== COACH ==');
  console.log(recs.map((r) => `- [${r.severity}] ${r.title}`).join('\n'));

  console.log('\nTELEMETRY TEST DONE');
})().catch((e) => { console.error('TEST FAILED:', e); process.exit(1); });
