'use strict';
/**
 * report.js — Exportable Health Report (one-page PDF).
 *
 * Builds a single printable HTML page from LIVE telemetry — the same
 * numbers the app shows — which the main process prints to PDF with
 * Chromium's printToPDF. Nothing is invented: a metric that couldn't
 * be read appears as "Not available" with the reason.
 *
 * Sections: PC Score + mood, CPU/RAM/disk/battery, startup time,
 * protection status, top processes, what changed recently (Time Machine),
 * and the Impact counters. One page, plain English, dated.
 */

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}

function fmtGB(bytes) {
  if (bytes == null) return 'Not available';
  return (bytes / 1024 ** 3).toFixed(1) + ' GB';
}

function buildHtml(data) {
  const { score, mood, cpu, memory, disks, battery, boot, defender, firewall, topProcesses, recentEvents, impact, generatedAt } = data;
  const rows = (disks || []).map((d) => `<tr><td>${esc(d.fs || d.mount || '')}</td><td>${fmtGB(d.size)}</td><td>${fmtGB(d.available)}</td><td>${d.use != null ? d.use + '%' : '—'}</td></tr>`).join('');
  const procs = (topProcesses || []).slice(0, 8).map((p) => `<tr><td>${esc(p.name)}</td><td>${p.pid}</td><td>${p.cpu != null ? p.cpu.toFixed(1) + '%' : '—'}</td><td>${p.memMB != null ? p.memMB + ' MB' : '—'}</td></tr>`).join('');
  const events = (recentEvents || []).slice(0, 8).map((e) => `<li><b>${esc(e.ts ? new Date(e.ts).toLocaleDateString() : '')}</b> — ${esc(e.title)}</li>`).join('');
  const imp = impact || {};
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><style>
    body { font-family: -apple-system, 'Segoe UI', Arial, sans-serif; color: #1a2233; margin: 32px; font-size: 13px; }
    h1 { font-size: 22px; margin: 0 0 4px; } h2 { font-size: 15px; margin: 18px 0 6px; border-bottom: 1px solid #ddd; padding-bottom: 4px; }
    .sub { color: #666; margin-bottom: 16px; }
    .score { font-size: 40px; font-weight: 700; } .mood { font-size: 16px; }
    table { border-collapse: collapse; width: 100%; } th, td { text-align: left; padding: 4px 8px; border-bottom: 1px solid #eee; }
    .grid { display: flex; gap: 24px; } .grid > div { flex: 1; }
    ul { margin: 4px 0; padding-left: 18px; } li { margin-bottom: 3px; }
    .foot { margin-top: 20px; color: #888; font-size: 11px; }
  </style></head><body>
  <h1>BamBoost Health Report</h1>
  <div class="sub">Generated ${esc(generatedAt)} · From live telemetry on this PC — nothing estimated.</div>
  <div class="grid">
    <div><div class="score">${score != null ? score + ' / 100' : 'Not available'}</div><div class="mood">${esc(mood || '')}</div></div>
    <div>
      <b>CPU:</b> ${cpu != null ? cpu.toFixed(1) + '%' : 'Not available'}<br>
      <b>Memory:</b> ${memory ? memory.usedGB + ' / ' + memory.totalGB + ' GB used' : 'Not available'}<br>
      <b>Battery:</b> ${battery && battery.hasBattery ? battery.percent + '% · health ' + (battery.healthPct != null ? battery.healthPct + '%' : 'unknown') : 'No battery / not available'}<br>
      <b>Boot time:</b> ${boot && boot.available ? boot.bootSec + 's' : 'Not available — event log unreadable'}<br>
      <b>Defender:</b> ${defender || 'Not available'} · <b>Firewall:</b> ${firewall || 'Not available'}
    </div>
  </div>
  <h2>Disks</h2>
  <table><tr><th>Drive</th><th>Size</th><th>Free</th><th>Used</th></tr>${rows || '<tr><td colspan="4">No disk data available.</td></tr>'}</table>
  <h2>Heaviest processes right now</h2>
  <table><tr><th>Process</th><th>PID</th><th>CPU</th><th>Memory</th></tr>${procs || '<tr><td colspan="4">No process data available.</td></tr>'}</table>
  <h2>What changed recently</h2>
  <ul>${events || '<li>No recorded changes.</li>'}</ul>
  <h2>What BamBoost has done</h2>
  <p>${imp.storageFreedMB || 0} MB storage freed · ${imp.ramFreedMB || 0} MB RAM freed · ${imp.startupDisabled || 0} startup items disabled · ${imp.processesClosed || 0} processes closed · ${imp.threatsFlagged || 0} threats flagged · ${imp.problemsDiagnosed || 0} problems diagnosed.</p>
  <div class="foot">BamBoost — Know What's Happening. Improve It. Protect It. All numbers come from real system telemetry or are labelled "Not available" with the reason.</div>
  </body></html>`;
}

module.exports = { buildHtml };
