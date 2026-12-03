'use strict';
/* BamBoost renderer — plain JavaScript, no framework.
   Every number on screen comes from window.bam (real telemetry via the
   main process) or is honestly labelled "Not available". */

const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];

const NAV = [
  ['dashboard', '🏠', 'Dashboard'],
  ['coach', '💡', 'BamCoach'],
  ['performance', '⚡', 'Performance'],
  ['security', '🛡', 'Security'],
  ['aishield', '🤖', 'AI Threat Shield'],
  ['timemachine', '🕒', 'Time Machine'],
  ['gaming', '🎮', 'Gaming'],
  ['health', '❤️', 'Health'],
  ['network', '🌐', 'Network'],
  ['programs', '📦', 'Programs'],
  ['family', '👨‍👩‍👧', 'Family Shield'],
  ['rescue', '🚑', 'Rescue Mode'],
  ['repair', '🔧', 'Repair Centre'],
  ['privacy', '🔐', 'Privacy'],
  ['impact', '📈', 'Impact'],
  ['discoveries', '🧠', 'Discoveries'],
  ['account', '👤', 'Account'],
  ['settings', '⚙️', 'Settings'],
];

const state = {
  page: 'dashboard',
  history: [],          // {t, cpu, memPct, netUp, netDown}
  procs: [], startup: null,
  selectedPids: new Set(), // N11: multi-select — PIDs ticked in the process table
  settings: null,
  coachRecs: [], boostActive: false,
  tmDays: 7, impactPeriod: 'lifetime',
  scoreData: null,
  authed: false,        // Batch 5: no page opens until signed in
  authAccount: null,
};

function fmtBytes(b) {
  if (b == null) return '—';
  if (b < 1024) return b + ' B';
  if (b < 1024 ** 2) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1024 ** 3) return (b / 1024 ** 2).toFixed(1) + ' MB';
  return (b / 1024 ** 3).toFixed(2) + ' GB';
}
// M50: signalLevel is a percent on Windows but dBm (negative) elsewhere
// — a negative value is dBm, never a percent.
function fmtSignal(v) {
  if (v == null || Number.isNaN(v)) return 'unknown';
  if (v < 0) return v + ' dBm';
  return v + '%';
}
// M60: battery capacities from systeminformation are already in mWh —
// the old code multiplied by a million, ran fmtBytes, then stuck "mWh"
// on the end ("41.9 GB of 50.0 GB mWh"). Show the raw mWh values.
function fmtMwh(v) {
  if (v == null) return '—';
  return Number(v).toLocaleString('en-US') + ' mWh';
}
function fmtBps(b) {
  if (b == null) return '—';
  if (b < 1024) return Math.round(b) + ' B/s';
  if (b < 1024 ** 2) return (b / 1024).toFixed(1) + ' KB/s';
  return (b / 1024 ** 2).toFixed(2) + ' MB/s';
}
function fmtUptime(sec) {
  if (sec == null) return '—';
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}
function fmtTime(iso) {
  const d = new Date(iso);
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
function na(reason) { return `<span class="na">Not available — ${esc(reason || 'this system does not report it.')}</span>`; }
function esc(s) { return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

// I57: toast() treats its body as PLAIN TEXT and escapes it — a crafted
// Wi-Fi name, file name or program name can no longer run code in the
// renderer through a pop-up. Callers must pass raw text, never esc().
// toastHtml() is only for fixed markup the program itself writes.
function toast(title, body) {
  const el = document.createElement('div');
  el.className = 'toast';
  el.innerHTML = `<b>${esc(title)}</b><br>${esc(body)}`;
  $('#toast-root').appendChild(el);
  setTimeout(() => el.remove(), 6000);
}
function toastHtml(title, bodyHtml) {
  const el = document.createElement('div');
  el.className = 'toast';
  el.innerHTML = `<b>${esc(title)}</b><br>${bodyHtml}`;
  $('#toast-root').appendChild(el);
  setTimeout(() => el.remove(), 6000);
}

/* I58: one shared safe loader — a section that fails to load never
 * stays stuck on "Scanning…". On error the element shows an honest
 * message instead, and the failure is logged. Loaders that show a
 * loading placeholder should run their work through this. */
async function safeLoad(el, loadingText, fn) {
  if (el) el.innerHTML = `<p class="hint">${esc(loadingText)}</p>`;
  try {
    await fn();
  } catch (e) {
    console.error('[bamboost] load failed:', e);
    if (el) el.innerHTML = `<p class="hint">Could not load this section: ${esc(e && e.message ? e.message : String(e))} — try opening the page again.</p>`;
  }
}

/* I58: fallback for anything that still rejects unhandled — the app
 * says so in a pop-up instead of silently leaving a dead button or a
 * stuck "Scanning…" on screen. */
window.addEventListener('unhandledrejection', (e) => {
  console.error('[bamboost] unhandled rejection:', e.reason);
  toast('Something went wrong', (e.reason && e.reason.message) || String(e.reason || 'An unexpected error happened. Nothing was changed.'));
});
window.addEventListener('error', (e) => {
  console.error('[bamboost] uncaught error:', e.error || e.message);
});

/* ---------------- Navigation ---------------- */
function buildNav() {
  $('#nav').innerHTML = NAV.map(([id, ico, label]) =>
    `<button class="nav-item ${id === state.page ? 'active' : ''}" data-page="${id}"><span class="ico">${ico}</span>${label}<span class="badge" id="badge-${id}" style="display:none"></span></button>`
  ).join('');
  $$('.nav-item').forEach((b) => b.addEventListener('click', () => showPage(b.dataset.page)));
}
/* Lightweight by design: 2s polling while visible, 30s while minimized/tray. */
/* Perf sprint 2026-12-02: the rate is adaptive in two ways. (1) The
 * fast rate follows the Control Centre 'telemetryPoll' toggle
 * (settings.autoRefreshMs: 2000 / 5000 / 30000) — before this, the
 * renderer hardcoded 2s/30s and the toggle did nothing. (2) A hidden
 * page always drops to the slow rate, via document.visibilityState —
 * window blur is deliberately NOT used: a visible-but-unfocused
 * window (dashboard on a second monitor while working elsewhere) is
 * still being watched, and blurring it would slow numbers the user
 * can see. See updatePollRate / refreshPollRate. */
let liveTimer = null;
let currentPollMs = null;
let mainPollMode = 'fast';
let fastPollMs = 2000;
function setPollInterval(ms) {
  if (liveTimer && currentPollMs === ms) return;
  if (liveTimer) clearInterval(liveTimer);
  currentPollMs = ms;
  liveTimer = setInterval(refreshLive, ms);
}
function updatePollRate() {
  // Hidden page (minimised, tray, or occluded) or the main process
  // saying 'slow': 30 s — or the user's chosen rate if that is
  // slower. Visible + fast: the user's chosen rate. Idempotent:
  // setPollInterval skips recreating the timer when the rate is
  // unchanged, so the main-process poll-mode event and the
  // visibilitychange event can both call this without resetting the
  // tick phase.
  const ms = (document.hidden || mainPollMode === 'slow') ? Math.max(30000, fastPollMs) : fastPollMs;
  setPollInterval(ms);
}
async function refreshPollRate() {
  // Re-read the telemetryPoll toggle (settings.autoRefreshMs) and
  // apply it. Called at startup, after Settings are saved, and when
  // a Control Centre profile switches (profiles set telemetryPoll).
  // An unknown/missing value reads as 2000 — the store default —
  // never as a guessed rate.
  try {
    const s = await window.bam.settings();
    const v = s && s.autoRefreshMs;
    fastPollMs = (v === 5000 || v === 30000) ? v : 2000;
  } catch (e) { fastPollMs = 2000; }
  updatePollRate();
}
document.addEventListener('visibilitychange', () => {
  // Coming back: one fresh tick immediately so the numbers are
  // current on return, then the normal rate resumes.
  if (!document.hidden) refreshLive();
  updatePollRate();
});

function showPage(id) {
  // Batch 5 gate: no page opens until signed in. The auth overlay
  // covers the shell anyway; this stops programmatic navigation too.
  if (!state.authed) return;
  state.page = id;
  $$('.page').forEach((p) => p.classList.toggle('active', p.id === 'page-' + id));
  $$('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.page === id));
  loadPage(id);
}

/* ---------------- Score ring ---------------- */
function ringSVG(score) {
  const r = 72, c = 2 * Math.PI * r;
  const off = c * (1 - score / 100);
  const color = score >= 85 ? '#36E7A1' : score >= 65 ? '#00D9FF' : score >= 45 ? '#FFCC66' : '#FF667A';
  return `
  <svg width="168" height="168" viewBox="0 0 168 168">
    <defs><linearGradient id="rg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#00D9FF"/><stop offset="100%" stop-color="#8B5CF6"/>
    </linearGradient></defs>
    <circle cx="84" cy="84" r="${r}" fill="none" stroke="rgba(232,241,255,0.08)" stroke-width="11"/>
    <circle cx="84" cy="84" r="${r}" fill="none" stroke="url(#rg)" stroke-width="11" stroke-linecap="round"
      stroke-dasharray="${c}" stroke-dashoffset="${off}" style="transition: stroke-dashoffset 0.8s ease"/>
  </svg>
  <div class="ring-center"><div class="num" style="color:${color}">${score}</div><div class="of">/ 100</div></div>`;
}

/* ---------------- Live refresh (every 2s) ---------------- */
// Perf fix 2026-11-27: the 2 s tick had no overlap guard — if a tick
// was still waiting on IPC (a slow powershell-backed read), the next
// tick started anyway and the reads piled up. Now a tick that is still
// running is skipped; the next 2 s boundary tries again.
let refreshLiveBusy = false;
let lastScoreKey = null;
async function refreshLive() {
  if (refreshLiveBusy) return;
  refreshLiveBusy = true;
  try {
    const o = await window.bam.overview();
    state.history.push({ t: Date.now(), cpu: o.cpuLoad, memPct: o.memTotal ? (o.memUsed / o.memTotal) * 100 : null, netUp: o.netUpBps, netDown: o.netDownBps });
    if (state.history.length > 60) state.history.shift();

    $('#live-stats').innerHTML = `
      <div class="kv">
        <dt>CPU load</dt><dd class="num">${o.cpuLoad != null ? Math.round(o.cpuLoad) + '%' : na('CPU load is not reported.')}</dd>
        <dt>Memory</dt><dd class="num">${o.memTotal ? `${fmtBytes(o.memUsed)} of ${fmtBytes(o.memTotal)} (${Math.round((o.memUsed / o.memTotal) * 100)}%)` : na()}</dd>
        <dt>Disk free</dt><dd class="num">${o.diskFree != null ? `${fmtBytes(o.diskFree)} free of ${fmtBytes(o.diskTotal)} on ${esc(o.diskMount || '')}` : na()}</dd>
        <dt>Network</dt><dd class="num">↓ ${fmtBps(o.netDownBps)} · ↑ ${fmtBps(o.netUpBps)}</dd>
        <dt>Uptime</dt><dd class="num">${fmtUptime(o.uptimeSec)}</dd>
      </div>`;

    // Score (heavier — recompute every refresh is fine, it is cheap).
    // Perf sprint 2026-12-02: the score only changes when the
    // underlying numbers do — usually not every 2 s. Rebuilding the
    // ring SVG + mood + breakdown + five sub-score cards on every
    // tick was pure DOM churn, so the whole block is skipped when
    // the score, mood, penalties and sub-scores are identical to
    // the last render. Live stats + chart above still update
    // every tick.
    const s = await window.bam.score();
    state.scoreData = s;
    const scoreKey = JSON.stringify([s.score, s.mood && s.mood.label, s.penalties, s.sub]);
    if (scoreKey !== lastScoreKey) {
    lastScoreKey = scoreKey;
    $('#score-ring').innerHTML = s.score != null ? ringSVG(s.score) : '<div class="big" style="font-size:44px;">—</div>';
    $('#mood').innerHTML = s.score != null
      ? `${s.mood.emoji} ${esc(s.mood.label)}<small>${esc(s.mood.detail)}</small>`
      : `❓ Not available<small>Telemetry could not be read — no score can be computed honestly.</small>`;
    $('#score-explain').innerHTML = s.score == null
      ? 'Score not available — CPU, memory and disk readings are all unreadable on this machine.'
      : s.penalties.length
      ? `Score ${s.score}/100. Points lost: ${s.penalties.map((p) => `${esc(p.label)} (${p.points})`).join(' · ')}.`
      : 'Score 100/100 — nothing is dragging your PC down right now.';
    $('#score-breakdown').innerHTML = s.penalties.length
      ? `<div class="kv">${s.penalties.map((p) => `<dt>${esc(p.label)}</dt><dd class="num">${p.points} points</dd>`).join('')}</div>
         <p class="hint" style="margin-top:8px;">Formula: start at 100, subtract measured penalties for CPU load, memory pressure, low disk space, long uptime, high temperature, startup apps and protection status. Nothing here is guessed.</p>`
      : '<p class="hint">No penalties — every measured factor is in its healthy range.</p>';

    // Sub-scores: a null sub-score means the data was unavailable — show
    // "Not available" with the reason, never a made-up number.
    const SUB_REASONS = {
      performance: 'CPU and memory readings are unavailable.',
      security: 'Defender status could not be read.',
      health: 'No temperature sensor reading.',
      gaming: 'CPU load reading is unavailable.',
      network: 'No ping reading.',
      hibernation: 'Hibernation readiness has not been checked yet.',
    };
    // Ideas build (F4): the low-disk badge is fetched once per page
    // load (real free-space numbers, same thresholds as the prompt)
    // and kept in state, so the score tick does not re-read disks.
    if (state.lowDiskBadge === undefined) {
      try { state.lowDiskBadge = await window.bam.lowDiskBadge(); } catch (e) { state.lowDiskBadge = null; }
    }
    $('#sub-scores').innerHTML = ['performance', 'security', 'health', 'gaming', 'network', 'hibernation'].map((k) => {
      const v = s.sub[k];
      if (v == null) {
        const reason = (k === 'hibernation' && s.hibernation && s.hibernation.reason) ? s.hibernation.reason : SUB_REASONS[k];
        return `<div class="card"><div class="label">${k[0].toUpperCase() + k.slice(1)} score</div>
        <div class="big" style="margin-top:6px;">Not available</div>
        <div class="hint" style="margin-top:6px;">${esc(reason)}</div></div>`;
      }
      const cls = v >= 85 ? 'green' : v >= 65 ? '' : v >= 45 ? 'gold' : 'red';
      return `<div class="card"><div class="label">${k[0].toUpperCase() + k.slice(1)} score</div>
        <div class="big" style="margin-top:6px;">${v}</div>
        <div class="meter ${cls}"><div style="width:${v}%"></div></div>${k === 'hibernation' && s.hibernation && s.hibernation.reason ? `<div class="hint" style="margin-top:6px;">${esc(s.hibernation.reason)}</div>` : ''}</div>`;
    }).join('') + ((state.lowDiskBadge && state.lowDiskBadge.show) ? `<div class="card" style="border-color:rgba(255,204,102,0.4);"><div class="label">Disk space</div><div style="margin-top:6px;">⚠ Low disk space</div><div class="hint" style="margin-top:6px;">${esc(state.lowDiskBadge.reason)}</div></div>` : '');
    }

    drawChart();
  } catch (e) {
    console.error('[bamboost] live refresh failed:', e);
  } finally {
    refreshLiveBusy = false;
  }
}

function drawChart() {
  const cv = $('#chart-main');
  if (!cv || !cv.getContext) return;
  const ctx = cv.getContext('2d');
  const W = cv.width, H = cv.height;
  ctx.clearRect(0, 0, W, H);
  ctx.strokeStyle = 'rgba(232,241,255,0.08)';
  ctx.lineWidth = 1;
  for (let i = 1; i < 4; i++) { ctx.beginPath(); ctx.moveTo(0, (H / 4) * i); ctx.lineTo(W, (H / 4) * i); ctx.restore(); ctx.stroke(); }
  const series = [
    { key: 'cpu', color: '#00D9FF', label: 'CPU %' },
    { key: 'memPct', color: '#8B5CF6', label: 'Memory %' },
  ];
  ctx.font = '11px sans-serif';
  series.forEach((s, si) => {
    ctx.strokeStyle = s.color; ctx.lineWidth = 2; ctx.beginPath();
    const pts = state.history;
    pts.forEach((p, i) => {
      const x = pts.length > 1 ? (i / (pts.length - 1)) * (W - 10) + 5 : 5;
      const v = p[s.key];
      const y = v == null ? H - 5 : H - 5 - (v / 100) * (H - 20);
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();
    ctx.fillStyle = s.color;
    ctx.fillText(s.label, 8, 16 + si * 14);
  });
  if (!state.history.length) {
    ctx.fillStyle = '#8FA3C8';
    ctx.fillText('Collecting live data…', 10, H / 2);
  }
}

/* ---------------- BamCoach ---------------- */
async function refreshCoach() {
  try {
    const recs = await window.bam.coach();
    state.coachRecs = recs;
    const top = recs[0];
    $('#coach-top').innerHTML = top ? `
      <div style="font-weight:700; font-size:15px;">${esc(top.title)}</div>
      <p class="hint" style="margin-top:6px;">${esc(top.what)}</p>
      <p class="hint" style="margin-top:6px;"><b style="color:var(--text)">Why:</b> ${esc(top.why)}</p>
      <p class="hint" style="margin-top:6px;"><b style="color:var(--text)">Expected result:</b> ${esc(top.expected)}</p>
      <div style="margin-top:10px;"><span class="pill ${top.severity === 'warning' ? 'warn' : top.severity === 'danger' ? 'danger' : ''}">Impact: ${esc(top.impact)}</span> <span class="pill info">Risk: ${esc(top.risk)}</span></div>` : '';
    $('#coach-list').innerHTML = recs.map((r) => `
      <div class="card" style="margin-bottom:14px;">
        <div class="row-flex">
          <h2 class="grow">${esc(r.title)}</h2>
          <span class="pill ${r.severity === 'warning' ? 'warn' : r.severity === 'danger' ? 'danger' : r.severity === 'success' ? '' : 'info'}">${esc(r.severity)}</span>
        </div>
        <div class="kv" style="margin-top:10px;">
          <dt>What</dt><dd>${esc(r.what)}</dd>
          <dt>Why</dt><dd>${esc(r.why)}</dd>
          <dt>Impact</dt><dd>${esc(r.impact)}</dd>
          <dt>Risk</dt><dd>${esc(r.risk)}</dd>
          <dt>Expected result</dt><dd>${esc(r.expected)}</dd>
        </div>
        ${r.action ? `<div style="margin-top:14px;"><button class="btn" data-action='${esc(JSON.stringify(r.action))}'>${esc(r.action.label)}</button></div>` : '<p class="hint" style="margin-top:10px;">No action needed — this is information.</p>'}
      </div>`).join('');
    $$('#coach-list [data-action]').forEach((b) => b.addEventListener('click', () => runCoachAction(JSON.parse(b.dataset.action), b)));
  } catch (e) {
    $('#coach-list').innerHTML = `<div class="card"><p class="hint">BamCoach could not read telemetry: ${esc(e.message)}</p></div>`;
  }
}

async function runCoachAction(action, btn) {
  if (action.type === 'open-startup') { showPage('performance'); return; }
  if (action.type === 'open-performance') { showPage('performance'); return; }
  if (action.type === 'open-storage') { showPage('performance'); return; }
  if (action.type === 'inspect-process') {
    const p = state.procs.find((x) => x.pid === action.pid);
    if (p) openExplain(p); else { showPage('performance'); toast('Process not found', 'That process is no longer running.'); }
    return;
  }
  if (action.type === 'kill-process') {
    const p = state.procs.find((x) => x.pid === action.pid);
    if (!p) { toast('Process not found', 'That process is no longer running.'); return; }
    const res = await window.bam.endProcess(p.pid, p.name, Math.round((p.memRss || 0) / 1024 / 1024));
    if (res.ok) { toast('Done', `${p.name} was ended. Memory was freed and the action is recorded in Impact.`); refreshCoach(); loadProcesses(); }
    else if (res.cancelled) { /* N11: user cancelled the warning popup — nothing happened, stay quiet. */ }
    else toast('Could not end process', res.error);
    return;
  }
  if (action.type === 'restart-pc') {
    btn.disabled = true;
    try {
      const res = await window.bam.coachAction(action);
      toast(res.ok ? 'Restarting' : 'Cancelled', res.note || res.error || '');
    } catch (e) {
      toast('Could not restart', e && e.message ? e.message : String(e));
    } finally {
      btn.disabled = false;
    }
    return;
  }
}

/* ---------------- N11: multi-select End-process controls ---------------- */
// Injects the "End selected" button + "Select all" tick into the Process
// Explorer header (once), plus an empty header cell for the checkbox column.
function ensureProcBatchControls() {
  const refreshBtn = $('#btn-refresh-procs');
  if (!refreshBtn) return;
  const headRow = $('#proc-table thead tr');
  if (headRow && !headRow.querySelector('th.proc-select-head')) {
    const th = document.createElement('th');
    th.className = 'proc-select-head';
    headRow.prepend(th);
  }
  if (!$('#btn-end-selected')) {
    const btn = document.createElement('button');
    btn.className = 'btn danger small';
    btn.id = 'btn-end-selected';
    btn.textContent = 'End selected';
    btn.addEventListener('click', endSelectedProcesses);
    refreshBtn.parentNode.insertBefore(btn, refreshBtn);
    const label = document.createElement('label');
    label.className = 'hint';
    label.style.cssText = 'display:inline-flex; align-items:center; gap:4px; cursor:pointer;';
    label.innerHTML = '<input type="checkbox" id="proc-select-all"> Select all';
    refreshBtn.parentNode.insertBefore(label, refreshBtn);
    $('#proc-select-all').addEventListener('change', (e) => {
      const visible = $$('#proc-table .proc-select');
      visible.forEach((cb) => {
        cb.checked = e.target.checked;
        const pid = Number(cb.dataset.pid);
        if (e.target.checked) state.selectedPids.add(pid); else state.selectedPids.delete(pid);
      });
      updateProcBatchControls();
    });
  }
  updateProcBatchControls();
}

function updateProcBatchControls() {
  const btn = $('#btn-end-selected');
  const all = $('#proc-select-all');
  if (!btn) return;
  const n = state.selectedPids.size;
  const totalMB = [...state.selectedPids].reduce((s, pid) => {
    const p = state.procs.find((x) => x.pid === pid);
    return s + (p ? Math.round((p.memRss || 0) / 1024 / 1024) : 0);
  }, 0);
  btn.disabled = n === 0;
  btn.textContent = n ? `End selected (${n} · ~${totalMB} MB)` : 'End selected';
  if (all) {
    const visible = $$('#proc-table .proc-select');
    all.checked = visible.length > 0 && visible.every((cb) => cb.checked);
  }
}

async function endSelectedProcesses() {
  const selected = [...state.selectedPids]
    .map((pid) => state.procs.find((x) => x.pid === pid))
    .filter(Boolean)
    .map((p) => ({ pid: p.pid, name: p.name, memMB: Math.round((p.memRss || 0) / 1024 / 1024) }));
  if (!selected.length) return;
  const btn = $('#btn-end-selected');
  if (btn) btn.disabled = true;
  try {
    // One native warning popup for the whole batch is shown by the main
    // process (process:end-many) before anything is killed.
    const res = await window.bam.endProcesses(selected);
    if (res.ok) {
      state.selectedPids.clear();
      toast('Processes ended', `${res.ended} process${res.ended > 1 ? 'es' : ''} ended. ~${res.freedMB || 0} MB freed.${res.failed && res.failed.length ? ` ${res.failed.length} could not be ended.` : ''}`);
      loadProcesses(); refreshCoach();
    } else if (res.cancelled) {
      /* N11: user cancelled the warning popup — nothing was killed. */
    } else {
      toast('Could not end processes', res.error);
    }
  } catch (e) {
    toast('Could not end processes', e && e.message ? e.message : String(e));
  } finally {
    updateProcBatchControls();
  }
}

/* ---------------- Performance ---------------- */
async function loadProcesses() {
  const res = await window.bam.processes();
  state.procs = res.list || [];
  const q = ($('#proc-search').value || '').toLowerCase();
  // N11: multi-select — drop PIDs that are no longer running, then render
  // a checkbox per row. The "End selected" button + "Select all" are
  // injected into the card header once (the header lives in index.html).
  state.selectedPids = new Set([...state.selectedPids].filter((pid) => state.procs.some((p) => p.pid === pid)));
  ensureProcBatchControls();
  const rows = state.procs.filter((p) => !q || (p.name || '').toLowerCase().includes(q) || String(p.pid).includes(q)).slice(0, 120);
  $('#proc-table tbody').innerHTML = rows.map((p) => `
    <tr class="clickable" data-pid="${p.pid}">
      <td><input type="checkbox" class="proc-select" data-pid="${p.pid}" ${state.selectedPids.has(p.pid) ? 'checked' : ''} aria-label="Select ${esc(p.name)}"></td>
      <td><b>${esc(p.name)}</b></td>
      <td class="num">${p.pid}</td>
      <td class="num">${p.cpu != null ? p.cpu.toFixed(1) + '%' : '—'}</td>
      <td class="num">${fmtBytes(p.memRss)}</td>
      <td class="mono">${esc(p.path || '—')}</td>
      <td><button class="btn ghost small" data-why="${p.pid}">Why?</button></td>
    </tr>`).join('') || `<tr><td colspan="7"><p class="hint">No processes match.</p></td></tr>`;
  $$('#proc-table .proc-select').forEach((cb) => cb.addEventListener('click', (e) => {
    e.stopPropagation();
    const pid = Number(cb.dataset.pid);
    if (cb.checked) state.selectedPids.add(pid); else state.selectedPids.delete(pid);
    updateProcBatchControls();
  }));
  $$('#proc-table [data-why]').forEach((b) => b.addEventListener('click', (e) => {
    e.stopPropagation();
    const p = state.procs.find((x) => x.pid === Number(b.dataset.why));
    if (p) openExplain(p);
  }));
  $$('#proc-table tr.clickable').forEach((tr) => tr.addEventListener('click', () => {
    const p = state.procs.find((x) => x.pid === Number(tr.dataset.pid));
    if (p) openExplain(p);
  }));

  // Perf cards
  const o = await window.bam.overview();
  const cpu = await window.bam.cpu();
  const mem = await window.bam.memory();
  $('#perf-cards').innerHTML = `
    <div class="card"><div class="label">CPU</div><div class="big">${o.cpuLoad != null ? Math.round(o.cpuLoad) + '%' : '—'}</div><p class="hint">${esc(cpu.model || '')}</p></div>
    <div class="card"><div class="label">Memory</div><div class="big">${mem.total ? Math.round((mem.used / mem.total) * 100) + '%' : '—'}</div><p class="hint">${mem.total ? fmtBytes(mem.used) + ' of ' + fmtBytes(mem.total) : 'Not available'}</p></div>
    <div class="card"><div class="label">Processes</div><div class="big">${res.all ?? state.procs.length}</div><p class="hint">${res.running != null ? res.running + ' running' : ''}</p></div>
    <div class="card"><div class="label">Uptime</div><div class="big" style="font-size:24px; padding-top:6px;">${fmtUptime(o.uptimeSec)}</div><p class="hint">Since last restart</p></div>`;
}

async function loadStartup() {
  const res = await window.bam.startupList();
  state.startup = res;
  if (!res.available) {
    $('#startup-list').innerHTML = `<p class="hint">${esc(res.reason)}</p>`;
    return;
  }
  if (!res.entries.length) {
    $('#startup-list').innerHTML = '<p class="hint">No startup entries found. That is fine — it means nothing launches at sign-in.</p>';
    return;
  }
  $('#startup-list').innerHTML = res.entries.map((e, i) => `
    <div class="row-flex" style="padding:9px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <div class="grow"><b>${esc(e.name)}</b><br><span class="mono">${esc(e.command)}</span><br><span class="hint">${esc(e.location)}</span></div>
      <span class="pill ${e.enabled ? '' : 'warn'}">${e.enabled ? 'Enabled' : 'Disabled'}</span>
      <label class="toggle"><input type="checkbox" data-startup="${i}" ${e.enabled ? 'checked' : ''}><span class="track"></span></label>
    </div>`).join('');
  $$('#startup-list [data-startup]').forEach((t) => t.addEventListener('change', async () => {
    const e = res.entries[Number(t.dataset.startup)];
    const enable = t.checked;
    t.disabled = true;
    try {
      const r = await window.bam.startupSet(e, enable);
      if (r.ok) {
        toast(enable ? 'Startup item enabled' : 'Startup item disabled',
          enable ? `${e.name} will run at sign-in again.` : `${e.name} will no longer start with Windows. The change is recorded in Time Machine and can be undone.`);
        loadStartup(); refreshCoach();
      } else {
        toast('Could not change startup item', r.error);
        t.checked = !enable;
      }
    } catch (err) {
      toast('Could not change startup item', err && err.message ? err.message : String(err));
      t.checked = !enable;
    } finally {
      t.disabled = false;
    }
  }));
}

async function loadDisks() {
  const d = await window.bam.disks();
  $('#disk-list').innerHTML = d.filesystems.length ? d.filesystems.map((f) => `
    <div style="margin-bottom:14px;">
      <div class="row-flex"><b class="grow">${esc(f.mount)} · ${esc(f.fs)}</b><span class="num">${fmtBytes(f.available)} free of ${fmtBytes(f.size)}</span></div>
      <div class="meter ${f.usePct > 90 ? 'red' : f.usePct > 80 ? 'gold' : 'green'}"><div style="width:${f.usePct}%"></div></div>
    </div>`).join('') + (d.devices.length ? `<p class="hint" style="margin-top:8px;">${d.devices.map((x) => `${esc(x.device)} — ${esc(x.name || x.type)}${x.smartStatus ? ' · SMART: ' + esc(x.smartStatus) : ''}`).join('<br>')}</p>` : '')
    : '<p class="hint">Disk information is not available on this system.</p>';
}

/* ---------------- Why is this running? drawer ---------------- */
async function openExplain(proc) {
  const info = await window.bam.explainProcess(proc);
  const memMB = info.memMB;
  const benefit = info.protected ? 'None — this is a protected Windows component.' :
    info.safeToClose === true ? `Ending it frees roughly ${memMB} MB of memory.` :
    info.safeToClose === false ? 'Do not close this process.' :
    'BamBoost does not know this process well enough to recommend closing it. Check its publisher and path first.';
  $('#drawer-body').innerHTML = `
    <h2>${esc(info.name)}</h2>
    <p class="mono">PID ${info.pid} · Parent PID ${info.ppid ?? '—'}</p>
    <p class="mono" style="margin-top:4px;">${esc(info.path || 'Path not available')}</p>
    <div class="score-row">
      <div class="score-box"><div class="v">${info.genuine.ok === true ? '✓' : info.genuine.ok === false ? '⚠' : '?'}</div><div class="l">Genuine location</div></div>
      <div class="score-box"><div class="v">${memMB} MB</div><div class="l">Memory</div></div>
      <div class="score-box"><div class="v">${info.cpu != null ? info.cpu.toFixed(1) + '%' : '—'}</div><div class="l">CPU</div></div>
      <div class="score-box"><div class="v">${info.priority != null ? esc(String(info.priority)) : '—'}</div><div class="l">Priority</div></div>
    </div>
    ${info.protected ? '<p><span class="pill danger">🛡 Protected — BamBoost will never end this process</span></p>' : ''}
    <div class="explain-block"><h4>What it is</h4><p>${info.known ? esc(info.known.purpose) : 'BamBoost does not have a description for this process in its dictionary. What it can verify is shown below — its path, its resource use, and whether it is running from a genuine location.'}</p></div>
    <div class="explain-block"><h4>Why it is running</h4><p>${info.known ? esc(info.known.why) : 'Unknown. It was started by its parent process (PID ' + (info.ppid ?? 'unknown') + ') or by Windows at sign-in. Check the path above — a well-known app path usually explains it.'}</p></div>
    <div class="explain-block"><h4>Is it in the right place?</h4><p>${esc(info.genuine.reason)}</p></div>
    ${info.note ? `<div class="explain-block"><h4>Good to know</h4><p>${esc(info.note)}</p></div>` : ''}
    <div class="explain-block"><h4>What happens if you close it</h4><p>${info.protected ? 'Nothing — BamBoost refuses to end protected Windows components, because doing so can crash your PC.' : info.safeToClose === true ? 'The app closes. Unsaved work in it is lost, so save first. Windows or the app can restart it later if it is needed.' : info.safeToClose === false ? 'Do not close it. It is a system component or a process other apps depend on.' : 'Uncertain. Only close it if you recognise the app and have saved your work.'}</p></div>
    <div class="explain-block"><h4>Estimated benefit if closed</h4><p>${esc(benefit)}</p></div>
    <div style="margin-top:18px; display:flex; gap:10px;">
      ${info.protected ? '<button class="btn" disabled>Protected — cannot end</button>' : `<button class="btn danger" id="btn-end-proc">End process</button>`}
      <button class="btn ghost" id="btn-close-drawer">Close</button>
    </div>
    <p class="hint" style="margin-top:12px;">Ending a process is recorded in Time Machine and counted in Impact.</p>`;
  $('#drawer').classList.add('open');
  $('#drawer-backdrop').classList.add('open');
  $('#btn-close-drawer').addEventListener('click', closeDrawer);
  const endBtn = $('#btn-end-proc');
  if (endBtn) endBtn.addEventListener('click', async () => {
    endBtn.disabled = true;
    try {
      const res = await window.bam.endProcess(proc.pid, proc.name, memMB);
      if (res.ok) {
        toast('Process ended', `${proc.name} was ended. ~${memMB} MB freed.`);
        closeDrawer(); loadProcesses(); refreshCoach();
      } else if (res.cancelled) {
        /* N11: user cancelled the warning popup — nothing was killed. */
      } else {
        toast('Could not end process', res.error);
      }
    } catch (e) {
      toast('Could not end process', e && e.message ? e.message : String(e));
    } finally {
      endBtn.disabled = false;
    }
  });
  if (info.newlyUnlocked) toastHtml('🧠 New Discovery', `<b>${esc(info.newlyUnlocked.name)}</b><br>${esc(info.newlyUnlocked.desc)}`);
}
function closeDrawer() {
  $('#drawer').classList.remove('open');
  $('#drawer-backdrop').classList.remove('open');
}

/* ---------------- Security ---------------- */
async function loadSecurity() {
  const s = await window.bam.securityStatus();
  const def = s.defender, fw = s.firewall;
  const defPill = !def.available ? '<span class="pill warn">Not available</span>'
    : def.realTimeProtection ? '<span class="pill">Real-time protection ON</span>' : '<span class="pill danger">Real-time protection OFF</span>';
  $('#security-cards').innerHTML = `
    <div class="card"><div class="label">Windows Defender</div>
      <div style="margin:10px 0;">${defPill}</div>
      <p class="hint">${def.available
        ? `Antivirus ${def.antivirusEnabled ? 'enabled' : 'disabled'} · Signatures updated ${def.signaturesUpdated ? fmtTime(def.signaturesUpdated) : 'unknown'}${def.quickScanAgeDays != null ? ` · Last quick scan ${def.quickScanAgeDays} day(s) ago` : ''}`
        : esc(def.reason)}</p></div>
    <div class="card"><div class="label">Firewall</div>
      <div style="margin:10px 0;">${fw.available
        ? (fw.profiles.every((p) => p.on) ? '<span class="pill">All profiles ON</span>' : '<span class="pill danger">A profile is OFF</span>')
        : '<span class="pill warn">Not available</span>'}</div>
      <p class="hint">${fw.available ? fw.profiles.map((p) => `${esc(p.profile)}: ${p.on ? 'on' : 'off'}`).join(' · ') : esc(fw.reason)}</p></div>
    <div class="card"><div class="label">BamShield</div>
      <div style="margin:10px 0;"><span class="pill info">Behavior monitoring active</span></div>
      <p class="hint">ThreatDNA checks process locations against genuine Windows paths. Defender integration is read-only — BamBoost never changes your security settings.</p></div>`;
  const dash = $('#dash-security');
  if (dash) dash.innerHTML = def.available
    ? `<p class="hint">Defender real-time protection: <b style="color:var(--text)">${def.realTimeProtection ? 'ON' : 'OFF'}</b> · Firewall: <b style="color:var(--text)">${fw.available ? (fw.profiles.every((p) => p.on) ? 'ON' : 'check profiles') : 'n/a'}</b></p>`
    : `<p class="hint">${esc(def.reason)}</p>`;
}

async function runScan() {
  const btn = $('#btn-scan');
  btn.disabled = true; btn.textContent = 'Scanning…';
  try {
    const res = await window.bam.securityScan();
    if (!res.findings.length) {
    $('#scan-results').innerHTML = `<div class="card" style="background:rgba(54,231,161,0.08); border-color:rgba(54,231,161,0.3);"><h3 style="color:var(--green);">✓ No threats found</h3><p class="hint" style="margin-top:6px;">Scanned ${res.scanned} running processes. No process is impersonating a Windows system file, and nothing suspicious was found in temporary folders. This is a real check of real processes — not a scare screen.</p></div>`;
  } else {
    $('#scan-results').innerHTML = res.findings.map((f) => `
      <div class="card" style="margin-bottom:10px; border-color:${f.severity === 'danger' ? 'rgba(255,102,122,0.4)' : 'rgba(255,204,102,0.4)'};">
        <div class="row-flex"><h3 class="grow">${esc(f.title)}</h3><span class="pill ${f.severity === 'danger' ? 'danger' : 'warn'}">${f.severity}</span></div>
        <p class="mono" style="margin-top:6px;">${esc(f.path || '')} · PID ${f.pid}</p>
        <p class="hint" style="margin-top:6px;">${esc(f.detail)}</p>
      </div>`).join('');
    }
  } catch (e) {
    $('#scan-results').innerHTML = `<p class="hint">ThreatDNA scan failed: ${esc(e && e.message ? e.message : String(e))} — try again.</p>`;
  } finally {
    btn.disabled = false; btn.textContent = 'Run ThreatDNA Scan';
  }
}

/* ---------------- Time Machine ---------------- */
async function loadTimeline() {
  const events = await window.bam.timeline(state.tmDays || null);
  if (!events.length) {
    $('#timeline').innerHTML = '<p class="hint">Nothing recorded in this period yet. BamBoost records installs, removals, startup changes, driver changes and its own actions as they happen — check back after using your PC for a while, or switch to All Time.</p>';
    return;
  }
  $('#timeline').innerHTML = events.map((e) => `
    <div class="tl-item ${e.severity === 'warning' ? 'warn' : e.severity === 'danger' ? 'danger' : e.severity === 'success' ? 'success' : ''}">
      <div class="t">${fmtTime(e.ts)} · ${esc(e.kind)}</div>
      <div class="ti">${esc(e.title)}</div>
      ${e.detail ? `<div class="de">${esc(e.detail)}</div>` : ''}
      <div style="margin-top:8px;"><button class="btn ghost small" data-undo="${esc(e.id)}">↩ Undo this change</button> <span class="hint" data-undo-info="${esc(e.id)}"></span></div>
    </div>`).join('');
  $$('#timeline [data-undo]').forEach((b) => b.addEventListener('click', async () => {
    const infoEl = document.querySelector(`[data-undo-info="${b.dataset.undo}"]`);
    const info = await window.bam.undoInfo(b.dataset.undo);
    if (!info.possible) {
      if (infoEl) infoEl.textContent = info.reason;
      toast('Cannot undo', info.reason);
      return;
    }
    if (!confirm(`${info.label}?\n\n${info.detail || ''}`)) return;
    const r = await window.bam.undoEvent(b.dataset.undo);
    if (r.ok) { toast('Undone', info.label + ' — recorded in Time Machine.'); loadTimeline(); }
    else toast('Undo failed', r.error || 'Unknown error');
  }));
}

/* ---------------- Gaming ---------------- */
async function loadGaming() {
  const st = await window.bam.boostState();
  state.boostActive = st.active;
  $('#boost-status').innerHTML = st.active
    ? `<span class="pill">🚀 Boost Mode is ON</span> <span class="hint">since ${fmtTime(st.startedAt)} · ${st.pausedPids.length} processes affected</span>`
    : '<span class="pill">Boost Mode is off</span>';
  $('#btn-boost').textContent = st.active ? '■ Stop Boost Mode & Restore' : '🚀 Start Boost Mode';
  if (st.active) {
    $('#boost-detail').innerHTML = st.pausedPids.map((p) => `
      <div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <span class="grow">${esc(p.name)}</span><span class="num">${p.memMB} MB</span><span class="pill info">${esc(p.method)}</span>
      </div>`).join('') || '<p class="hint">No processes needed boosting.</p>';
  } else {
    const before = st.before;
    $('#boost-detail').innerHTML = before ? '<p class="hint">Last Boost Mode session ended. Everything was restored.</p>' : '';
  }
  const o = await window.bam.overview();
  const cpu = await window.bam.cpu();
  $('#gaming-stats').innerHTML = `
    <div class="kv">
      <dt>CPU load</dt><dd class="num">${o.cpuLoad != null ? Math.round(o.cpuLoad) + '%' : na()}</dd>
      <dt>CPU temp</dt><dd class="num">${cpu.temperatureC != null ? Math.round(cpu.temperatureC) + '°C' : na(cpu.tempReason || 'No temperature sensor is exposed.')}</dd>
      <dt>Memory used</dt><dd class="num">${o.memTotal ? fmtBytes(o.memUsed) + ' of ' + fmtBytes(o.memTotal) : na()}</dd>
      <dt>Network</dt><dd class="num">↓ ${fmtBps(o.netDownBps)} · ↑ ${fmtBps(o.netUpBps)}</dd>
    </div>
    <p class="hint" style="margin-top:12px;">FPS is measured by your game, not by BamBoost — BamBoost shows the CPU, memory and temperature headroom it freed, honestly.</p>`;
  loadGameProfiles();
}

async function loadGameProfiles(preselectGame, preselectExe) {
  const el = $('#game-profiles');
  if (!el) return;
  const [res, plans, recs, sugg] = await Promise.all([
    window.bam.gameprofilesList().catch(() => ({ available: false, profiles: [] })),
    window.bam.powerprofilesPlans().catch(() => ({ available: false, plans: [] })),
    window.bam.gameRecords().catch(() => []),
    window.bam.gameprofilesSuggest().catch(() => ({ available: false, suggestions: [] })),
  ]);
  const profiles = res.available ? (res.profiles || []) : [];
  const games = [...new Set([...(recs || []).map((r) => r.game), ...profiles.map((p) => p.game), preselectGame].filter(Boolean))];
  const planOpts = plans.available ? plans.plans.map((p) => `<option value="${esc(p.guid)}">${esc(p.name)}${p.active ? ' (current)' : ''}</option>`).join('') : '';
  const suggestions = (sugg.available && sugg.suggestions) ? sugg.suggestions : [];
  el.innerHTML = (res.available ? '' : `<p class="hint">${esc(res.reason || 'Per-game boost profiles are off in Control Centre.')}</p>`)
    + (suggestions.length ? `<div style="padding:8px; margin-bottom:8px; border:1px solid rgba(54,231,161,0.3); border-radius:8px;">${suggestions.map((s) => `
      <div class="row-flex"><span class="grow">💡 You have boosted <b>${esc(s.game)}</b> ${s.boosts} time(s) — save it as a profile so it applies automatically?</span>
      <button class="btn small" data-gp-suggest-save="${esc(s.game)}">Save profile</button>
      <button class="btn ghost small" data-gp-suggest-dismiss="${esc(s.game)}">Dismiss</button></div>`).join('')}</div>` : '')
    + (profiles.length ? profiles.map((p) => `
      <div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <span class="grow"><b>${esc(p.game)}</b> → ${esc(p.powerPlanName || 'no plan change')} · Boost ${p.boost ? 'on' : 'off'}${p.batteryPlanName ? ` · on battery: ${esc(p.batteryPlanName)}` : ''}<br><span class="hint">Applied ${p.applies || 0} time(s)${p.lastAppliedAt ? ' · last ' + fmtTime(p.lastAppliedAt) : ''}</span></span>
        <button class="btn ghost small" data-gp-remove="${esc(p.game)}">Remove</button>
      </div>`).join('') : '<p class="hint">No per-game profiles yet — save one below and BamBoost applies it whenever that game is in front.</p>')
    + `<div style="margin-top:10px;" class="row-flex">
        <select id="gp-game" style="flex:1;">${games.map((g) => `<option value="${esc(g)}" data-exe="${esc((profiles.find((p) => p.game === g) || {}).exe || '')}" ${g === preselectGame ? 'selected' : ''}>${esc(g)}</option>`).join('') || '<option value="">No games seen yet</option>'}</select>
        <input id="gp-exe" style="flex:1;" placeholder="Game exe, e.g. cs2.exe" value="${esc(preselectExe || '')}">
        <select id="gp-plan" style="flex:1;"><option value="">No plan change</option>${planOpts}</select>
        <label style="font-size:13px;"><input type="checkbox" id="gp-boost" checked> Boost</label>
        <button class="btn small" id="btn-gp-save">Save profile</button>
      </div>
      <div style="margin-top:8px;" class="row-flex">
        <label class="hint" style="flex:1;">On battery, switch to a different plan instead:</label>
        <select id="gp-battery-plan" style="flex:1;"><option value="">Same plan as above</option>${planOpts}</select>
      </div>
      <p class="hint" style="margin-top:6px;">A profile only changes the power plan and Gaming Boost for that game — the same knobs you can set by hand. Profiles never apply to a game BamBoost cannot identify. The battery plan only applies while the laptop is unplugged.</p>`;
  $$('#game-profiles [data-gp-remove]').forEach((b) => b.addEventListener('click', async () => {
    await window.bam.gameprofilesRemove(b.dataset.gpRemove);
    loadGameProfiles();
  }));
  $$('#game-profiles [data-gp-suggest-save]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.gameprofilesSaveFromBoost(b.dataset.gpSuggestSave);
    toast(r.ok ? 'Profile saved' : 'Could not save profile', r.ok ? `${b.dataset.gpSuggestSave} will use its current boost setup automatically.` : (r.error || 'Unknown error'));
    loadGameProfiles();
  }));
  $$('#game-profiles [data-gp-suggest-dismiss]').forEach((b) => b.addEventListener('click', async () => {
    await window.bam.gameprofilesSuggestDismiss(b.dataset.gpSuggestDismiss);
    loadGameProfiles();
  }));
  const gameSel = $('#gp-game');
  const exeInput = $('#gp-exe');
  if (gameSel && exeInput) gameSel.addEventListener('change', () => {
    const opt = gameSel.options[gameSel.selectedIndex];
    if (opt && opt.dataset.exe) exeInput.value = opt.dataset.exe;
  });
  const saveBtn = $('#btn-gp-save');
  if (saveBtn) saveBtn.addEventListener('click', async () => {
    const game = gameSel ? gameSel.value : '';
    let exe = exeInput ? exeInput.value.trim() : '';
    if (exe && !/\.exe$/i.test(exe)) exe += '.exe';
    const planGuid = $('#gp-plan').value;
    const plan = (plans.plans || []).find((p) => p.guid === planGuid);
    if (!game) { toast('Pick a game first', 'No games have been detected yet — launch one, then come back.'); return; }
    // Battery plan: only send the key when one is picked, so an
    // existing battery plan survives a re-save that leaves it alone.
    const payload = { game, exe, powerPlanGuid: planGuid || null, powerPlanName: plan ? plan.name : null, boost: $('#gp-boost').checked };
    const batteryGuid = $('#gp-battery-plan').value;
    if (batteryGuid) {
      const bplan = (plans.plans || []).find((p) => p.guid === batteryGuid);
      payload.batteryPlanGuid = batteryGuid;
      payload.batteryPlanName = bplan ? bplan.name : null;
    }
    const r = await window.bam.gameprofilesSave(payload);
    if (r.ok) { toast('Profile saved', `${game} will use ${plan ? plan.name : 'its current plan'}${$('#gp-boost').checked ? ' + Boost' : ''} from now on.`); loadGameProfiles(); }
    else toast('Could not save profile', r.error || 'Unknown error');
  });
}

async function toggleBoost() {
  const btn = $('#btn-boost');
  btn.disabled = true;
  try {
    if (!state.boostActive) {
      btn.textContent = 'Starting Boost Mode…';
      const res = await window.bam.boostStart();
      toast('🚀 Boost Mode on', `${res.count} background processes suspended or deprioritised. Your game, browser and protected Windows processes were not touched.`);
    } else {
      btn.textContent = 'Restoring…';
      const res = await window.bam.boostStop();
      const ok = res.restored.filter((r) => r.restored).length;
      toast('Boost Mode off', `${ok} of ${res.restored.length} processes restored to normal.`);
    }
  } catch (e) {
    toast('Boost failed', e && e.message ? e.message : String(e));
  } finally {
    btn.disabled = false;
    loadGaming();
  }
}

/* ---------------- Health ---------------- */
async function loadHealth() {
  const [cpu, mem, disks, bat0, gfx0, sys0] = await Promise.all([
    window.bam.cpu(), window.bam.memory(), window.bam.disks(), window.bam.battery(), window.bam.graphics(), window.bam.system(),
  ]);
  const sys = sys0 || {}; // hotfix 1.2.5: getSystem() returns null when the read itself failed
  // N35/N36: getGraphics() / getBattery() return null when the read
  // itself failed — that is "unknown", not "no graphics / no battery".
  // A null battery reads as unavailable (its reason is shown); a null
  // graphics read shows "could not be read" instead of the old
  // "No graphics controller reported."
  const bat = bat0 || { hasBattery: false, reason: 'Battery information could not be read.' };
  const gfx = gfx0 || null;
  $('#health-cards').innerHTML = `
    <div class="card"><div class="label">CPU</div><div class="big" style="font-size:24px; padding-top:6px;">${cpu.temperatureC != null ? Math.round(cpu.temperatureC) + '°C' : '—'}</div>
      <p class="hint">${esc(cpu.model || '')}<br>${cpu.temperatureC != null ? (cpu.temperatureC >= 85 ? 'Running hot — check airflow.' : cpu.temperatureC >= 75 ? 'Warm under load.' : 'Temperature normal.') : na(cpu.tempReason || 'No temperature sensor is exposed on this system.')}</p></div>
    <div class="card"><div class="label">Memory</div><div class="big">${mem.total ? Math.round((mem.used / mem.total) * 100) + '%' : '—'}</div>
      <p class="hint">${mem.total ? fmtBytes(mem.used) + ' used of ' + fmtBytes(mem.total) : na()}${mem.modules.length ? '<br>' + mem.modules.map((m) => `${fmtBytes(m.size)} ${esc(m.type || '')} ${m.speedMHz ? m.speedMHz + ' MHz' : ''}`).join('<br>') : ''}</p></div>
    <div class="card"><div class="label">Battery</div><div class="big">${bat.hasBattery ? bat.percent + '%' : '—'}</div>
      <p class="hint">${bat.hasBattery
        ? `${bat.isCharging ? 'Charging' : 'On battery'}${bat.healthPct != null ? ` · Health ${bat.healthPct}% of original capacity` : ''}${bat.cycleCount != null ? ` · ${bat.cycleCount} cycles` : ''}`
        : esc(bat.reason || 'This PC has no battery (desktop).')}</p></div>
    <div class="card"><div class="label">Storage</div><div class="big">${disks.filesystems.length ? Math.round(disks.filesystems[0].usePct) + '%' : '—'}</div>
      <p class="hint">${disks.filesystems.length ? disks.filesystems.map((f) => `${esc(f.mount)}: ${fmtBytes(f.available)} free`).join('<br>') : na()}${disks.smartAvailable ? '<br>SMART data available.' : '<br>SMART data not exposed for these drives.'}</p></div>
    <div class="card"><div class="label">Graphics</div><div class="big" style="font-size:20px; padding-top:8px;">${gfx && gfx.controllers.length ? esc(gfx.controllers[0].model) : '—'}</div>
      <p class="hint">${gfx && gfx.controllers.length ? gfx.controllers.map((c) => `${esc(c.vendor)} · Driver ${esc(c.driverVersion || 'unknown')}${c.vramMB ? ' · ' + Math.round(c.vramMB / 1024) + ' GB VRAM' : ''}`).join('<br>') : na(gfx ? 'No graphics controller reported.' : 'Graphics information could not be read.')}</p></div>
    <div class="card"><div class="label">Cooling / Fans</div><div class="big" style="font-size:20px; padding-top:8px;">${cpu.temperatureC != null ? Math.round(cpu.temperatureC) + '°C' : '—'}</div>
      <p class="hint">Fan speeds are not exposed by this system's sensors. CPU temperature is the honest signal available${cpu.temperatureC != null ? ' — it is shown above.' : '.'}</p></div>`;
  $('#health-system').innerHTML = `<div class="kv">
    <dt>Device</dt><dd>${esc(sys.manufacturer || '')} ${esc(sys.model || '')}</dd>
    <dt>Operating system</dt><dd>${sys.os ? esc(sys.os.distro) + ' ' + esc(sys.os.release) + ' (' + esc(sys.os.arch) + ')' : na()}</dd>
    <dt>Hostname</dt><dd>${sys.os ? esc(sys.os.hostname) : '—'}</dd>
    <dt>UEFI / Secure Boot</dt><dd>${sys.os ? (sys.os.uefi ? 'UEFI' : 'Legacy BIOS') : '—'}</dd>
  </div>`;
}

/* ---------------- Network ---------------- */
async function loadNetwork() {
  const n = await window.bam.network();
  $('#net-cards').innerHTML = `
    <div class="card"><div class="label">Download</div><div class="big" style="font-size:24px; padding-top:6px;">${fmtBps(n.downBps)}</div><p class="hint">Current throughput</p></div>
    <div class="card"><div class="label">Upload</div><div class="big" style="font-size:24px; padding-top:6px;">${fmtBps(n.upBps)}</div><p class="hint">Current throughput</p></div>
    <div class="card"><div class="label">Ping</div><div class="big">${n.pingMs != null ? Math.round(n.pingMs) + ' ms' : '—'}</div><p class="hint">${n.pingMs != null ? (n.pingMs < 30 ? 'Excellent for gaming.' : n.pingMs < 80 ? 'Fine for most games.' : 'High — check your connection.') : na('Latency probe did not return a value.')}</p></div>
    <div class="card"><div class="label">DNS / Packet loss</div><div class="big" style="font-size:20px; padding-top:8px;">Not measured</div><p class="hint">BamBoost measures ping and throughput live. DNS latency and packet-loss tracking are planned — not shown until they are real measurements.</p></div>`;
  $('#net-adapters').innerHTML = n.interfaces.length ? n.interfaces.map((i) => `
    <div class="row-flex" style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow"><b>${esc(i.iface)}</b> · ${esc(i.type || '')}<br><span class="mono">${esc(i.ip4 || 'no IPv4')} · ${esc(i.mac || '')}</span></span>
      <span class="num">${i.speedMbps ? i.speedMbps + ' Mbps' : ''}</span>
    </div>`).join('') : '<p class="hint">No network adapters reported.</p>';
}

/* ---------------- Programs ---------------- */
let allPrograms = [];
async function loadPrograms() {
  const res = await window.bam.programs();
  allPrograms = res.programs || [];
  const q = ($('#prog-search').value || '').toLowerCase();
  const rows = allPrograms.filter((p) => !q || (p.DisplayName || '').toLowerCase().includes(q) || (p.Publisher || '').toLowerCase().includes(q));
  $('#prog-table tbody').innerHTML = res.available ? (rows.slice(0, 200).map((p) => `
    <tr class="clickable" data-name="${esc(p.DisplayName)}">
      <td><b>${esc(p.DisplayName)}</b></td>
      <td>${esc(p.Publisher || '—')}</td>
      <td>${esc(p.DisplayVersion || '—')}</td>
      <td>${p.InstallDate ? esc(p.InstallDate) : '—'}</td>
      <td class="num">${p.sizeKB ? fmtBytes(p.sizeKB * 1024) : '—'}</td>
    </tr>`).join('') || '<tr><td colspan="5"><p class="hint">No programs match.</p></td></tr>')
    : `<tr><td colspan="5"><p class="hint">${esc(res.reason)}</p></td></tr>`;
  $$('#prog-table tr.clickable').forEach((tr) => tr.addEventListener('click', () => {
    const p = allPrograms.find((x) => x.DisplayName === tr.dataset.name);
    if (!p) return;
    const running = state.procs.filter((x) => (x.name || '').toLowerCase().includes(p.DisplayName.split(' ')[0].toLowerCase()));
    const inStartup = state.startup && state.startup.available ? state.startup.entries.find((e) => e.name.toLowerCase().includes(p.DisplayName.split(' ')[0].toLowerCase())) : null;
    $('#drawer-body').innerHTML = `
      <h2>${esc(p.DisplayName)}</h2>
      <p class="hint">Program profile</p>
      <div class="kv" style="margin-top:14px;">
        <dt>Publisher</dt><dd>${esc(p.Publisher || 'Unknown')}</dd>
        <dt>Version</dt><dd>${esc(p.DisplayVersion || 'Unknown')}</dd>
        <dt>Installed</dt><dd>${esc(p.InstallDate || 'Unknown')}</dd>
        <dt>Size</dt><dd>${p.sizeKB ? fmtBytes(p.sizeKB * 1024) : 'Not reported'}</dd>
        <dt>Running now</dt><dd>${running.length ? running.map((r) => `${esc(r.name)} (${fmtBytes(r.memRss)})`).join(', ') : 'Not currently running'}</dd>
        <dt>Starts with Windows</dt><dd>${inStartup ? (inStartup.enabled ? 'Yes — enabled' : 'Yes — disabled by you or by BamBoost') : 'No startup entry found'}</dd>
      </div>
      <div style="margin-top:18px;"><button class="btn ghost" id="btn-close-drawer2">Close</button></div>`;
    $('#drawer').classList.add('open');
    $('#drawer-backdrop').classList.add('open');
    $('#btn-close-drawer2').addEventListener('click', closeDrawer);
  }));
}

/* ---------------- Impact ---------------- */
async function loadImpact() {
  const res = await window.bam.impact();
  const imp = res.impact;
  const actions = res.actionsByPeriod[state.impactPeriod] ?? res.actionsByPeriod.lifetime;
  $('#impact-cards').innerHTML = `
    <div class="card"><div class="label">RAM freed</div><div class="big">${(imp.ramFreedMB / 1024).toFixed(2)} GB</div><p class="hint">By ending processes in BamBoost</p></div>
    <div class="card"><div class="label">Processes closed</div><div class="big">${imp.processesClosed}</div><p class="hint">Through BamBoost actions</p></div>
    <div class="card"><div class="label">Startup items disabled</div><div class="big">${imp.startupDisabled}</div><p class="hint">Faster sign-ins</p></div>
    <div class="card"><div class="label">Threats flagged</div><div class="big">${imp.threatsFlagged}</div><p class="hint">By ThreatDNA scans</p></div>
    <div class="card"><div class="label">Actions taken</div><div class="big">${state.impactPeriod === 'lifetime' ? imp.actionsTaken : actions}</div><p class="hint">${state.impactPeriod === 'lifetime' ? 'All time' : 'In this period (from recorded actions)'}</p></div>
    <div class="card"><div class="label">Problems diagnosed</div><div class="big">${imp.problemsDiagnosed}</div><p class="hint">Via BamCoach &amp; scans</p></div>`;
  const score = imp.actionsTaken * 10 + imp.processesClosed * 5 + imp.startupDisabled * 15 + imp.threatsFlagged * 20;
  $('#impact-score').innerHTML = `
    <div class="big">${score}</div>
    <p class="hint" style="margin-top:6px;">Your Impact Score is personal progress only — not XP, not levels, not competitive. It grows when you understand your PC, solve problems and take real actions. Formula: 10 per action + 5 per process closed + 15 per startup item disabled + 20 per threat flagged.</p>`;
}

/* ---------------- Discoveries ---------------- */
const DISCOVERY_ICONS = {
  'first-why': '🔍', 'memory-detective': '🧠', 'startup-investigator': '🚀',
  'system-historian': '🕒', 'security-analyst': '🛡', 'game-booster': '🎮',
  'coach-listener': '💡', 'impact-watcher': '📈',
};
async function loadDiscoveries() {
  const res = await window.bam.discoveries();
  $('#discovery-grid').innerHTML = Object.entries(res.catalogue).map(([id, d]) => {
    const un = res.unlocked[id];
    return `<div class="card discovery ${un ? '' : 'locked'}">
      <div class="d-ico">${DISCOVERY_ICONS[id] || '✦'}</div>
      <h3>${esc(d.name)}</h3>
      <p class="hint" style="margin-top:6px;">${esc(d.desc)}</p>
      <p style="margin-top:10px;">${un ? `<span class="pill">Unlocked ${fmtTime(un.unlockedAt)}</span>` : '<span class="pill info">Not yet discovered</span>'}</p>
    </div>`;
  }).join('');
}

/* ---------------- Account / Settings ---------------- */
// Batch 5: sign-in is mandatory. loadAccount shows the SIGNED-IN user
// (name, email, DOB, plan, created date, linked accounts) — the old
// batch-4 name/email edit boxes are gone; the email is the login and
// cannot be changed from here.
async function loadAccount() {
  const p = await window.bam.profile();
  $('#profile-name').value = p.displayName || '';
  const sys = (await window.bam.system()) || {}; // hotfix 1.2.5: getSystem() returns null when the read itself failed
  $('#profile-info').innerHTML = `<div class="kv">
    <dt>Device</dt><dd>${esc(sys.manufacturer || '')} ${esc(sys.model || '')}</dd>
    <dt>Hostname</dt><dd>${esc(sys.os ? sys.os.hostname : '')}</dd>
    <dt>Cloud sync</dt><dd>Not yet available — coming with the BamBoost server. Nothing is uploaded.</dd>
  </div>`;
  try {
    const acc = await window.bam.accountGet();
    const infoEl = $('#account-info');
    if (!infoEl) return;
    if (!acc) {
      infoEl.innerHTML = '<p class="hint">Not signed in. Sign in from the lock screen to see your account.</p>';
      return;
    }
    const plan = (acc.plan || 'free').toLowerCase();
    const planLabel = plan === 'pro' ? 'Pro' : plan === 'family' ? 'Family' : 'Free';
    const includes = plan === 'pro'
      ? 'Autopilot automation, unlimited history, advanced reports, premium themes, deep scans.'
      : plan === 'family'
        ? 'Everything in Pro, for multiple PCs, with Family Shield plain-English status.'
        : 'Core monitoring, Performance &amp; Security, Time Machine basics, BamCoach basics, Impact dashboard — free forever, never locked.';
    infoEl.innerHTML = `<div class="kv">
      <dt>Name</dt><dd>${esc(acc.name || '—')}</dd>
      <dt>Email</dt><dd>${esc(acc.email || '—')}</dd>
      <dt>Date of birth</dt><dd>${acc.dob ? esc(acc.dob) : '—'}</dd>
      <dt>Current plan</dt><dd><b>${esc(planLabel)}</b> — ${includes}</dd>
      <dt>Account since</dt><dd>${acc.createdAt ? fmtTime(acc.createdAt) : '—'}</dd>
      <dt>Stored</dt><dd>${acc.source === 'server' ? 'On the BamBoost server (verified there).' : 'On this PC only — cloud backup comes when the server is live.'}</dd>
      <dt>Linked accounts</dt><dd>${(acc.linked && acc.linked.length) ? acc.linked.map((l) => esc(l.provider)).join(', ') : 'None linked yet.'}</dd>
    </div>`;
  } catch (e) { /* account area stays empty — the profile above still works */ }
}

/* ---------------- Batch 5: auth gate + sign-in / sign-up ---------------- */
let authUnlockResolve = null;
function showAuthView(view) {
  ['signin', 'signup', 'recovery', 'forgot'].forEach((v) => {
    const el = $('#auth-view-' + v);
    if (el) el.hidden = v !== view;
  });
}
function authError(view, msg) {
  const el = $('#auth-' + (view === 'signin' ? 'in' : view === 'signup' ? 'up' : view === 'forgot' ? 'fg' : 'recovery') + '-error');
  if (el) el.textContent = msg || '';
}
// Honest client-side strength meter (display only — the main process
// enforces the 8-character minimum). Length + variety; never claims
// anything is "uncrackable".
function authStrength(pw) {
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
  if (/[0-9]/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  return { score: Math.min(score, 5), label: score <= 1 ? 'Weak' : score === 2 ? 'Fair' : score === 3 ? 'Good' : score === 4 ? 'Strong' : 'Very strong' };
}
function unlockApp(account) {
  state.authed = true;
  state.authAccount = account || null;
  const screen = $('#auth-screen');
  if (screen) screen.hidden = true;
  if (authUnlockResolve) { const r = authUnlockResolve; authUnlockResolve = null; r(); }
}
function lockApp() {
  state.authed = false;
  state.authAccount = null;
  const screen = $('#auth-screen');
  if (screen) screen.hidden = false;
  showAuthView('signin');
  authError('signin', '');
  const pw = $('#auth-in-password'); if (pw) pw.value = '';
}
async function gateAuth() {
  // Called first in init, before any page loads. Returns only once the
  // user is signed in — the rest of init waits behind the lock screen.
  let st;
  try { st = await window.bam.authStatus(); } catch (e) { st = null; }
  const note = $('#auth-mode-note');
  if (note) {
    if (st && st.serverConfigured) {
      note.textContent = 'Signed in through the BamBoost server at ' + st.serverUrl + ' — your session and plan are verified there.';
      note.classList.add('server');
    } else {
      note.textContent = 'Accounts are stored on this PC for now — cloud backup comes when the server is live.';
      note.classList.remove('server');
    }
  }
  if (st && st.authed && st.account) { unlockApp(st.account); return; }
  // Legacy batch-4 account (name/email, no password): offer to complete
  // sign-up with the old details prefilled — it does NOT auto-login.
  if (st && st.legacy) {
    if ($('#auth-up-name')) $('#auth-up-name').value = st.legacy.name || '';
    if ($('#auth-up-email')) $('#auth-up-email').value = st.legacy.email || '';
    if ($('#auth-in-email')) $('#auth-in-email').value = st.legacy.email || '';
    showAuthView('signup');
    authError('signup', 'Your old BamBoost profile had no password, so it cannot sign you in. Create your account again below — your name and email are already filled in.');
  } else {
    showAuthView('signin');
  }
  const screen = $('#auth-screen');
  if (screen) screen.hidden = false;
  await new Promise((resolve) => { authUnlockResolve = resolve; });
}
function bindAuth() {
  // Show/hide password toggles.
  $$('[data-toggle-pw]').forEach((b) => b.addEventListener('click', () => {
    const input = document.getElementById(b.dataset.togglePw);
    if (!input) return;
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    b.textContent = show ? 'Hide' : 'Show';
  }));
  // Live strength meter on sign-up.
  const pwUp = $('#auth-up-password');
  if (pwUp) pwUp.addEventListener('input', () => {
    const s = authStrength(pwUp.value);
    const bar = $('#auth-strength .meter > div');
    const label = $('#auth-strength-label');
    if (bar) bar.style.width = (s.score / 5 * 100) + '%';
    if (label) label.textContent = pwUp.value ? s.label + ' — longer, with mixed case, numbers and symbols, is stronger. No password is uncrackable — don\'t reuse one from anywhere else.' : 'Longer, with mixed case, numbers and symbols, is stronger. No password is uncrackable — don\'t reuse one from anywhere else.';
  });
  // View switching.
  $('#link-auth-signup').addEventListener('click', () => { showAuthView('signup'); authError('signup', ''); });
  $('#link-auth-back-signin').addEventListener('click', () => { showAuthView('signin'); authError('signin', ''); });
  $('#link-auth-forgot').addEventListener('click', () => { showAuthView('forgot'); authError('forgot', ''); });
  $('#link-auth-forgot-back').addEventListener('click', () => { showAuthView('signin'); authError('signin', ''); });
  // Linked accounts — honestly "coming soon", never a fake OAuth flow.
  $$('[data-linked]').forEach((b) => b.addEventListener('click', () => {
    toast(b.dataset.linked + ' sign-in — coming soon', 'There is no ' + b.dataset.linked + ' sign-in yet: no OAuth app exists. This button does nothing until it does — BamBoost never fakes a login.');
  }));
  // Sign in.
  $('#btn-auth-signin').addEventListener('click', async () => {
    const btn = $('#btn-auth-signin');
    btn.disabled = true;
    try {
      const r = await window.bam.authSignin({ email: $('#auth-in-email').value, password: $('#auth-in-password').value });
      if (r.ok) { $('#auth-in-password').value = ''; unlockApp(r.account); toast('Welcome back', 'Signed in as ' + (r.account.name || r.account.email) + '.'); }
      else authError('signin', r.error || 'Could not sign in.');
    } catch (e) {
      authError('signin', e && e.message ? e.message : String(e));
    } finally {
      btn.disabled = false;
    }
  });
  $('#auth-in-password').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#btn-auth-signin').click(); });
  // Sign up → recovery key (shown once).
  $('#btn-auth-signup').addEventListener('click', async () => {
    const btn = $('#btn-auth-signup');
    btn.disabled = true;
    try {
      const r = await window.bam.authSignup({
        name: $('#auth-up-name').value, dob: $('#auth-up-dob').value,
        email: $('#auth-up-email').value, password: $('#auth-up-password').value,
        confirmPassword: $('#auth-up-confirm').value,
      });
      if (!r.ok) { authError('signup', r.error || 'Could not create the account.'); return; }
      if (r.serverMode || !r.recoveryKey) {
        // Server accounts have no local recovery key — reset is by email
        // once the server has an email provider.
        unlockApp(r.account);
        toast('Account created', 'Your account lives on the BamBoost server. Password reset by email is coming once the server has an email provider.');
        return;
      }
      $('#auth-recovery-key').textContent = r.recoveryKey;
      $('#auth-saved-key').checked = false;
      $('#btn-auth-continue').disabled = true;
      showAuthView('recovery');
      // Clear the password fields now — the key is the only thing on screen.
      $('#auth-up-password').value = ''; $('#auth-up-confirm').value = '';
      state._pendingAccount = r.account;
    } catch (e) {
      authError('signup', e && e.message ? e.message : String(e));
    } finally {
      btn.disabled = false;
    }
  });
  $('#auth-saved-key').addEventListener('change', (e) => { $('#btn-auth-continue').disabled = !e.target.checked; });
  $('#btn-auth-copy-key').addEventListener('click', async () => {
    const key = $('#auth-recovery-key').textContent || '';
    try { await navigator.clipboard.writeText(key); toast('Copied', 'Recovery key copied. Save it somewhere safe — BamBoost will never show it again.'); }
    catch (e) { toast('Copy it by hand', 'Clipboard copy did not work — write the key down: ' + key); }
  });
  $('#btn-auth-continue').addEventListener('click', () => {
    $('#auth-recovery-key').textContent = '';
    const acc = state._pendingAccount || null;
    state._pendingAccount = null;
    unlockApp(acc);
    toast('Account created', 'Save your recovery key somewhere safe — it is the only way back in if you forget your password.');
  });
  // Forgot password — recovery key reset (local) / honest server note.
  $('#btn-auth-reset').addEventListener('click', async () => {
    const btn = $('#btn-auth-reset');
    btn.disabled = true;
    try {
      const r = await window.bam.authRecover({
        email: $('#auth-fg-email').value, recoveryKey: $('#auth-fg-key').value,
        password: $('#auth-fg-password').value, confirmPassword: $('#auth-fg-confirm').value,
      });
      if (!r.ok) { authError('forgot', r.error || 'Could not reset the password.'); return; }
      // A new recovery key is issued — show it once, same as sign-up.
      $('#auth-recovery-key').textContent = r.recoveryKey || '';
      $('#auth-saved-key').checked = false;
      $('#btn-auth-continue').disabled = true;
      showAuthView('recovery');
      $('#auth-fg-password').value = ''; $('#auth-fg-confirm').value = ''; $('#auth-fg-key').value = '';
      state._pendingAccount = r.account;
    } catch (e) {
      authError('forgot', e && e.message ? e.message : String(e));
    } finally {
      btn.disabled = false;
    }
  });
}
async function loadSettings() {
  const s = await window.bam.settings();
  state.settings = s;
  $('#set-animations').checked = !!s.animations;
  $('#set-notifications').checked = !!s.notifications;
  $('#set-expert').checked = !!s.expertMode;
  $('#set-coach').checked = !!s.coachEnabled;
  $('#set-autopilot').checked = !!s.autopilot;
  $('#set-idle-scans').checked = s.idleScans !== false;
  $('#set-shield-watch').checked = s.shieldWatch !== false;
  $('#set-folder-guard').checked = s.folderGuard !== false;
  if ($('#set-cc-text')) $('#set-cc-text').checked = s.ccTextSize === 'large';
  if ($('#set-cc-contrast')) $('#set-cc-contrast').checked = !!s.ccContrast;
  // Batch 5: account server URL (empty = local-only auth).
  if ($('#auth-server-url')) $('#auth-server-url').value = s.authServerUrl || '';
  if ($('#auth-server-status')) $('#auth-server-status').textContent = (s.authServerUrl || '').trim()
    ? 'Server set: ' + (s.authServerUrl || '').trim() + ' — sign-in is verified against that server and your plan comes from it.'
    : 'No server configured — accounts are stored on this PC only. Cloud backup comes when the server is live.';
  document.body.classList.toggle('no-motion', !s.animations);
  document.body.classList.toggle('cc-large-text', s.ccTextSize === 'large');
  document.body.classList.toggle('cc-high-contrast', !!s.ccContrast);
  $('#data-location').textContent = 'Data location: the app\'s userData folder (bamboost-data.json) — use Export to see exactly what is stored.';
}
async function saveSettings() {
  await window.bam.setSettings({
    animations: $('#set-animations').checked,
    notifications: $('#set-notifications').checked,
    expertMode: $('#set-expert').checked,
    coachEnabled: $('#set-coach').checked,
    autopilot: $('#set-autopilot').checked,
    idleScans: $('#set-idle-scans').checked,
    shieldWatch: $('#set-shield-watch').checked,
    folderGuard: $('#set-folder-guard').checked,
    ccTextSize: $('#set-cc-text') ? ($('#set-cc-text').checked ? 'large' : 'normal') : 'normal',
    ccContrast: $('#set-cc-contrast') ? $('#set-cc-contrast').checked : false,
  });
  document.body.classList.toggle('no-motion', !$('#set-animations').checked);
  document.body.classList.toggle('cc-large-text', !!($('#set-cc-text') && $('#set-cc-text').checked));
  document.body.classList.toggle('cc-high-contrast', !!($('#set-cc-contrast') && $('#set-cc-contrast').checked));
  toast('Settings saved', 'Your preferences are stored on this PC only.');
  // The poll rate lives in settings too (telemetryPoll) — re-read it
  // so a change here takes effect without a restart.
  refreshPollRate();
}

/* ---------------- Control Centre + top-8 feature loaders ---------------- */

let ccStateCache = null;
let ccLoadGen = 0;

async function loadControlCentre() {
  // Generation guard: several refreshes can be in flight at once (a
  // toggle flip, a RAM-delta report, a page load). Only the newest
  // fetch may paint — an older one resolving late must never
  // overwrite newer state, or a toggle flips back to its old value
  // on screen even though the save worked (canary auto-kill, Dec 3).
  const gen = ++ccLoadGen;
  const st = await window.bam.ccState();
  if (gen !== ccLoadGen) return;
  ccStateCache = st;
  renderCcFootprint(st);
  renderCcRecommended(st);
  renderCcModes(st);
  renderCcProfiles(st);
  renderCcCatalogue(st, ($('#cc-search').value || '').trim().toLowerCase());
  renderCcSchedules(st);
  renderCcChangelog(st);
  renderCcRules(st);
}

function renderCcFootprint(st) {
  const el = $('#cc-footprint');
  const fp = st.footprint || {}; // { rssMB, cpuUserMs, cpuSystemMs }
  const hist = st.footprintHistory || []; // [{ ts, rssMB, cpuPct }] — 10-min samples, 7 days
  const last = hist[hist.length - 1];
  const cpuPct = last && last.cpuPct != null ? last.cpuPct : null;
  const samples = hist.slice(-24);
  const bars = samples.map((s) => `<span title="${fmtTime(s.ts)} — ${s.rssMB} MB${s.cpuPct != null ? ', ' + s.cpuPct + '% CPU' : ''}" style="display:inline-block;width:6px;height:${Math.max(4, Math.min(40, s.rssMB / 6))}px;background:linear-gradient(180deg,var(--cyan),var(--purple));border-radius:2px;margin-right:2px;vertical-align:bottom;"></span>`).join('');
  // 7-day history: daily average RAM from the 10-minute samples.
  const byDay = {};
  hist.forEach((s) => { const d = (s.ts || '').slice(0, 10); if (!byDay[d]) byDay[d] = []; byDay[d].push(s.rssMB); });
  const days = Object.keys(byDay).sort().slice(-7).map((d) => ({ date: d, ramMb: Math.round(byDay[d].reduce((a, b) => a + b, 0) / byDay[d].length) }));
  const week = days.map((d) => `<div style="flex:1;text-align:center;"><div style="height:${Math.max(4, Math.min(48, d.ramMb / 6))}px;background:rgba(54,231,161,0.5);border-radius:3px 3px 0 0;"></div><div class="hint" style="font-size:10px;">${esc(d.date.slice(5))}<br>${d.ramMb} MB</div></div>`).join('');
  // "Your last 3 changes freed Z MB" — from measured deltas on the change log.
  const freedLog = (st.changeLog || []).filter((e) => e.deltaMB != null).slice(0, 3);
  const freedTotal = freedLog.reduce((a, e) => a + (e.deltaMB || 0), 0);
  el.innerHTML = `
    <p style="font-size:16px;">BamBoost is using <b class="num">${fp.rssMB ?? '—'} MB RAM${cpuPct != null ? ` · ${cpuPct}% CPU` : ''}</b> right now${cpuPct == null ? ' <span class="hint">(CPU % appears after the first 10-minute sample)</span>' : ''}.</p>
    <div style="margin-top:8px;">${bars || '<span class="hint">No samples yet — samples are recorded every 10 minutes.</span>'}</div>
    <p class="hint" style="margin-top:8px;">${freedLog.length ? `Your last ${freedLog.length} change(s) freed <b style="color:var(--green);">${freedTotal} MB</b> in total (measured 10 seconds after each flip).` : 'Flip a toggle and BamBoost measures how much RAM it frees — the number shows here.'}</p>
    <p class="hint" style="margin-top:10px;">7-day footprint history (daily average RAM):</p>
    <div class="row-flex" style="align-items:flex-end; margin-top:6px;">${week || '<span class="hint">No daily history yet — it builds up one entry per day.</span>'}</div>`;
}

function renderCcRecommended(st) {
  const el = $('#cc-recommended');
  const recs = st.recommended || [];
  el.innerHTML = recs.length ? recs.map((r) => `<p style="margin:4px 0;"><span class="pill" style="background:rgba(255,204,102,0.15); color:var(--amber);">Recommended for you</span> <b>${esc(r.text)}</b> — ${esc(r.reason)}</p>${r.action === 'cleanup' ? ' <button class="btn ghost small" data-cc-action-cleanup style="margin-top:4px;">Open Disk Cleanup</button>' : ''}`).join('') : '';
  // I36: the disk-cleanup badge takes Brody to the Cleanup page.
  $$('#cc-recommended [data-cc-action-cleanup]').forEach((b) => b.addEventListener('click', () => {
    showPage('performance');
    loadCleanup();
  }));
}

function renderCcModes(st) {
  const el = $('#cc-modes');
  const labels = { featherweight: 'Featherweight', balanced: 'Balanced', fullpower: 'Full Power' };
  const current = st.powerMode || 'balanced';
  el.innerHTML = `<h3 style="margin-bottom:8px;">Power mode — <b>${esc(current === 'custom' ? 'Custom' : labels[current] || current)}</b></h3>
    <div class="row-flex">${['featherweight', 'balanced', 'fullpower'].map((m) => `<button class="btn ${current === m ? 'purple' : 'ghost'}" data-cc-mode="${m}">${labels[m]}</button>`).join('')}
    ${current === 'custom' ? '<span class="hint">Custom — you changed something by hand. Pick a mode to go back to a preset.</span>' : ''}</div>
    <div id="cc-mode-preview" style="margin-top:10px;"></div>`;
  $$('#cc-modes [data-cc-mode]').forEach((b) => b.addEventListener('click', async () => {
    const mode = b.dataset.ccMode;
    const pv = await window.bam.ccModePreview(mode);
    const pvEl = $('#cc-mode-preview');
    if (!pv.ok) { pvEl.innerHTML = `<p style="color:var(--amber);">${esc(pv.error || 'Preview failed')}</p>`; return; }
    const changes = pv.changes || [];
    pvEl.innerHTML = `<div class="card" style="background:rgba(139,92,246,0.08);">
      <b>Switch to ${esc(labels[mode])}?</b>
      <p class="hint" style="margin:8px 0;">${changes.length ? changes.map((d) => `${esc(d.name)}: ${d.from ? 'on' : 'off'} → ${d.to ? 'on' : 'off'}${d.measuredMB != null ? ` (measured ${d.measuredMB} MB when last flipped)` : ''}`).join('<br>') : 'Nothing changes — you are already on this preset.'}</p>
      <button class="btn purple" id="btn-cc-mode-confirm">Yes, switch to ${esc(labels[mode])}</button>
      <button class="btn ghost" id="btn-cc-mode-cancel">Keep ${esc(current === 'custom' ? 'Custom' : labels[current] || current)}</button>
    </div>`;
    $('#btn-cc-mode-confirm').addEventListener('click', async () => {
      const res = await window.bam.ccSetMode(mode);
      if (res.ok) { toast('Power mode: ' + labels[mode], res.changed + ' setting(s) changed.'); loadControlCentre(); }
      // M63: the old code silently did nothing when the switch failed.
      else toast('Power mode did not change', res.error || 'Unknown error — your settings were left as they were.');
    });
    $('#btn-cc-mode-cancel').addEventListener('click', () => { pvEl.innerHTML = ''; });
  }));
}

function renderCcProfiles(st) {
  const el = $('#cc-profiles');
  const profiles = st.profiles || [];
  const activeId = st.activeProfile;
  el.innerHTML = `<h3 style="margin-bottom:8px;">Situation profiles</h3>
    ${profiles.map((p, i) => `<div class="row-flex" style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow"><b>${esc(p.name)}</b> ${activeId === p.id ? '<span class="pill" style="background:rgba(54,231,161,0.15); color:var(--green);">ACTIVE</span>' : ''}<br><span class="hint">${esc(p.desc || p.description || '')}</span></span>
      <select data-cc-profile-trigger="${p.id}" class="search" style="max-width:190px;" aria-label="Trigger for ${esc(p.name)}">
        ${[['none', 'No auto-switch'], ['app', 'Foreground app'], ['fullscreen', 'Fullscreen game'], ['battery', 'On battery'], ['time', 'Time of day'], ['wifi', 'Wi-Fi network']].map(([v, l]) => `<option value="${v}" ${((p.trigger && p.trigger.type) || 'none') === v ? 'selected' : ''}>${l}</option>`).join('')}
      </select>
      <button class="btn ghost small" data-cc-profile-up="${p.id}" ${i === 0 ? 'disabled' : ''} title="Higher priority">▲</button>
      <button class="btn ghost small" data-cc-profile-down="${p.id}" ${i === profiles.length - 1 ? 'disabled' : ''} title="Lower priority">▼</button>
      <button class="btn small" data-cc-profile-try="${p.id}">Try it now</button>
    </div>`).join('')}
    <p class="hint" style="margin-top:8px;">Priority decides conflicts: the first profile in this list whose trigger matches wins. App triggers watch for the profile's apps (e.g. Fooocus for AI Session).</p>
    <div class="row-flex" style="margin-top:10px;">
      <span class="hint">Home Wi-Fi network (SSID):</span>
      <input class="search" id="cc-home-ssid" value="${esc(st.homeSsid || '')}" placeholder="e.g. HomeWifi" style="max-width:220px;">
      <button class="btn ghost small" id="btn-cc-home-ssid">Save</button>
      <span class="hint">The Public Wi-Fi profile triggers when you join any other network.</span>
    </div>`;
  $$('#cc-profiles [data-cc-profile-trigger]').forEach((sel) => sel.addEventListener('change', async () => {
    await window.bam.ccProfileTrigger(sel.dataset.ccProfileTrigger, { type: sel.value });
    toast('Profile trigger saved', 'The profile will switch when its trigger matches.');
  }));
  const ssidBtn = $('#btn-cc-home-ssid');
  if (ssidBtn) ssidBtn.addEventListener('click', async () => {
    const r = await window.bam.ccHomeSsid($('#cc-home-ssid').value.trim());
    toast('Home network saved', r.homeSsid ? `“${r.homeSsid}” is your home network now.` : 'Home network cleared — every Wi-Fi network counts as untrusted.');
  });
  $$('#cc-profiles [data-cc-profile-try]').forEach((b) => b.addEventListener('click', async () => {
    const res = await window.bam.ccProfileApply(b.dataset.ccProfileTry);
    if (res.ok) { toast('Profile applied', res.message); loadControlCentre(); }
    else toast('Profile failed', res.error || 'Could not apply profile');
  }));
  const move = async (id, dir) => {
    const order = profiles.map((p) => p.id);
    const idx = order.indexOf(id);
    const ni = idx + dir;
    if (ni < 0 || ni >= order.length) return;
    [order[idx], order[ni]] = [order[ni], order[idx]];
    await window.bam.ccProfileOrder(order);
    loadControlCentre();
  };
  $$('#cc-profiles [data-cc-profile-up]').forEach((b) => b.addEventListener('click', () => move(b.dataset.ccProfileUp, -1)));
  $$('#cc-profiles [data-cc-profile-down]').forEach((b) => b.addEventListener('click', () => move(b.dataset.ccProfileDown, 1)));
}

function renderCcCatalogue(st, filter) {
  const el = $('#cc-catalogue');
  const rows = st.catalogue || [];
  const match = (r) => {
    if (!filter) return true;
    const hay = [r.name, r.oneLiner, r.offCost, r.whoOff].join(' ').toLowerCase();
    return hay.includes(filter);
  };
  const groups = {};
  rows.forEach((r) => { if (match(r)) { (groups[r.group] = groups[r.group] || []).push(r); } });
  const groupNames = Object.keys(groups);
  if (!groupNames.length) { el.innerHTML = '<p class="hint">No settings match that search.</p>'; return; }
  el.innerHTML = groupNames.map((g) => `
    <h3 style="margin:14px 0 6px;">${esc(g)}</h3>
    ${groups[g].map((r) => {
      const cs = st.cpuStats && st.cpuStats[r.id];
      const rd = st.ramDelta && st.ramDelta[r.id];
      const chip = r.notBuilt
        ? `<span class="pill" title="This feature isn't built yet — the switch is off-limits until it is, so it can't pretend to do anything.">Not built yet</span>`
        : r.locked
        ? `<span class="pill" title="${esc(r.lockReason || 'Core protection cannot be turned off.')}">Always on</span>`
        : !r.path
          ? `<span class="pill">Manual tool — open it from its own page</span>`
          : cs && cs.cpuPct != null
            ? `<span class="pill" title="Measured CPU cost of this feature's watcher, from real cpuUsage deltas.">uses ${cs.cpuPct}% CPU (measured over the last ${cs.measuredMinutes} min)</span>`
            : rd
              ? `<span class="pill" title="Measured RAM change 10 seconds after this toggle was last flipped.">${rd.mb >= 0 ? `freed ${rd.mb} MB when last flipped` : `used ${-rd.mb} MB more when last flipped`} · ${fmtTime(rd.at)}</span>`
              : `<span class="pill">not measured yet — flip it and I'll measure</span>`;
      return `<div class="cc-row" style="padding:10px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <div class="row-flex" style="align-items:flex-start;">
          ${r.path ? `<label class="toggle" style="margin-top:2px;"><input type="checkbox" data-cc-toggle="${r.id}" ${r.value ? 'checked' : ''} ${r.locked || r.notBuilt ? 'disabled' : ''} aria-label="${esc(r.name)}"><span class="track"></span></label>` : '<span style="width:44px; flex:0 0 44px;"></span>'}
          <div class="grow">
            <b>${esc(r.name)}</b> ${chip}
            <div class="hint" style="margin-top:2px;">${esc(r.oneLiner || '')}</div>
            ${r.offCost ? `<div class="hint" style="margin-top:2px;">If off: <b style="color:var(--text);">${esc(r.offCost)}</b></div>` : ''}
            <details style="margin-top:4px;"><summary class="hint" style="cursor:pointer;">Explain this setting</summary>
              <div class="hint" style="margin-top:4px;">
                <b style="color:var(--text);">What it does:</b> ${esc(r.oneLiner || '')}<br>
                ${r.offCost ? `<b style="color:var(--text);">What off means:</b> ${esc(r.offCost)}<br>` : ''}
                ${r.notBuilt ? `<b style="color:var(--text);">Not built yet:</b> this feature isn't built yet — the switch is off-limits until it is, so it can't pretend to do anything.<br>` : ''}
                ${r.whoOff ? `<b style="color:var(--text);">Who should turn it off:</b> ${esc(r.whoOff)}<br>` : ''}
                ${r.locked && r.lockReason ? `<b style="color:var(--text);">Why it stays on:</b> ${esc(r.lockReason)}` : ''}
              </div>
            </details>
          </div>
          ${r.path && !r.locked && !r.notBuilt ? `<button class="btn ghost small" data-cc-temp="${r.id}" title="Switch off for 24 hours, then restore and ask how it felt.">Try it for a day</button>` : ''}
        </div>
      </div>`;
    }).join('')}
  `).join('');
  $$('#cc-catalogue [data-cc-toggle]').forEach((cb) => cb.addEventListener('change', async () => {
    const row = rows.find((r) => r.id === cb.dataset.ccToggle);
    const res = await window.bam.ccSetToggle(cb.dataset.ccToggle, cb.checked, 'manual');
    if (res.ok) {
      // Paint the confirmed saved value immediately — never let a
      // re-render show the old value for a save that worked.
      cb.checked = res.value === true;
      // Keep the search cache truthful too, so typing in the filter
      // mid-refresh cannot resurrect the pre-flip value either.
      if (ccStateCache && ccStateCache.catalogue) {
        const cached = ccStateCache.catalogue.find((r) => r.id === cb.dataset.ccToggle);
        if (cached) cached.value = res.value;
      }
      toast(row ? row.name : cb.dataset.ccToggle, cb.checked ? 'On.' : 'Off. ' + (row && row.offCost ? row.offCost : ''));
      loadControlCentre();
    } else {
      // A failed save must not leave a lying toggle behind.
      cb.checked = row ? !!row.value : !cb.checked;
      toast('Could not change', res.error || 'Unknown error');
    }
  }));
  $$('#cc-catalogue [data-cc-temp]').forEach((b) => b.addEventListener('click', async () => {
    const res = await window.bam.ccTempToggle(b.dataset.ccTemp, 24);
    if (res.ok) { toast('Trying it for a day', `Switched off until ${fmtTime(res.offUntil)}. It restores itself and asks how it felt.`); loadControlCentre(); }
    else toast('Could not try it', res.error || 'Unknown error');
  }));
}

function renderCcSchedules(st) {
  const el = $('#cc-schedules');
  const scheds = st.schedules || [];
  el.innerHTML = scheds.map((s) => `
    <div style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <label class="row-flex" style="cursor:pointer;">
        <input type="checkbox" data-cc-sched="${s.id}" ${s.enabled ? 'checked' : ''}>
        <span class="grow"><b>${esc(s.label)}</b><br><span class="hint">Next run ${s.nextRun ? fmtTime(s.nextRun) : 'not scheduled'}${s.lastRun ? ` · last run ${fmtTime(s.lastRun)}` : ''}</span></span>
        <button class="btn ghost small" data-cc-sched-run="${s.id}">Run now</button>
      </label>
    </div>`).join('');
  $$('#cc-schedules [data-cc-sched]').forEach((cb) => cb.addEventListener('change', async () => {
    await window.bam.ccScheduleSet(cb.dataset.ccSched, { enabled: cb.checked });
    toast(cb.checked ? 'Schedule on' : 'Schedule off', 'Runs only when the idle/fullscreen/battery gate is satisfied.');
    loadControlCentre();
  }));
  $$('#cc-schedules [data-cc-sched-run]').forEach((b) => b.addEventListener('click', async () => {
    const res = await window.bam.ccScheduleRun(b.dataset.ccSchedRun);
    if (res.ok) { toast('Schedule run started', 'It runs behind the idle/fullscreen/battery gate — if you are using the PC right now it waits.'); loadControlCentre(); }
    else toast('Schedule failed', res.error || 'Unknown error');
  }));
}

function renderCcChangelog(st) {
  const el = $('#cc-changelog');
  const log = st.changeLog || [];
  const catalogue = st.catalogue || [];
  const revertible = (what) => catalogue.some((r) => r.id === what && r.path);
  el.innerHTML = log.length ? log.map((e) => `
    <div style="padding:7px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <b style="font-size:13px;">${esc(e.what)}</b><br>
      <span class="hint">${fmtTime(e.ts)} · ${esc(e.why)}${e.deltaMB != null ? ` · measured ${e.deltaMB >= 0 ? 'freed ' + e.deltaMB + ' MB' : 'used ' + (-e.deltaMB) + ' MB more'}` : ''}</span>
      ${revertible(e.what) ? `<button class="btn ghost small" data-cc-revert="${e.ts}|${esc(e.what)}" style="margin-left:8px;">Revert</button>` : ''}
    </div>`).join('') : '<p class="hint">No changes yet — the first toggle flip starts the log.</p>';
  $$('#cc-changelog [data-cc-revert]').forEach((b) => b.addEventListener('click', async () => {
    const [ts, what] = b.dataset.ccRevert.split('|');
    const res = await window.bam.ccRevertChange(Number(ts), what);
    toast(res.ok ? 'Reverted' : 'Could not revert', res.ok ? `"${what}" is back to its previous value.` : (res.error || ''));
    loadControlCentre();
  }));
}

async function renderCcRules() {
  const el = $('#cc-rules-list');
  if (!el) return;
  const rules = await window.bam.ccProcRules();
  el.innerHTML = `
    <p class="hint"><b style="color:var(--text);">Priority rules:</b> ${rules.rules.length ? rules.rules.map((r) => `${esc(r.exe)} → ${esc(r.priority)} <button class="btn ghost small" data-cc-rule-rm="${esc(r.exe)}">remove</button>`).join(' · ') : 'none yet'}</p>
    <p class="hint"><b style="color:var(--text);">Disallowed:</b> ${rules.disallowed.length ? rules.disallowed.map((x) => `${esc(x)} <button class="btn ghost small" data-cc-dis-rm="${esc(x)}">remove</button>`).join(' · ') : 'none yet'}</p>
    <p class="hint"><b style="color:var(--text);">Keep running:</b> ${rules.keepRunning.length ? rules.keepRunning.map((r) => `${esc(r.exe)} <button class="btn ghost small" data-cc-keep-rm="${esc(r.exe)}">remove</button>`).join(' · ') : 'none yet'}</p>`;
  $$('#cc-rules-list [data-cc-rule-rm]').forEach((b) => b.addEventListener('click', async () => { await window.bam.ccProcRuleRemove(b.dataset.ccRuleRm); loadControlCentre(); }));
  $$('#cc-rules-list [data-cc-dis-rm]').forEach((b) => b.addEventListener('click', async () => { await window.bam.ccDisallowedRemove(b.dataset.ccDisRm); loadControlCentre(); }));
  $$('#cc-rules-list [data-cc-keep-rm]').forEach((b) => b.addEventListener('click', async () => { await window.bam.ccKeepRunningRemove(b.dataset.ccKeepRm); loadControlCentre(); }));
}

async function loadSleepMode() {
  const el = $('#sleep-list');
  const list = await window.bam.sleepList();
  el.innerHTML = list.length ? list.map((a) => `
    <div class="row-flex" style="padding:7px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow"><b>${esc(a.name || a.exe)}</b> — ${a.state === 'sleeping' ? '💤 sleeping' : 'awake'}${a.freedMB ? ` · freed ${a.freedMB} MB` : ''}<br><span class="hint">added ${a.addedAt ? fmtTime(a.addedAt) : 'recently'}</span></span>
      ${a.state === 'sleeping' ? `<button class="btn small" data-sleep-wake="${esc(a.exe)}">Wake</button>` : `<button class="btn small" data-sleep-sleep="${esc(a.exe)}">Sleep now</button>`}
      <button class="btn ghost small" data-sleep-rm="${esc(a.exe)}">Remove</button>
    </div>`).join('') : '<p class="hint">Nothing in the sleep list yet — pick a background app below.</p>';
  const cands = await window.bam.sleepCandidates();
  const cel = $('#sleep-candidates');
  cel.innerHTML = cands.length ? `<p class="hint" style="margin-bottom:6px;">Background apps using the most RAM right now (browsers, games and system apps are never listed):</p>` + cands.map((c) => `
    <div class="row-flex" style="padding:5px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow"><b>${esc(c.name)}</b> — ${c.memMB} MB · ${c.cpu}% CPU</span>
      <button class="btn ghost small" data-sleep-add="${esc(c.name)}">Sleep this app</button>
    </div>`).join('') : '<p class="hint">No background apps running right now.</p>';
  $$('#sleep-list [data-sleep-wake]').forEach((b) => b.addEventListener('click', async () => { await window.bam.sleepWake(b.dataset.sleepWake); loadSleepMode(); }));
  $$('#sleep-list [data-sleep-sleep]').forEach((b) => b.addEventListener('click', async () => { const r = await window.bam.sleepSleep(b.dataset.sleepSleep); if (!r.ok) toast('Could not sleep', r.error || ''); loadSleepMode(); }));
  // I26: show how many sleeping copies actually woke up.
  $$('#sleep-list [data-sleep-rm]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.sleepRemove(b.dataset.sleepRm);
    if (r && typeof r.resumed === 'number') toast('Woken up', r.note || `${r.resumed} sleeping ${r.resumed === 1 ? 'copy' : 'copies'} of ${b.dataset.sleepRm} resumed.`);
    loadSleepMode();
  }));
  $$('#sleep-candidates [data-sleep-add]').forEach((b) => b.addEventListener('click', async () => { const r = await window.bam.sleepSleep(b.dataset.sleepAdd); if (!r.ok) toast('Could not sleep', r.error || ''); loadSleepMode(); }));
}

async function loadRespGuard() {
  const el = $('#resp-status');
  const st = await window.bam.respStatus();
  const log = st.log || [];
  el.innerHTML = `<p>${st.enabled ? '<span class="pill" style="background:rgba(54,231,161,0.15); color:var(--green);">Watching — on</span>' : '<span class="pill">Off</span>'} ${esc(st.note || '')}</p>
    ${log.length ? `<div style="margin-top:8px;">${log.slice(0, 8).map((a) => `<p class="hint">${fmtTime(a.ts)} — <b style="color:var(--text);">${esc(a.name)}</b> ${a.action === 'lowered' ? 'lowered to Below Normal' : 'restored'} at ${a.cpu}% CPU</p>`).join('')}</div>` : '<p class="hint" style="margin-top:8px;">No actions taken yet — the guard only acts when a background app hogs the CPU.</p>'}`;
}

async function loadRemediation() {
  const el = $('#remediation-status');
  const st = await window.bam.remediationStatus();
  if (!st.available) { el.innerHTML = `<p class="hint">${esc(st.reason || 'Not available.')}</p>`; return; }
  el.innerHTML = `<p>Vault: <b class="num">${fmtBytes((st.vaultMB || 0) * 1024 * 1024)}</b> of ${st.capGB} GB cap · ${st.copies} file copies · watching Documents, Pictures and Desktop</p>
    <p class="hint" style="margin-top:6px;">${st.enabled ? 'On — copies are taken when BamBoost first notices a change. Remember: the very first change to a file may already be in the copy; the vault protects against the second change onwards.' : 'Off — toggle “Ransomware auto-remediation copies” in the Control Centre to turn it on.'}</p>
    ${st.lastCopy ? `<p class="hint" style="margin-top:6px;">Latest copy: ${esc(st.lastCopy.file || '')} (${fmtTime(st.lastCopy.at)})</p>` : ''}`;
}

/* I56/I6: one-by-one review of the saved remediation copies — each file
 * gets its own Keep / Restore / Delete choice. Restoring puts the saved
 * copy back where the file lives; if the file on disk is newer, BamBoost
 * asks before overwriting it (the current file is backed up first). */
async function loadRemediationReview() {
  const el = $('#remediation-status');
  let entries = [];
  try {
    const r = await window.bam.remediationList();
    entries = r.entries || [];
  } catch (e) {
    el.innerHTML = `<p class="hint">Could not list saved copies: ${esc(e && e.message ? e.message : String(e))}</p>`;
    return;
  }
  if (!entries.length) { el.innerHTML = '<p class="hint">No saved copies to review — the vault is empty.</p>'; return; }
  el.innerHTML = `<h3 style="margin:6px 0;">Review saved copies (${entries.length})</h3>
    <p class="hint" style="margin-bottom:8px;">One file at a time — keep the copy, restore it, or delete it. Restoring puts the saved copy back where the file lives.</p>` +
    entries.map((e) => `<div class="card" style="margin-bottom:8px;">
      <div class="row-flex"><b class="grow">${esc(e.original.split(/[\\/]/).pop())}</b>${e.reviewed ? '<span class="pill">Reviewed — kept</span>' : ''}</div>
      <p class="mono" style="margin-top:4px; font-size:12px; word-break:break-all;">${esc(e.original)}</p>
      <p class="hint" style="margin-top:6px;">Saved ${fmtTime(e.quarantinedAt)} · ${fmtBytes(e.size)}${e.hash ? ' · SHA-256 ' + esc(e.hash.slice(0, 12)) + '…' : ''}</p>
      <p class="hint" style="margin-top:4px;">${e.currentNewer ? 'The file on disk is NEWER than this copy — restoring will overwrite it (the current file is backed up first).' : e.current ? 'The file on disk matches this copy.' : 'No file at that location right now.'}</p>
      <div class="row-flex" style="margin-top:8px; gap:6px;">
        <button class="btn ghost small" data-rem-keep="${esc(e.vaultName)}">Keep copy</button>
        <button class="btn small" data-rem-restore="${esc(e.vaultName)}">Restore this copy</button>
        <button class="btn danger small" data-rem-delete="${esc(e.vaultName)}">Delete copy</button>
      </div>
    </div>`).join('');
  $$('#remediation-status [data-rem-restore]').forEach((b) => b.addEventListener('click', async () => {
    let r = await window.bam.remediationRestoreOne(b.dataset.remRestore);
    if (r.needsConfirm) {
      if (!confirm(`The file on disk is newer than this saved copy. Restore anyway? The current file will be backed up first.`)) return;
      r = await window.bam.remediationRestoreOne(b.dataset.remRestore, { force: true });
    }
    if (r.ok) { toast('Restored', 'Saved copy restored.'); loadRemediationReview(); }
    else toast('Restore failed', r.error || 'Unknown error');
  }));
  $$('#remediation-status [data-rem-delete]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm('Delete this saved copy for good? It cannot be recovered afterwards.')) return;
    const r = await window.bam.remediationDeleteOne(b.dataset.remDelete);
    if (r.ok) { toast('Deleted', 'Saved copy deleted.'); loadRemediationReview(); }
    else toast('Delete failed', r.error || 'Unknown error');
  }));
  $$('#remediation-status [data-rem-keep]').forEach((b) => b.addEventListener('click', async () => {
    await window.bam.remediationKeepOne(b.dataset.remKeep);
    toast('Kept', 'Marked as reviewed — the copy stays in the vault.');
    loadRemediationReview();
  }));
}

async function loadBanking() {
  const el = $('#banking-status');
  const st = await window.bam.bankingStatus();
  el.innerHTML = st.active
    ? `<p style="color:var(--green);">🔒 Banking session active — ${esc(st.url || 'your bank')} in a hardened session (throwaway profile, incognito, extensions off). <span class="hint">Browser: ${esc(st.browser || '')} · started ${st.startedAt ? fmtTime(st.startedAt) : 'just now'}</span></p>`
    : `<p class="hint">${st.available ? 'No banking session active. This is a hardened session — not a virtual desktop. ' + esc(st.limit || '') : 'Banking Mode needs Windows (Chrome or Edge) — not available on this system.'}</p>`;
}

async function loadCloudRepStatus() {
  const el = $('#cloudrep-result');
  if (!el) return;
  const st = await window.bam.cloudrepStatus();
  if (!st.configured) {
    el.innerHTML = `<p class="hint">☁️ <b style="color:var(--text);">No reputation feed configured yet.</b> Cloud checks need a feed + free API key — see the README for MalwareBazaar and VirusTotal. Until then, BamBoost only uses its local signature list and says so.</p>`;
    return;
  }
  el.innerHTML = `<p class="hint">Cloud reputation is on (${esc(st.provider)}). Checks send only the file's SHA-256 hash — the file itself is never uploaded.</p>`;
}

async function loadRealBackup() {
  const el = $('#rb-status');
  const st = await window.bam.realbackupStatus();
  if (!st.available) { el.innerHTML = `<p class="hint">${esc(st.reason || 'Not available on this system.')}</p>`; return; }
  el.innerHTML = `<p>Destination: <b>${st.dest ? esc(st.dest) : 'not set yet — pick a drive first'}</b>${st.dest && st.destOk === false ? ' <span style="color:var(--amber);">⚠️ that drive is not connected right now</span>' : ''}</p>
    <p class="hint" style="margin-top:6px;">Backing up: ${st.folders.join(', ')} · ${esc(st.schedule)} at ${st.hour}:00</p>
    <p class="hint">Last backup run: ${st.lastRun ? fmtTime(st.lastRun) : 'never'} · Last good backup: ${st.lastGood ? fmtTime(st.lastGood) : 'none yet'} · Last verified restore: ${st.lastVerified ? fmtTime(st.lastVerified) : 'not yet verified'}</p>
    ${st.lastError ? `<p style="color:var(--amber);">Last error: ${esc(st.lastError)}</p>` : ''}`;
}

async function loadBreachMail() {
  const el = $('#breachmail-status');
  const st = await window.bam.breachmailStatus();
  el.innerHTML = `
    ${st.available ? '<p style="color:var(--green);">✓ Have I Been Pwned API key is set.</p>' : '<p class="hint">⚠️ <b style="color:var(--text);">No API key yet — email breach checks need a paid Have I Been Pwned key.</b> Until Brody provides one, this card cannot check anything and will never invent results. Get one at haveibeenpwned.com/API/Key.</p>'}
    ${st.emails.length ? `<p style="margin-top:8px;">Monitored: ${st.emails.map((e) => `${esc(e.email)} <button class="btn ghost small" data-bm-rm="${esc(e.email)}">remove</button>`).join(' · ')}</p>
    ${st.emails.map((e) => e.lastChecked ? `<p class="hint">${esc(e.email)} — last checked ${fmtTime(e.lastChecked)}: ${(e.breaches || []).length ? `<b style="color:var(--red);">${(e.breaches || []).length} breach(es)</b>: ${esc((e.breaches || []).map((b) => b.name).join(', '))} — change those passwords now.` : 'no breaches found.'}</p>` : '').join('')}` : '<p class="hint">No email addresses monitored yet.</p>'}
    ${st.lastCheck ? `<p class="hint" style="margin-top:6px;">Last check: ${fmtTime(st.lastCheck)}</p>` : ''}`;
  $$('#breachmail-status [data-bm-rm]').forEach((b) => b.addEventListener('click', async () => { await window.bam.breachmailRemove(b.dataset.bmRm); loadBreachMail(); }));
}

async function loadGameOpt() {
  const sel = $('#gameopt-game');
  const list = await window.bam.gameoptList();
  const installed = list.filter((g) => g.installed);
  sel.innerHTML = installed.length ? installed.map((g) => `<option value="${esc(g.name)}">${esc(g.name)} — ${esc(g.configPath)}</option>`).join('') : '<option value="">No supported game found installed</option>';
  sel.disabled = !installed.length;
  const recs = await window.bam.gameoptRecords();
  const el = $('#gameopt-records');
  el.innerHTML = recs.length ? recs.map((r) => `
    <div style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <b>${esc(r.game)}</b> — ${fmtTime(r.appliedAt)} · target ${r.targetFps} FPS · ${r.changes.length} setting(s) changed
      ${r.failed ? `<div style="color:var(--amber); margin-top:4px;">The write failed (${esc(r.error || 'unknown error')}) — the original config was backed up first and is recorded here, so Revert restores it.</div>` : ''}
      <div class="hint">${r.changes.map((c) => `${esc(c.key)}: ${esc(String(c.from))} → ${esc(String(c.to))}`).join('<br>')}</div>
      <button class="btn ghost small" data-gameopt-revert="${esc(r.backupId)}">Revert this change</button>
    </div>`).join('') : '<p class="hint">No settings changes yet — the first optimisation is recorded here with exactly what changed.</p>';
  $$('#gameopt-records [data-gameopt-revert]').forEach((b) => b.addEventListener('click', async () => {
    const res = await window.bam.gameoptRevert(b.dataset.gameoptRevert);
    toast(res.ok ? 'Reverted' : 'Could not revert', res.message || res.error || '');
    loadGameOpt();
  }));
}

async function loadTamperStatus() {
  const el = $('#tamper-status');
  const st = await window.bam.tamperStatus();
  el.innerHTML = st.enabled
    ? `<p>${st.baselineWritten ? '✓ Last-known-good settings backup is written.' : 'No settings backup yet — one is written the next time settings change.'}</p>
      <p class="hint" style="margin-top:6px;">Checks every 30 seconds. If settings are changed outside BamBoost, they are restored from the backup and a Time Machine event is logged.</p>
      ${st.lastCheck ? `<p class="hint">Last check: ${fmtTime(st.lastCheck)}.</p>` : ''}
      ${st.incidents && st.incidents.length ? `<p class="hint" style="margin-top:6px;">Incidents: ${st.incidents.slice(-3).map((i) => `${fmtTime(i.ts)} — ${esc(i.what)}`).join('<br>')}</p>` : ''}
      <p class="hint" style="margin-top:6px;">${esc(st.limit || '')}</p>`
    : `<p class="hint">Tamper Protection is off. Toggle it on in the Control Centre (“Tamper Protection for BamBoost”).</p>`;
}

/* ---------------- Page router ---------------- */
/* Perf sprint 2026-12-02: the heavy disk scans (photo hashing,
 * model walk + hashing, game-library scan) used to run on EVERY
 * visit to their page, even though each section already has its own
 * "Scan…" button. Now they only run when the button is clicked. The
 * placeholder below explains that — and only fills an empty section,
 * so results from a scan earlier this session survive a revisit. */
function lazyPlaceholder(sel, text) {
  const el = $(sel);
  if (el && !el.innerHTML.trim()) el.innerHTML = `<p class="hint">${esc(text)}</p>`;
}

async function loadPage(id) {
  if (id === 'dashboard') {
    const events = await window.bam.timeline(7);
    $('#dash-recent').innerHTML = events.slice(0, 5).map((e) => `
      <div style="padding:7px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <b style="font-size:13px;">${esc(e.title)}</b><br><span class="hint">${fmtTime(e.ts)}</span>
      </div>`).join('') || '<p class="hint">Nothing recorded yet this week.</p>';
    await loadSecurity();
    await refreshCoach();
    await loadAutopilot();
    await loadAimode();
  }
  if (id === 'coach') { refreshCoach(); loadSelfheal(); }
  if (id === 'performance') { loadProcesses(); loadStartup(); loadDisks(); loadBootTime(); loadStaging(); loadTabs(); loadInstallers(); loadAimode(); loadMempressure(); loadStorage(); loadSleepMode(); loadRespGuard(); lazyPlaceholder('#photo-results', 'Duplicate photos are found by hashing your Pictures library (up to 5,000 images). Click "Scan my Pictures" above to run it — nothing is scanned until you ask.'); lazyPlaceholder('#model-list', 'AI models are found by walking your model folders and hashing same-size files. Click "Scan for AI models" above to run it — nothing is scanned until you ask.'); }
  if (id === 'security') { loadSecurity(); loadShield(); loadCFA(); loadBehavioral(); loadCanary(); loadReputationHistory(); loadClipboardLog(); loadEngineStatus(); loadCloudRepStatus(); loadRemediation(); loadBanking(); loadHardware(); }
  if (id === 'aishield') { loadAiShield(); }
  if (id === 'timemachine') loadTimeline();
  if (id === 'gaming') { loadGaming(); loadGameRecords(); loadGamedoctor(); loadGameOpt(); lazyPlaceholder('#gamelauncher-list', 'Click "Show all my games" above to scan your Steam and Epic libraries. Nothing is scanned until you ask.'); }
  if (id === 'health') { loadHealth(); loadBatteryBrain(); loadBackup(); loadSsd(); loadRam(); loadFan(); loadEnergy(); loadRollback(); loadRecovery(); loadCapsule(); loadVram(); loadRealBackup(); }
  if (id === 'network') { loadNetwork(); loadWifi(); loadPorts(); }
  if (id === 'programs') { loadPrograms(); loadContextmenu(); }
  if (id === 'family') { loadFamily(); loadParental(); }
  if (id === 'rescue') { loadRescue(); loadCrash(); }
  if (id === 'repair') { loadRepair(); }
  if (id === 'privacy') { loadPrivacy(); loadMiccam(); loadBreachMail(); loadRecall(); }
  if (id === 'impact') { loadImpact(); loadProof(); loadScoreHistory(); }
  if (id === 'discoveries') loadDiscoveries();
  if (id === 'account') loadAccount();
  if (id === 'settings') { loadSettings(); loadHibernate(); loadPowerProfiles(); loadFocusStatus(); loadControlCentre(); loadTamperStatus(); loadUpdaterStatus(); }
}

/* ---------------- Task 2 + 3 feature loaders ---------------- */

async function loadBootTime() {
  const el = $('#boot-time');
  const [bt, trend] = await Promise.all([window.bam.bootTime(), window.bam.bootTrend()]);
  if (!bt.available) {
    el.innerHTML = `<p class="hint">${esc(bt.reason || 'Boot time is not available on this system.')}</p>`;
    return;
  }
  const hist = (trend || []).slice(-8).reverse();
  const first = hist.length > 1 ? hist[hist.length - 1] : null;
  const last = hist[0];
  const delta = first && last ? (last.sec - first.sec) : null;
  el.innerHTML = `
    <div class="num" style="font-size:34px;">${bt.bootSec}s</div>
    <p class="hint">Measured ${fmtTime(bt.measuredAt)} — boot to usable desktop, from the Windows event log.</p>
    ${hist.length > 1 ? `<p class="hint" style="margin-top:8px;">Trend (last ${hist.length} boots): ${hist.map((h) => h.sec + 's').join(' → ')}${delta != null ? `<br>Change since oldest: <b style="color:${delta <= 0 ? 'var(--green)' : 'var(--amber)'}">${delta > 0 ? '+' : ''}${delta.toFixed(1)}s</b> ${delta <= 0 ? '(faster — staging and startup changes help)' : '(slower — check new startup apps)'}` : ''}</p>` : '<p class="hint" style="margin-top:8px;">Trend builds up over boots — BamBoost records each one.</p>'}`;
}

let cleanupItems = [];
async function loadCleanup() {
  const el = $('#cleanup-list');
  let items = null;
  await safeLoad(el, 'Scanning…', async () => { items = await window.bam.cleanupScan(); });
  if (!items) return;
  cleanupItems = items;
  const total = items.reduce((a, i) => a + i.bytes, 0);
  el.innerHTML = `
    <p class="hint" style="margin-bottom:10px;">Found <b style="color:var(--text)">${fmtBytes(total)}</b> across ${items.length} locations. Tick what to remove — nothing is deleted until you confirm.</p>
    ${items.map((i) => `
      <label class="row-flex" style="padding:7px 0; border-bottom:1px solid rgba(232,241,255,0.05); cursor:pointer;">
        <input type="checkbox" class="cleanup-check" value="${esc(i.id)}" ${i.bytes > 0 ? 'checked' : ''} ${i.bytes === 0 ? 'disabled' : ''}>
        <span class="grow"><b>${esc(i.name)}</b><br><span class="hint">${esc(i.desc)} (${i.files} files)</span></span>
        <span class="num">${fmtBytes(i.bytes)}</span>
      </label>`).join('')}
    <button class="btn danger" id="btn-cleanup-delete" style="margin-top:12px;">Delete selected</button>
    <div id="cleanup-result" style="margin-top:10px;"></div>`;
  $('#btn-cleanup-delete').addEventListener('click', async () => {
    const ids = $$('.cleanup-check:checked').map((c) => c.value);
    if (!ids.length) { toast('Nothing selected', 'Tick at least one item to clean up.'); return; }
    const res = await window.bam.cleanupDelete(ids);
    if (res.cancelled) return;
    if (res.ok) {
      $('#cleanup-result').innerHTML = `<p style="color:var(--green);">✓ Freed ${fmtBytes(res.freed)} — ${res.deletedFiles} files removed. ${res.errors.length ? 'Some files could not be removed: ' + esc(res.errors.slice(0, 3).join('; ')) : ''}</p>`;
      loadCleanup();
    } else toast('Cleanup failed', res.error || 'Unknown error');
  });
}

async function loadFilescan() {
  const pick = await window.bam.filescanPickFolder();
  if (!pick.ok) return;
  const el = $('#filescan-results');
  let res = null;
  await safeLoad(el, `Scanning ${pick.path}… (large folders take a while; duplicates are hashed only for same-size files)`, async () => { res = await window.bam.filescanScan(pick.path); });
  if (!res) return;
  const big = res.bigFiles.slice(0, 15);
  const dups = res.duplicates.slice(0, 10);
  el.innerHTML = `
    <p class="hint">Scanned ${res.scanned} files in ${esc(res.root)}${res.capped ? ' (stopped at the safety cap)' : ''}.</p>
    <h3 style="margin:12px 0 6px;">Files over 100 MB (${res.bigFiles.length})</h3>
    ${big.length ? big.map((f) => `
      <label class="row-flex" style="padding:5px 0; border-bottom:1px solid rgba(232,241,255,0.05); cursor:pointer;">
        <input type="checkbox" class="filescan-check" value="${esc(f.path)}">
        <span class="grow mono" style="font-size:12px; word-break:break-all;">${esc(f.path)}</span><span class="num">${fmtBytes(f.size)}</span>
      </label>`).join('') : '<p class="hint">No files over 100 MB in this folder.</p>'}
    <h3 style="margin:14px 0 6px;">Duplicates (${res.duplicates.length} groups)</h3>
    ${dups.length ? dups.map((d) => `
      <div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <span class="hint">${d.files.length} copies · ${fmtBytes(d.size)} each — keep one, delete the rest:</span>
        ${d.files.map((f) => `
          <label class="row-flex" style="padding:3px 0; cursor:pointer;">
            <input type="checkbox" class="filescan-check" value="${esc(f)}">
            <span class="grow mono" style="font-size:12px; word-break:break-all;">${esc(f)}</span>
          </label>`).join('')}
      </div>`).join('') : '<p class="hint">No duplicate files found.</p>'}
    <button class="btn danger" id="btn-filescan-delete" style="margin-top:12px;">Delete selected files</button>
    <div id="filescan-result" style="margin-top:10px;"></div>`;
  $('#btn-filescan-delete').addEventListener('click', async () => {
    const paths = $$('.filescan-check:checked').map((c) => c.value);
    if (!paths.length) { toast('Nothing selected', 'Tick files to delete.'); return; }
    const r = await window.bam.filescanDelete(paths);
    if (r.cancelled) return;
    if (r.ok) { $('#filescan-result').innerHTML = `<p style="color:var(--green);">✓ Deleted ${r.deleted} file(s), freed ${fmtBytes(r.freed)}.</p>`; }
    else toast('Delete failed', r.error || 'Unknown error');
  });
}

async function loadStaging() {
  const [list, auto] = await Promise.all([window.bam.stagingList(), window.bam.stagingAutostartStatus()]);
  const el = $('#staging-list');
  el.innerHTML = list.length ? list.map((a) => `
    <div class="row-flex" style="padding:7px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow"><b>${esc(a.name)}</b><br><span class="hint">Launches ${a.delaySec}s after sign-in · staged ${fmtTime(a.stagedAt)}</span></span>
      <button class="btn ghost small" data-unstage="${esc(a.name)}">Remove staging</button>
    </div>`).join('') : '<p class="hint">No apps staged yet. Stage an app from the Startup Manager — pick a non-essential app and a delay.</p>';
  $$('#staging-list [data-unstage]').forEach((b) => b.addEventListener('click', async () => {
    await window.bam.stagingRemove(b.dataset.unstage);
    toast('Staging removed', `${b.dataset.unstage} will start normally again.`);
    loadStaging();
  }));
  $('#staging-status').innerHTML = auto.available
    ? `<p class="hint">BamBoost at startup: <b style="color:var(--text)">${auto.enabled ? 'ON — staged apps will launch' : 'OFF — staged apps will NOT launch until you turn this on'}</b></p>
       <button class="btn ghost small" id="btn-staging-autostart">${auto.enabled ? 'Stop BamBoost starting with Windows' : 'Let BamBoost start with Windows'}</button>`
    : `<p class="hint">${esc(auto.reason || 'Startup status unavailable.')}</p>`;
  const btn = $('#btn-staging-autostart');
  if (btn) btn.addEventListener('click', async () => {
    const r = await window.bam.stagingAutostartSet(!auto.enabled);
    if (r.cancelled) return;
    if (r.ok) { toast('Updated', 'BamBoost startup setting changed.'); loadStaging(); }
    else toast('Failed', r.error || 'Unknown error');
  });
}

/* I56: what kind of file this is, from its name only — never a guess
 * about what it does. Anything beyond the type and where it came from
 * is honestly "purpose unknown". */
function quarantineTypeLabel(name) {
  const ext = (name || '').split('.').pop().toLowerCase();
  return {
    exe: 'Windows program', msi: 'Windows installer', dll: 'Windows library (DLL)',
    bat: 'Batch script', cmd: 'Batch script', ps1: 'PowerShell script',
    zip: 'Archive', '7z': 'Archive', rar: 'Archive',
    pdf: 'PDF document', doc: 'Word document', docx: 'Word document',
    xls: 'Spreadsheet', xlsx: 'Spreadsheet', ppt: 'Presentation', pptx: 'Presentation',
    jpg: 'Image', jpeg: 'Image', png: 'Image', gif: 'Image',
    txt: 'Text file', js: 'Script file', vbs: 'Script file',
  }[ext] || 'File';
}

async function loadShield() {
  const findings = await window.bam.shieldFindings();
  const q = await window.bam.shieldQuarantineList();
  $('#shield-list').innerHTML = findings.length ? findings.slice(0, 8).map((f) => `
    <div class="card" style="margin-bottom:8px; border-color:${f.severity === 'danger' ? 'rgba(255,102,122,0.4)' : f.severity === 'warning' ? 'rgba(255,204,102,0.4)' : 'rgba(54,231,161,0.3)'};">
      <div class="row-flex"><b class="grow">${esc(f.file)}</b><span class="pill ${f.severity === 'danger' ? 'danger' : f.severity === 'warning' ? 'warn' : ''}">${f.status}</span></div>
      <p class="hint" style="margin-top:6px;">${f.issues.length ? esc(f.issues.map((i) => i.detail).join(' ')) : 'Signature valid, no mimicry — looks fine.'} · ${fmtBytes(f.size)} · ${fmtTime(f.ts)}</p>
      ${f.status === 'new' && f.issues.length ? `<button class="btn danger small" data-quarantine="${esc(f.id)}" style="margin-top:8px;">Quarantine (move, don't delete)</button> <button class="btn ghost small" data-dismiss="${esc(f.id)}" style="margin-top:8px;">Dismiss</button>` : ''}
    </div>`).join('') : '<p class="hint">No downloads flagged yet. New executables in Downloads will appear here.</p>';
  $$('#shield-list [data-quarantine]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.shieldQuarantine(b.dataset.quarantine);
    if (r.ok) { toast('Quarantined', 'File moved to the quarantine folder. Restore any time.'); loadShield(); }
    else toast('Failed', r.error || 'Unknown error');
  }));
  $$('#shield-list [data-dismiss]').forEach((b) => b.addEventListener('click', () => {
    toast('Dismissed', 'BamBoost will not flag this file again this session.');
    b.closest('.card').style.opacity = '0.5';
  }));
  /* I56: one-by-one quarantine review (Brody's I6 decision) — each file
   * gets its own Keep in quarantine / Restore / Delete for good choice,
   * with full file info. Restore works straight from the vault by name,
   * so it still works after an app restart. */
  $('#quarantine-list').innerHTML = q.length ? `
    <h3 style="margin:10px 0 6px;">Quarantine (${q.length}) — review one file at a time</h3>
    ${q.map((f) => {
      const finding = (f.findingId || '').startsWith('engine-')
        ? null
        : findings.find((x) => x.id === f.findingId);
      const why = finding
        ? (finding.issues.length ? finding.issues.map((i) => i.detail).join(' ') : 'Flagged by the download watcher.')
        : (f.findingId || '').startsWith('engine-')
          ? 'Flagged by the BamShield Engine scan.'
          : 'Flagged by BamShield — the original finding is no longer in the recent list.';
      return `<div class="card" style="margin-bottom:8px;">
        <div class="row-flex"><b class="grow">${esc(f.originalName || f.name)}</b>${f.reviewed ? '<span class="pill">Reviewed — kept in quarantine</span>' : ''}</div>
        <p class="hint" style="margin-top:6px;">${esc(quarantineTypeLabel(f.originalName || f.name))} · ${fmtBytes(f.size)} · quarantined ${fmtTime(f.quarantinedAt)}${f.sha256 ? ' · SHA-256 ' + esc(f.sha256.slice(0, 12)) + '…' : ''}</p>
        <p class="mono" style="margin-top:4px; font-size:12px; word-break:break-all;">${esc(f.originalPath || f.originalName || f.name)}</p>
        <p class="hint" style="margin-top:6px;"><b style="color:var(--text);">Why it was flagged:</b> ${esc(why)}</p>
        <p class="hint" style="margin-top:4px;"><b style="color:var(--text);">What it is most likely for:</b> purpose unknown — BamBoost only knows what kind of file this is and where it came from.</p>
        <div class="row-flex" style="margin-top:8px; gap:6px;">
          <button class="btn ghost small" data-q-keep="${esc(f.name)}">Keep in quarantine</button>
          <button class="btn small" data-q-restore="${esc(f.name)}">Restore</button>
          <button class="btn danger small" data-q-delete="${esc(f.name)}">Delete for good</button>
        </div>
      </div>`;
    }).join('')}
    <p class="hint">Quarantined files are encrypted and moved, never deleted. Restore puts a file back where it came from.</p>` : '';
  $$('#quarantine-list [data-q-restore]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.shieldRestoreVault(b.dataset.qRestore);
    if (r.ok) { toast('Restored', `File moved back to ${r.path || 'its original location'}.`); loadShield(); }
    else toast('Restore failed', r.error || 'Unknown error');
  }));
  $$('#quarantine-list [data-q-delete]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm(`Delete this quarantined file for good? It cannot be recovered afterwards.`)) return;
    const r = await window.bam.shieldDeleteVault(b.dataset.qDelete);
    if (r.ok) { toast('Deleted', 'Quarantined file deleted for good.'); loadShield(); }
    else toast('Delete failed', r.error || 'Unknown error');
  }));
  $$('#quarantine-list [data-q-keep]').forEach((b) => b.addEventListener('click', async () => {
    await window.bam.shieldKeepVault(b.dataset.qKeep);
    toast('Kept in quarantine', 'Marked as reviewed — it stays locked in the vault.');
    loadShield();
  }));
}

async function loadCFA() {
  const cfa = await window.bam.cfaStatus();
  const bursts = await window.bam.guardBursts();
  const blocked = await window.bam.cfaBlocked().catch(() => null);
  const blockedLine = blocked && blocked.available
    ? `<p class="hint" style="margin-top:8px;">Controlled Folder Access blocked <b style="color:var(--text)">${blocked.count}</b> attempt(s)${blocked.auditCount ? ` · ${blocked.auditCount} would-be block(s) in audit mode` : ''}${blocked.capped ? ` · showing the most recent ${blocked.maxEvents} events per type` : ''}${blocked.latest ? ` · latest ${fmtTime(blocked.latest)}` : ''}.</p>${blocked.note ? `<p class="hint">${esc(blocked.note)}</p>` : ''}`
    : (blocked && blocked.reason ? `<p class="hint" style="margin-top:8px;">${esc(blocked.reason)}</p>` : '');
  $('#cfa-status').innerHTML = !cfa.available
    ? `<p class="hint">${esc(cfa.reason)}</p>`
    : `<p style="margin-bottom:8px;">${cfa.enabled ? '<span class="pill">Controlled Folder Access is ON</span>' : '<span class="pill danger">Controlled Folder Access is OFF</span>'}</p>
       <p class="hint">${esc(cfa.label)}</p>
       ${blockedLine}
       <button class="btn ${cfa.enabled ? 'ghost' : ''}" id="btn-cfa" style="margin-top:10px;">${cfa.enabled ? 'Disable Controlled Folder Access' : 'Enable Controlled Folder Access'}</button>`;
  const btn = $('#btn-cfa');
  if (btn) btn.addEventListener('click', async () => {
    const r = await window.bam.cfaSet(!cfa.enabled);
    if (r.cancelled) return;
    if (r.ok) { toast('Updated', 'Controlled Folder Access changed.'); loadCFA(); }
    else toast('Failed', r.error || 'Unknown error');
  });
  $('#guard-bursts').innerHTML = bursts.length ? `
    <h3 style="margin:10px 0 6px;">Recent bursts (${bursts.length})</h3>
    ${bursts.slice(0, 5).map((b) => `<div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><b>${b.changes} changes in ${b.windowSec}s</b> — ${esc(b.dir)}<br><span class="hint">${esc(b.note)} · ${fmtTime(b.ts)}</span></div>`).join('')}` : '<p class="hint" style="margin-top:10px;">No mass-write bursts detected. The guard watches Documents, Pictures and Desktop.</p>';
}

async function loadBrowserAudit() {
  const el = $('#browser-list');
  let res = null;
  await safeLoad(el, 'Reading extension manifests…', async () => { res = await window.bam.browserAudit(); });
  if (!res) return;
  el.innerHTML = `<p class="hint" style="margin-bottom:10px;">${esc(res.trackerNote)} Known-bad list date: ${res.knownBadListDate}.</p>` +
    (res.extensions.length ? res.extensions.map((x) => `
      <div class="card" style="margin-bottom:8px; border-color:${x.knownBad ? 'rgba(255,102,122,0.5)' : 'rgba(232,241,255,0.08)'};">
        <div class="row-flex"><b class="grow">${esc(x.name)}</b><span class="hint">${esc(x.browser)} · v${esc(x.version)}</span></div>
        <p class="hint" style="margin-top:6px;">${x.canReadAllSites ? '⚠ Can read and change data on <b>all websites</b>. ' : ''}${x.canReadCookies ? 'Can read cookies. ' : ''}${x.canReadHistory ? 'Can read browsing history. ' : ''}${x.canReadTabs ? 'Can read open tabs. ' : ''}${!x.canReadAllSites && !x.canReadCookies && !x.canReadHistory && !x.canReadTabs ? 'No broad tracking permissions.' : ''}</p>
        ${x.knownBad ? `<p style="color:var(--red); margin-top:6px;">⛔ Known-bad list match: ${esc(x.knownBad.note)}</p>` : ''}
        ${x.note ? `<p class="hint" style="margin-top:6px;">${esc(x.note)}</p>` : ''}
        ${x.browser !== 'Firefox' && x.dir ? `<button class="btn danger small" data-ext-disable="${esc(x.dir)}" data-ext-name="${esc(x.name)}" style="margin-top:8px;">Disable extension</button>` : x.browser === 'Firefox' ? '<p class="hint" style="margin-top:6px;">Firefox extensions must be disabled in Firefox itself (about:addons).</p>' : ''}
      </div>`).join('') : '<p class="hint">No browser extensions found — or the browsers are not installed.</p>');
  $$('#browser-list [data-ext-disable]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.browserDisable(b.dataset.extDisable, b.dataset.extName);
    if (r.cancelled) return;
    if (r.ok) { toast('Disabled', `"${b.dataset.extName}" will not load next time the browser starts. Re-enable it from this page.`); loadBrowserAudit(); }
    else toast('Failed', r.error || 'Unknown error');
  }));
}

async function loadGameLibs() {
  const el = $('#game-libs');
  let res = null;
  await safeLoad(el, 'Scanning Steam and Epic libraries…', async () => { res = await window.bam.gameLibraries(); });
  if (!res) return;
  const steam = res.steam.available ? res.steam.games : [];
  const epic = res.epic.available ? res.epic.games : [];
  el.innerHTML = `
    ${!res.steam.available ? `<p class="hint">Steam: ${esc(res.steam.reason)}</p>` : ''}
    ${!res.epic.available ? `<p class="hint">Epic: ${esc(res.epic.reason)}</p>` : ''}
    ${steam.length || epic.length ? `<p class="hint" style="margin:8px 0;">Found ${steam.length} Steam game(s), ${epic.length} Epic game(s). Click one to apply its boost profile.</p>
    ${[...steam, ...epic].slice(0, 30).map((g) => `
      <div class="row-flex" style="padding:5px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <span class="grow"><b>${esc(g.name)}</b> <span class="hint">· ${esc(g.source)}${g.sizeOnDisk ? ' · ' + fmtBytes(g.sizeOnDisk) : ''}</span></span>
        <button class="btn ghost small" data-game-boost="${esc(g.name)}">Boost for this game</button>
        <button class="btn ghost small" data-game-save-profile="${esc(g.name)}">Save as profile</button>
      </div>`).join('')}` : '<p class="hint">No installed games found in Steam or Epic libraries.</p>'}`;
  $$('#game-libs [data-game-boost]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.gameBoost(b.dataset.gameBoost);
    if (r.ok) { toast('Game boost on', `${b.dataset.gameBoost} boost applied. Before/after numbers are recorded shortly.`); loadGameRecords(); }
    else toast('Boost failed', r.error || 'Unknown error');
  }));
  $$('#game-libs [data-game-save-profile]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.gameprofilesSaveFromBoost(b.dataset.gameSaveProfile);
    toast(r.ok ? 'Profile saved' : 'Could not save profile', r.ok ? `${b.dataset.gameSaveProfile} will use its current boost setup automatically next time.` : (r.error || 'Unknown error'));
    if (r.ok) loadGameProfiles();
  }));
}

async function loadGameRecords() {
  const recs = await window.bam.gameRecords();
  $('#game-records').innerHTML = recs.length ? recs.slice(0, 10).map((r) => `
    <div style="padding:7px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <b>${esc(r.game)}</b> · ${fmtTime(r.at)}<br>
      <span class="hint">CPU ${r.cpuBefore != null ? r.cpuBefore + '%' : 'n/a'} → ${r.cpuAfter != null ? r.cpuAfter + '%' : 'measuring…'} · Memory ${r.memBefore != null ? r.memBefore + '%' : 'n/a'} → ${r.memAfter != null ? r.memAfter + '%' : 'measuring…'} · ${r.suspended} suspended, ${r.lowered} lowered</span>
    </div>`).join('') : '<p class="hint">No game boosts recorded yet.</p>';
}

async function loadBatteryBrain() {
  const [info, plans] = await Promise.all([window.bam.batteryInfo(), window.bam.powerPlans()]);
  const el = $('#battery-brain');
  if (!info.available) { el.innerHTML = `<p class="hint">${esc(info.reason || 'Battery info unavailable.')}</p>`; return; }
  if (!info.hasBattery) { el.innerHTML = '<p class="hint">This PC has no battery (desktop or VM). Battery Brain is for laptops.</p>'; return; }
  el.innerHTML = `
    <div class="grid c3" style="margin-bottom:10px;">
      <div><div class="label">Charge</div><div class="num">${info.percent}%</div><span class="hint">${info.isCharging ? 'Charging' : info.acConnected ? 'Plugged in' : 'On battery'}</span></div>
      <div><div class="label">Health</div><div class="num">${info.healthPct != null ? info.healthPct + '%' : 'n/a'}</div><span class="hint">${info.maxCapacity != null && info.designedCapacity != null ? fmtMwh(info.maxCapacity) + ' of ' + fmtMwh(info.designedCapacity) : 'Capacity data not exposed'}</span></div>
      <div><div class="label">Cycles</div><div class="num">${info.cycleCount != null ? info.cycleCount : 'n/a'}</div><span class="hint">${info.timeRemaining != null ? 'About ' + Math.round(info.timeRemaining) + ' min left' : ''}</span></div>
    </div>
    ${info.guidance.map((g) => `<p style="margin:6px 0;"><b>${esc(g.title)}</b><br><span class="hint">${esc(g.detail)}</span></p>`).join('')}`;
  $('#power-plans').innerHTML = !plans.available
    ? `<p class="hint">${esc(plans.reason)}</p>`
    : `<p class="hint" style="margin-bottom:8px;">Windows power plans — pick one to switch. Never automatic.</p>` + plans.plans.map((p) => `
      <div class="row-flex" style="padding:5px 0;">
        <span class="grow">${esc(p.name)} ${p.active ? '<span class="pill">active</span>' : ''}</span>
        ${!p.active ? `<button class="btn ghost small" data-plan="${esc(p.guid)}" data-plan-name="${esc(p.name)}">Switch</button>` : ''}
      </div>`).join('');
  $$('#power-plans [data-plan]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.setPowerPlan(b.dataset.plan, b.dataset.planName);
    if (r.cancelled) return;
    if (r.ok) { toast('Power plan switched', `Now using "${b.dataset.planName}".`); loadBatteryBrain(); }
    else toast('Failed', r.error || 'Unknown error');
  }));
}

async function loadUpdatesAll() {
  const el = $('#updates-all');
  el.innerHTML = '<p class="hint">Checking drivers, Windows Update and winget… (Windows Update can take a minute)</p>';
  const res = await window.bam.updatesAll();
  let html = '';
  // Windows updates
  if (!res.windowsUpdates.available) html += `<p class="hint">Windows Update: ${esc(res.windowsUpdates.reason)}</p>`;
  else if (!res.windowsUpdates.count) html += '<p style="color:var(--green);">✓ Windows is up to date — no pending updates found.</p>';
  else html += `<h3 style="margin:10px 0 6px;">Windows updates (${res.windowsUpdates.count})</h3>` + res.windowsUpdates.updates.map((u) => `
    <div style="padding:5px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><b style="font-size:13px;">${esc(u.Title)}</b><br><span class="hint">${u.KB ? 'KB ' + esc(u.KB) + ' · ' : ''}${u.SizeMB} MB · Install from Windows Settings → Windows Update (BamBoost never installs updates itself).</span></div>`).join('');
  // winget
  if (!res.winget.available) html += `<p class="hint" style="margin-top:10px;">App updates (winget): ${esc(res.winget.reason)}</p>`;
  else if (!res.winget.items.length) html += '<p style="color:var(--green); margin-top:10px;">✓ No app updates found via winget.</p>';
  else html += `<h3 style="margin:14px 0 6px;">App updates via winget (${res.winget.items.length})</h3>${res.winget.note ? `<p class="hint">${esc(res.winget.note)}</p>` : ''}` + res.winget.items.map((w) => `
    <div class="row-flex" style="padding:5px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow"><b style="font-size:13px;">${esc(w.name)}</b><br><span class="hint">${esc(w.version)} → ${esc(w.available)}</span></span>
      <button class="btn ghost small" data-winget="${esc(w.id)}" data-winget-name="${esc(w.name)}">Update</button>
    </div>`).join('');
  // drivers summary
  if (res.drivers.available) html += `<p class="hint" style="margin-top:12px;">${res.drivers.drivers.length} drivers installed. Driver versions and dates are listed in the Health → System section; BamBoost never updates drivers automatically.</p>`;
  else html += `<p class="hint" style="margin-top:12px;">Drivers: ${esc(res.drivers.reason)}</p>`;
  el.innerHTML = html;
  $$('#updates-all [data-winget]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.wingetUpgrade(b.dataset.winget, b.dataset.wingetName);
    if (r.cancelled) return;
    if (r.ok) { toast('Updated', `${b.dataset.wingetName} was updated.`); loadUpdatesAll(); }
    else toast('Update failed', r.error || 'Unknown error');
  }));
}

async function loadBackup() {
  const el = $('#backup-status');
  el.innerHTML = '<p class="hint">Checking OneDrive and File History…</p>';
  const res = await window.bam.backupStatus();
  el.innerHTML = `
    <p class="hint">OneDrive folder: <b style="color:var(--text)">${res.oneDriveRoot ? esc(res.oneDriveRoot) : 'not found'}</b> · OneDrive running: <b style="color:var(--text)">${res.oneDriveRunning ? 'yes' : 'no'}</b> · File History: <b style="color:var(--text)">${res.fileHistory.available ? (res.fileHistory.enabled ? 'on' : 'off') : 'unknown'}</b></p>
    ${res.folders.map((f) => `
      <div style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <b>${esc(f.kind)}</b> — ${f.backedUp ? '<span style="color:var(--green);">✓ Evidence of backup</span>' : '<span style="color:var(--amber);">⚠ No evidence of backup</span>'}<br>
        <span class="hint">${esc(f.evidence)}</span><br><span class="mono" style="font-size:11px;">${esc(f.path)}</span>
      </div>`).join('')}
    <p class="hint" style="margin-top:8px;">${esc(res.note)}</p>`;
}

async function loadLan() {
  try {
    const wifi = await window.bam.lanWifi();
    $('#lan-wifi').innerHTML = wifi.available
      ? `<p class="hint">Connected to <b style="color:var(--text)">${esc(wifi.ssid)}</b> · Security: <b style="color:var(--text)">${esc(wifi.security)}</b>${wifi.signalLevel != null ? ' · Signal ' + fmtSignal(wifi.signalLevel) : ''}</p>`
      : `<p class="hint">${esc(wifi.reason)}</p>`;
  } catch (e) {
    $('#lan-wifi').innerHTML = `<p class="hint">Could not read Wi-Fi status: ${esc(e && e.message ? e.message : String(e))}</p>`;
  }
  const el = $('#lan-results');
  let res = null;
  let guardian = null;
  try { guardian = await window.bam.lanGuardianLast(); } catch (e) { /* guardian summary is best-effort */ }
  await safeLoad(el, 'Sweeping your subnet — this takes about 30 seconds…', async () => { res = await window.bam.lanSweep(); });
  if (!res) return;
  if (!res.available) { el.innerHTML = `<p class="hint">${esc(res.reason)}</p>`; return; }
  const guardianHtml = guardian ? `
    <div style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <b>Network guardian</b> <span class="hint">· last sweep ${fmtTime(guardian.at)} · Wi-Fi: ${esc(guardian.security || 'unknown')} · ${(guardian.unknown || []).length} unknown device(s)</span>
      ${(guardian.brandNewUnknown || []).length ? `<br><span class="hint">Brand-new since the last sweep: ${(guardian.brandNewUnknown || []).map((d) => esc(d.ip || d.mac || 'unknown device')).join(', ')}</span>` : ''}
    </div>` : '';
  el.innerHTML = guardianHtml + `
    <p class="hint" style="margin-bottom:10px;">Subnet ${esc(res.subnet)} · Your PC: ${esc(res.localIp)} · Router: ${esc(res.gateway || 'unknown')} · ${res.devices.length} device(s) responding.</p>
    ${res.devices.map((d) => `
      <div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <span class="grow"><b>${esc(d.ip)}</b> ${d.isThisPC ? '<span class="pill">This PC</span>' : ''} ${d.isGateway ? '<span class="pill">Router</span>' : ''} ${d.known ? '<span class="pill">Mine</span>' : '<span class="pill warn">Unknown device</span>'}<br><span class="hint mono" style="font-size:11px;">${esc(d.mac || 'no MAC seen')} · ${esc(d.source)}</span></span>
        ${!d.isThisPC && !d.isGateway && !d.known && d.mac ? `<button class="btn ghost small" data-mac="${esc(d.mac)}">This is mine</button>` : ''}
      </div>`).join('')}
    <p class="hint" style="margin-top:8px;">"Unknown device" just means BamBoost has not seen you label it — not that it is malicious. If you don't recognise a device, check your router's connected-devices list.</p>`;
  $$('#lan-results [data-mac]').forEach((b) => b.addEventListener('click', async () => {
    await window.bam.lanMarkKnown(b.dataset.mac, 'My device');
    toast('Marked as yours', 'BamBoost will remember this device.');
    loadLan();
  }));
}

async function loadDebloat() {
  const el = $('#debloat-list');
  el.innerHTML = '<p class="hint">Listing preinstalled apps…</p>';
  const res = await window.bam.debloatList();
  if (!res.available) { el.innerHTML = `<p class="hint">${esc(res.reason)}</p>`; return; }
  const known = res.apps.filter((a) => a.known);
  el.innerHTML = `<p class="hint" style="margin-bottom:10px;">${res.apps.length} preinstalled apps found, ${known.length} with plain-English explanations. Only safe, known apps are offered for removal.</p>` +
    known.map((a) => `
      <div class="card" style="margin-bottom:8px;">
        <div class="row-flex"><b class="grow">${esc(a.name)}</b>${a.safe ? '<span class="pill">Safe to remove</span>' : '<span class="pill warn">Keep this one</span>'}</div>
        <p class="hint" style="margin-top:6px;">${esc(a.what)}<br><b>What breaks:</b> ${esc(a.breaks)}</p>
        ${a.removable ? `<button class="btn danger small" data-debloat="${esc(a.packageFullName)}" data-debloat-name="${esc(a.name)}" style="margin-top:8px;">Remove this app</button>` : ''}
      </div>`).join('');
  $$('#debloat-list [data-debloat]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.debloatRemove(b.dataset.debloat, b.dataset.debloatName);
    if (r.cancelled) return;
    if (r.ok) { toast('Removed', `${b.dataset.debloatName} was uninstalled.`); loadDebloat(); }
    else toast('Failed', r.error || 'Unknown error');
  }));
}

async function loadUsage() {
  const el = $('#usage-list');
  let res = null;
  await safeLoad(el, 'Reading usage data…', async () => { res = await window.bam.usageUserAssist(); });
  if (!res) return;
  if (!res.available) { el.innerHTML = `<p class="hint">${esc(res.reason)}</p>`; return; }
  const now = Date.now();
  const rows = res.apps.slice(0, 40).map((a) => {
    const last = a.lastRun ? new Date(a.lastRun) : null;
    const days = last ? Math.round((now - last.getTime()) / 86400000) : null;
    return { ...a, days };
  });
  const unused = rows.filter((r) => r.days != null && r.days > 90);
  el.innerHTML = `
    ${unused.length ? `<p style="color:var(--amber); margin-bottom:10px;">⚠ ${unused.length} app(s) not opened in 90+ days (from UserAssist last-run times):</p>` : '<p class="hint" style="margin-bottom:10px;">No apps unused for 90+ days in the data Windows keeps.</p>'}
    ${rows.map((r) => `
      <div class="row-flex" style="padding:5px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <span class="grow"><b style="font-size:13px;">${esc(r.name)}</b><br><span class="hint">${r.runs} launch(es) · last run ${r.lastRun ? fmtTime(r.lastRun) + (r.days > 90 ? ` — <b style="color:var(--amber);">${r.days} days ago</b>` : '') : 'usage unknown'} · source: ${esc(r.source)}</span></span>
      </div>`).join('') || '<p class="hint">No usage data found.</p>'}`;
}

async function loadProof() {
  const proofs = await window.bam.proofList();
  $('#proof-list').innerHTML = proofs.length ? proofs.slice(0, 30).map((p) => `
    <div style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <b>${esc(p.action)}</b> · ${fmtTime(p.ts)}<br>
      <span class="hint">Before: ${esc(String(p.before))} ${esc(p.unit)} → After: ${esc(String(p.after))} ${esc(p.unit)}${p.detail ? ' · ' + esc(p.detail) : ''}</span>
    </div>`).join('') : '<p class="hint">No fixes measured yet. Clean up disk space, end a heavy process or run Boost Mode — the measured before/after will appear here.</p>';
}

async function loadFamily() {
  const pcs = await window.bam.familyList();
  $('#family-grid').innerHTML = pcs.map((pc) => `
    <div class="card">
      <div class="row-flex"><h2 class="grow">${esc(pc.name)}</h2>${pc.live ? '<span class="pill">Live</span>' : '<span class="pill warn">Not connected</span>'}</div>
      <p class="hint" style="margin:8px 0;">${esc(pc.owner ? 'Owner: ' + pc.owner : '')} ${esc(pc.notes || '')}</p>
      ${pc.live ? `<p><b>Score: ${pc.liveScore != null ? pc.liveScore + '/100' : 'n/a'}</b><br><span class="hint">${esc(pc.liveProtection || '')}</span></p>` : `<p class="hint">${esc(pc.statusText)}</p>`}
      ${!pc.live ? `
        <div style="margin-top:12px;">
          <input class="search" id="fam-score-${esc(pc.id)}" placeholder="Last-known score (0–100)" style="max-width:180px;" value="${pc.lastKnown && pc.lastKnown.score != null ? pc.lastKnown.score : ''}">
          <input class="search" id="fam-att-${esc(pc.id)}" placeholder="What needs attention?" style="margin-top:6px;" value="${pc.lastKnown && pc.lastKnown.attention ? esc(pc.lastKnown.attention) : ''}">
          <div class="row-flex" style="margin-top:8px;">
            <button class="btn small" data-fam-save="${esc(pc.id)}">Save status</button>
            <button class="btn ghost small" data-fam-remove="${esc(pc.id)}">Remove PC</button>
          </div>
        </div>` : ''}
    </div>`).join('');
  $$('#family-grid [data-fam-save]').forEach((b) => b.addEventListener('click', async () => {
    const id = b.dataset.famSave;
    // I60: a blank score box means "no score" — Number('') is 0, which
    // used to save a fake 0/100. Only a real number 0–100 is accepted.
    const raw = document.getElementById('fam-score-' + id).value.trim();
    let score = null;
    if (raw !== '') {
      score = Number(raw);
      if (!Number.isFinite(score) || score < 0 || score > 100) {
        toast('Score not saved', 'Enter a number from 0 to 100, or leave the score box blank for no score.');
        return;
      }
    }
    const attention = document.getElementById('fam-att-' + id).value.trim();
    await window.bam.familyUpdateStatus(id, { score, attention, protection: 'Manual status — not a live check' });
    toast('Status saved', 'Last-known status updated with today\'s date.');
    loadFamily();
  }));
  $$('#family-grid [data-fam-remove]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm('Remove this PC from Family Shield?')) return;
    await window.bam.familyRemove(b.dataset.famRemove);
    loadFamily();
  }));
}

async function loadRescue() {
  const el = $('#rescue-results');
  const days = Number($('#rescue-days').value || 7);
  let errs = null, rel = null;
  await safeLoad(el, 'Reading the Windows error logs…', async () => {
    [errs, rel] = await Promise.all([window.bam.rescueErrors(days), window.bam.rescueReliability(days)]);
  });
  if (!errs) return;
  let html = '';
  if (!errs.available) html += `<p class="hint">Error logs: ${esc(errs.reason)}</p>`;
  else if (!errs.events.length) html += '<p style="color:var(--green);">✓ No errors or critical events in the Application/System logs for this period.</p>';
  else {
    const byId = {};
    errs.events.forEach((e) => { byId[e.id] = byId[e.id] || { ...e, count: 0 }; byId[e.id].count += 1; });
    const top = Object.values(byId).sort((a, b) => b.count - a.count).slice(0, 8);
    html += `<h3 style="margin:10px 0 6px;">Top problems (${errs.events.length} error events)</h3>` + top.map((e) => `
      <div class="card" style="margin-bottom:8px;">
        <div class="row-flex"><b class="grow">${esc(e.what)}</b><span class="pill ${e.known ? '' : 'warn'}">${e.count}× · Event ${e.id}</span></div>
        <p class="hint" style="margin-top:6px;">${esc(e.detail)}</p>
        <p class="hint">Last seen ${fmtTime(e.time)} · Source: ${esc(e.source || e.log || '')}</p>
      </div>`).join('');
  }
  if (rel.available && rel.records.length) {
    html += `<h3 style="margin:14px 0 6px;">Reliability Monitor — recent failures</h3>` + rel.records.slice(0, 8).map((r) => `
      <div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><b>${esc(r.what)}</b> — ${esc(r.product || r.source || '')}<br><span class="hint">${esc(r.detail)} · ${fmtTime(r.time)}</span></div>`).join('');
  }
  el.innerHTML = html;
}

async function loadPrivacy() {
  const res = await window.bam.privacyConsent();
  const el = $('#privacy-consent');
  el.innerHTML = Object.entries(res).map(([cap, v]) => {
    if (!v.available) return `<p class="hint"><b>${esc(cap)}:</b> ${esc(v.reason)}</p>`;
    const on = v.global === 'Allow';
    return `
      <div class="row-flex" style="padding:10px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <span class="grow"><b>${esc(cap)}</b> — ${on ? 'apps can request access' : 'access is off for all apps'}${v.apps.length ? `<br><span class="hint">${v.apps.slice(0, 5).map((a) => esc(a.name) + ': ' + esc(a.value)).join(' · ')}${v.apps.length > 5 ? ' · …' : ''}</span>` : ''}</span>
        <button class="btn ${on ? 'danger' : ''} small" data-privacy-cap="${esc(cap)}" data-privacy-val="${on ? 'Deny' : 'Allow'}">${on ? 'Turn off' : 'Turn on'}</button>
      </div>`;
  }).join('');
  $$('#privacy-consent [data-privacy-cap]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.privacySetConsent(b.dataset.privacyCap, b.dataset.privacyVal);
    if (r.cancelled) return;
    if (r.ok) { toast('Updated', `${b.dataset.privacyCap} access changed.`); loadPrivacy(); }
    else toast('Failed', r.error || 'Unknown error');
  }));
}

async function loadAutopilot() {
  const s = await window.bam.settings();
  const el = $('#dash-autopilot');
  if (el) {
    el.innerHTML = s.autopilot
      ? '<p style="color:var(--green);">✓ Autopilot is ON — BamBoost runs quiet and sends one weekly digest. It still always asks before quarantining or deleting anything.</p>'
      : '<p class="hint">Autopilot is off. Turn it on in Settings and BamBoost will run quiet — one weekly digest instead of constant notices.</p>';
  }
  const digestEl = $('#dash-digest');
  if (digestEl) {
    if (!s.autopilot) { digestEl.innerHTML = '<p class="hint">Turn Autopilot on to get a plain-English weekly summary here.</p>'; return; }
    const d = await window.bam.autopilotDigest();
    digestEl.innerHTML = d.summary.map((l) => `<p style="margin:6px 0;">• ${esc(l)}</p>`).join('') + `<p class="hint" style="margin-top:8px;">Generated ${fmtTime(d.generatedAt)} · ${d.counts.events} events this week · ${d.counts.threats} threat-related</p>`;
  }
}

async function showFirstRunReport() {
  const isFirst = await window.bam.firstRun();
  if (!isFirst) return;
  const rep = await window.bam.healthReport();
  const el = $('#report-body');
  el.innerHTML = `
    <div class="num" style="font-size:40px; margin:10px 0;">PC Score: ${rep.score}/100</div>
    <p class="hint">${esc(rep.mood.label)} — ${esc(rep.mood.detail)}</p>
    <h3 style="margin:14px 0 6px;">What BamBoost found</h3>
    ${rep.findings.map((f) => `<div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><span class="grow"><b>${esc(f.label)}</b><br><span class="hint">${esc(f.detail)}</span></span><span class="num">${esc(f.value)}</span></div>`).join('')}
    ${rep.problems.length ? `<h3 style="margin:14px 0 6px;">What needs attention (${rep.problems.length})</h3>` + rep.problems.map((p) => `<div style="padding:6px 0;"><b>${esc(p.title)}</b><br><span class="hint">${esc(p.why)}</span></div>`).join('') : '<p style="color:var(--green); margin-top:14px;">✓ Nothing wrong found. Your PC looks healthy.</p>'}
    <h3 style="margin:14px 0 6px;">What BamBoost already did</h3>
    ${rep.fixed.map((f) => `<p style="margin:4px 0;">✓ ${esc(f)}</p>`).join('')}
    <h3 style="margin:14px 0 6px;">What it left alone — and why</h3>
    ${rep.leftAlone.map((f) => `<p style="margin:4px 0;">• ${esc(f)}</p>`).join('')}
    ${rep.penalties.length ? `<p class="hint" style="margin-top:12px;">Score breakdown: ${rep.penalties.map((p) => esc(p.label) + ' −' + p.points).join(' · ')}</p>` : ''}`;
  $('#first-run-report').style.display = 'block';
  $('#report-backdrop').style.display = 'block';
  $('#btn-report-done').addEventListener('click', async () => {
    await window.bam.healthReportSeen();
    $('#first-run-report').style.display = 'none';
    $('#report-backdrop').style.display = 'none';
  });
}

async function loadTabs() {
  const groups = await window.bam.tabsGroup();
  const rules = await window.bam.tabsSleepRules();
  const cdp = await window.bam.tabsCdpAvailable(9222);
  $('#tab-autosleep').checked = !!rules.enabled;
  $('#tab-idle-min').value = rules.idleMinutes || 30;
  const suspended = await window.bam.tabsSuspended();
  $('#tab-groups').innerHTML = groups.length ? groups.map((g) => `
    <div class="card" style="margin-bottom:10px;">
      <div class="row-flex"><h3 class="grow">${esc(g.browser)}</h3><span class="num">${Math.round(g.totalMem)} MB · ${Math.round(g.totalCpu)}% CPU</span></div>
      <p class="hint" style="margin:6px 0;">${g.processes.length} process(es). ${cdp.available ? 'Tab names available via the debugging port (below).' : 'Tab names are NOT available — the browser is not running with the remote-debugging port. BamBoost will not guess which tab is which.'}</p>
      ${g.processes.filter((p) => p.memMB > 20).slice(0, 12).map((p) => `
        <div class="row-flex" style="padding:4px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
          <span class="grow mono" style="font-size:12px;">${p.renderer ? '▸ renderer' : esc(p.name)} · PID ${p.pid}${p.suspended ? ' · <span style="color:var(--cyan);">sleeping</span>' : ''}</span>
          <span class="num">${p.memMB} MB · ${p.cpu != null ? p.cpu + '%' : 'n/a'}</span>
          ${p.renderer && !p.suspended ? `<button class="btn ghost small" data-tab-sleep="${p.pid}" data-tab-name="${esc(p.name)}">Sleep</button>` : ''}
          ${p.suspended ? `<button class="btn small" data-tab-wake="${p.pid}">Wake</button>` : ''}
        </div>`).join('')}
    </div>`).join('') : '<p class="hint">No browser processes running right now.</p>';
  $$('#tab-groups [data-tab-sleep]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.tabsSleep(Number(b.dataset.tabSleep), b.dataset.tabName);
    if (r.ok) { toast('Tab slept', 'Renderer suspended — the tab stays open. Wake it any time.'); loadTabs(); }
    else toast('Could not sleep', r.error || 'Unknown error');
  }));
  $$('#tab-groups [data-tab-wake]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.tabsWake(Number(b.dataset.tabWake));
    if (r.ok) { toast('Tab awake', 'Renderer resumed.'); loadTabs(); }
    else toast('Could not wake', r.error || 'Unknown error');
  }));
  // CDP tab list (only when the debugging port is on).
  const tabList = $('#tab-list');
  if (cdp.available) {
    const res = await window.bam.tabsCdp(9222);
    tabList.innerHTML = res.ok && res.tabs.length ? `
      <h3 style="margin:10px 0 6px;">Open tabs (${res.tabs.length}) — via the debugging port</h3>
      ${res.tabs.map((t) => `
        <div class="row-flex" style="padding:5px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
          <span class="grow" style="font-size:13px;"><b>${esc(t.title)}</b><br><span class="hint mono" style="font-size:11px;">${esc(t.url)}</span></span>
          <button class="btn ghost small" data-tab-close="${esc(t.id)}">Close tab</button>
        </div>`).join('')}` : '<p class="hint">Debugging port is on, but no tabs were listed.</p>';
    $$('#tab-list [data-tab-close]').forEach((b) => b.addEventListener('click', async () => {
      const r = await window.bam.tabsClose(9222, b.dataset.tabClose);
      if (r && !r.cancelled) loadTabs();
    }));
  } else {
    const firstBrowser = groups[0];
    tabList.innerHTML = `<p class="hint" style="margin-top:8px;">To see tab titles, relaunch the browser with the debugging port. BamBoost will ask first and explain why.</p>` +
      (firstBrowser ? `<button class="btn" id="btn-tab-relaunch">Relaunch ${esc(firstBrowser.browser)} with tab view</button>` : '');
    const btn = $('#btn-tab-relaunch');
    if (btn) btn.addEventListener('click', async () => {
      const procs = await window.bam.processes();
      const main = procs.list.find((p) => (p.name || '').toLowerCase().includes(firstBrowser.browser.toLowerCase()) && p.path);
      const exe = main ? main.path : null;
      if (!exe) { toast('Could not find the browser executable', 'Launch the browser first, then try again.'); return; }
      const r = await window.bam.tabsRelaunch(exe, firstBrowser.browser);
      if (r.cancelled) return;
      if (r.ok) { toast('Relaunching', `${firstBrowser.browser} is restarting with the debugging port. Give it a moment, then refresh this page.`); setTimeout(loadTabs, 8000); }
      else toast('Relaunch failed', r.error || 'Unknown error');
    });
  }
  $('#tab-suspended').innerHTML = suspended.length ? `
    <h3 style="margin:10px 0 6px;">Sleeping tabs (${suspended.length})</h3>
    ${suspended.map((s) => `<div class="row-flex" style="padding:4px 0;"><span class="grow">${esc(s.browser)} · PID ${s.pid} · ${esc(s.name)} · since ${fmtTime(s.suspendedAt)}</span><button class="btn small" data-tab-wake2="${s.pid}">Wake</button></div>`).join('')}` : '';
  $$('#tab-suspended [data-tab-wake2]').forEach((b) => b.addEventListener('click', async () => {
    await window.bam.tabsWake(Number(b.dataset.tabWake2));
    loadTabs();
  }));
}

async function loadSelfheal() {
  const rules = await window.bam.selfhealRules();
  const status = await window.bam.selfhealStatus();
  const log = await window.bam.selfhealLog();
  const defs = [
    ['restartLeakingBrowser', 'Restart a leaking browser process', 'When a browser\'s memory grows steadily for hours (a leak pattern), restart it. Session restore brings tabs back.'],
    ['clearTempBelow5Pct', 'Clear temp files when disk drops below 5% free', 'Deletes %TEMP% contents only — the same locations honest Disk Cleanup uses, and it is logged.'],
    ['restartHighCpuProcess', 'Restart a process stuck at high CPU', 'When a non-system process sits above 80% CPU for 15+ minutes, restart it. Protected system processes are never touched.'],
  ];
  $('#selfheal-rules').innerHTML = defs.map(([key, title, detail]) => `
    <div class="row-flex" style="padding:10px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow"><b>${title}</b><br><span class="hint">${detail}</span></span>
      <label class="toggle"><input type="checkbox" data-selfheal-rule="${key}" ${rules[key] ? 'checked' : ''}><span class="track"></span></label>
    </div>`).join('') + '<p class="hint" style="margin-top:8px;">All rules are off until you turn them on. Turning one on is your approval in advance — BamBoost will act under it and log every action.</p>';
  $$('#selfheal-rules [data-selfheal-rule]').forEach((c) => c.addEventListener('change', async () => {
    await window.bam.selfhealRulesSet({ [c.dataset.selfhealRule]: c.checked });
    toast('Rule updated', c.checked ? 'BamBoost may now act under this rule.' : 'Rule off — BamBoost will only recommend.');
    loadSelfheal();
  }));
  const d = status.disk;
  $('#selfheal-status').innerHTML = `
    <p class="hint">Watcher samples: ${status.samples.memProcesses} process(es) tracked · ${status.samples.diskSamples} disk samples.</p>
    ${status.leaks.length ? status.leaks.map((l) => `<p style="color:var(--amber); margin:6px 0;">⚠ Possible leak: <b>${esc(l.name)}</b> grew ${l.growthPct}% over ${l.hours}h (${l.firstMB} → ${l.lastMB} MB, +${l.perHourMB} MB/h). ${status.rules.restartLeakingBrowser ? 'Rule approved — it will be restarted.' : 'No rule approved — this is a recommendation only.'}</p>`).join('') : '<p style="color:var(--green);">✓ No memory-leak patterns detected.</p>'}
    ${status.highCpu.length ? status.highCpu.map((h) => `<p style="color:var(--amber); margin:6px 0;">⚠ <b>${esc(h.name)}</b> stuck at ~${h.cpu}% CPU for ${h.samples * 5}+ minutes. ${status.rules.restartHighCpuProcess ? 'Rule approved — it will be restarted.' : 'No rule approved — recommendation only.'}</p>`).join('') : ''}
    ${d.available ? (d.shrinking ? `<p style="color:${d.freePct < 10 ? 'var(--amber)' : 'var(--text)'}; margin:6px 0;">Disk is shrinking: ${d.freeGB} GB free (${d.freePct}%), losing ~${d.lossPerHourGB} GB/hour — about ${d.hoursLeft} hours left at this rate (estimate, not a promise). ${status.rules.clearTempBelow5Pct && d.freePct < 5 ? 'Temp-clear rule will fire below 5%.' : ''}</p>` : `<p class="hint" style="margin:6px 0;">Disk is not shrinking (${d.freeGB} GB free).</p>`) : `<p class="hint" style="margin:6px 0;">Disk trend: ${esc(d.reason || 'not enough data yet')}</p>`}`;
  $('#selfheal-log').innerHTML = log.length ? log.slice(0, 10).map((e) => `
    <div style="padding:7px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <b>${esc(e.what)}</b> · ${fmtTime(e.ts)}<br><span class="hint">${esc(e.why)} Before: ${esc(e.before)}. After: ${esc(e.after)}.</span>
    </div>`).join('') : '<p class="hint">Nothing yet. When self-heal acts under an approved rule, it is logged here with the measured before/after.</p>';
}

async function loadBehavioral() {
  const incidents = await window.bam.behavioralIncidents();
  $('#behavioral-incidents').innerHTML = incidents.length ? incidents.slice(0, 5).map((inc) => `
    <div class="card" style="margin-bottom:10px; border-color:rgba(255,102,122,0.4);">
      <div class="row-flex"><b class="grow">${inc.canaryTrip ? '🐤 CANARY TRIP' : '🚨 Possible ransomware burst'}</b><span class="hint">${fmtTime(inc.ts)}</span></div>
      <p class="hint" style="margin-top:6px;">${inc.reasons.map((r) => esc(r)).join('; ')}</p>
      ${inc.suspect ? `<p style="margin-top:6px;">Suspect: <b>${esc(inc.suspect.name)}</b> (PID ${inc.suspect.pid}) — wrote ${(inc.suspect.bytesWrittenIn2s / 1024 / 1024).toFixed(1)} MB in 2 seconds.<br><span class="hint">${esc(inc.suspectNote)}</span></p>
      <button class="btn danger small" data-kill="${esc(inc.id)}" data-pid="${inc.suspect.pid}" data-name="${esc(inc.suspect.name)}" style="margin-top:8px;">Kill this process now</button>` : `<p class="hint" style="margin-top:6px;">${esc(inc.suspectNote)}</p>`}
      ${inc.touchedFiles.length ? `<p class="hint" style="margin-top:8px;">Touched files (${inc.touchedFiles.length}): ${inc.touchedFiles.slice(0, 5).map((f) => esc(f)).join(', ')}${inc.touchedFiles.length > 5 ? '…' : ''}</p>` : ''}
      ${inc.actions.length ? `<p class="hint" style="margin-top:6px;">Actions taken: ${inc.actions.map((a) => esc(a.action) + (a.name ? ' ' + a.name : '') + (a.count != null ? ` (${a.count} file(s))` : '')).join(' · ')}</p>` : ''}
      <button class="btn small" data-restore="${esc(inc.id)}" style="margin-top:8px;">Restore touched files from shadow copy</button>
      <div data-restore-result="${esc(inc.id)}" style="margin-top:8px;"></div>
    </div>`).join('') : '<p class="hint">No ransomware-style incidents detected. Bursts and canary trips will appear here with exactly what was stopped and restored.</p>';
  $$('#behavioral-incidents [data-kill]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.behavioralKill(b.dataset.kill, Number(b.dataset.pid), b.dataset.name);
    if (r.cancelled) return;
    if (r.ok) { toast('Process stopped', `${b.dataset.name} was killed.`); loadBehavioral(); }
    else toast('Could not kill', r.error || 'Unknown error');
  }));
  $$('#behavioral-incidents [data-restore]').forEach((b) => b.addEventListener('click', async () => {
    const res = await window.bam.behavioralRestore(b.dataset.restore);
    const el = document.querySelector(`[data-restore-result="${b.dataset.restore}"]`);
    if (el) {
      el.innerHTML = res.ok
        ? `<p style="color:var(--green);">✓ Restored ${res.restored.length} file(s) from the shadow copy taken ${fmtTime(res.shadowAt)}. ${res.failed.length ? res.failed.length + ' file(s) could not be restored.' : ''}</p>`
        : `<p style="color:var(--amber);">${esc(res.error || 'Restore failed.')}</p>`;
    }
    loadBehavioral();
  }));
}

async function loadShadows() {
  const el = $('#shadow-status');
  el.innerHTML = '<p class="hint">Listing shadow copies…</p>';
  const res = await window.bam.behavioralShadows();
  if (!res.available) { el.innerHTML = `<p class="hint">${esc(res.reason)}</p>`; return; }
  el.innerHTML = res.copies.length
    ? `<p style="color:var(--green);">✓ ${res.copies.length} shadow copie(s) available for rollback. Newest: ${fmtTime(res.copies[0].at)}.</p><p class="hint">Rollback restores from these snapshots. Files changed before the oldest snapshot cannot be restored.</p>`
    : '<p style="color:var(--amber);">⚠ No shadow copies found — System Protection may be off. Without shadow copies, BamBoost cannot roll back encrypted files. Turn on System Protection in Windows (search "Create a restore point") so future incidents can be rolled back.</p>';
}

async function loadCanary() {
  const st = await window.bam.canaryStatus();
  $('#set-canary-autokill').checked = !!st.autoKill;
  $('#canary-status').innerHTML = `
    <p class="hint">Status: <b style="color:var(--text)">${st.armed ? 'Armed — watching' : 'Not armed'}</b> · Auto-kill: <b style="color:var(--text)">${st.autoKill ? 'ON' : 'off'}</b></p>
    ${st.canaries.map((c) => `<div style="padding:5px 0;"><span class="mono" style="font-size:12px;">${esc(c.file)}</span> — ${c.exists ? '<span style="color:var(--green);">✓ in place</span>' : '<span style="color:var(--red);">✗ missing or moved</span>'}</div>`).join('') || '<p class="hint">No folders found to plant canaries in.</p>'}
    <p class="hint" style="margin-top:8px;">A trip has essentially zero false positives: no legitimate program touches these files. If one is touched, BamBoost treats it as ransomware by definition.</p>`;
}

/* ---------------- Init ---------------- */
window.addEventListener('DOMContentLoaded', async () => {
  buildNav();
  // Batch 5 gate FIRST: nothing below loads a page until signed in.
  // bindAuth wires the lock screen; gateAuth waits behind it.
  bindAuth();
  await gateAuth();
  try {
    const sys = (await window.bam.system()) || {}; // getSystem() returns null when the read itself failed — without this, a null sys leaves foot-device / foot-version stuck on their loading text (the catch below only resets foot-os)
    $('#foot-os').textContent = sys.os ? `${sys.os.distro} ${sys.os.release}` : 'System info unavailable';
    $('#foot-device').textContent = sys.os ? sys.os.hostname : 'This PC';
    $('#foot-version').textContent = 'BamBoost v' + (await window.bam.version());
  } catch (e) { $('#foot-os').textContent = 'System info unavailable'; /* footer says so instead of hanging on "Detecting system…" (hotfix 1.2.5) */ }

  // Wire static controls
  $('#btn-score-how').addEventListener('click', () => {
    const el = $('#score-breakdown');
    el.style.display = el.style.display === 'none' ? 'block' : 'none';
  });
  $('#btn-better').addEventListener('click', () => showPage('coach'));
  $('#btn-refresh-procs').addEventListener('click', loadProcesses);
  $('#proc-search').addEventListener('input', loadProcesses);
  $('#btn-refresh-startup').addEventListener('click', loadStartup);
  $('#btn-scan').addEventListener('click', runScan);
  bindBatch3();
  $('#btn-boost').addEventListener('click', toggleBoost);
  $('#btn-refresh-progs').addEventListener('click', loadPrograms);
  $('#prog-search').addEventListener('input', loadPrograms);
  $('#drawer-close').addEventListener('click', closeDrawer);
  $('#drawer-backdrop').addEventListener('click', closeDrawer);
  $$('#tm-chips .chip').forEach((c) => c.addEventListener('click', () => {
    $$('#tm-chips .chip').forEach((x) => x.classList.remove('active'));
    c.classList.add('active');
    state.tmDays = c.dataset.days ? Number(c.dataset.days) : null;
    loadTimeline();
  }));
  $$('#impact-chips .chip').forEach((c) => c.addEventListener('click', () => {
    $$('#impact-chips .chip').forEach((x) => x.classList.remove('active'));
    c.classList.add('active');
    state.impactPeriod = c.dataset.p;
    loadImpact();
  }));
  $('#btn-save-profile').addEventListener('click', async () => {
    await window.bam.setProfile({ displayName: $('#profile-name').value.trim() });
    toast('Profile saved', 'Your display name is stored on this PC only.');
  });
  // Batch 5: sign out / delete account. The old batch-4 name/email
  // edit boxes are gone — the email is the login.
  $('#btn-signout').addEventListener('click', async () => {
    await window.bam.authSignout();
    toast('Signed out', 'BamBoost is locked. Protection keeps running in the background.');
    lockApp();
  });
  $('#btn-delete-account').addEventListener('click', async () => {
    if (!confirm('Delete your BamBoost account from this PC? This signs you out. Your PC data (history, impact, settings) is kept.')) return;
    await window.bam.authDeleteAccount();
    toast('Account deleted', 'Your account was removed from this PC.');
    lockApp();
  });
  $$('[data-linked-page]').forEach((b) => b.addEventListener('click', () => {
    toast(b.dataset.linkedPage + ' linking — coming soon', 'There is no ' + b.dataset.linkedPage + ' OAuth app yet, so nothing can be linked. This button does nothing until it does.');
  }));
  $('#btn-auth-server-save').addEventListener('click', async () => {
    const url = $('#auth-server-url').value.trim();
    if (url && !/^https?:\/\//i.test(url)) { toast('URL must start with http:// or https://', 'Leave it empty for local-only accounts.'); return; }
    await window.bam.setSettings({ authServerUrl: url });
    await loadSettings();
    toast('Account server saved', url ? 'Sign-in will now be verified against ' + url + '. Your current session stays valid until it expires.' : 'No server configured — accounts stay on this PC only.');
  });
  // Batch 4: Pro/Family upgrade buttons — pricing is being set, there is
  // no checkout yet, so these do nothing except say so honestly.
  $$('[data-upgrade]').forEach((b) => b.addEventListener('click', () => {
    toast('Pricing being set — coming soon', 'There is no checkout yet and nothing was charged. Pro and Family pricing is being set; core protection stays free forever.');
  }));
  ['set-animations', 'set-notifications', 'set-expert', 'set-coach', 'set-autopilot', 'set-idle-scans', 'set-shield-watch', 'set-folder-guard', 'set-cc-text', 'set-cc-contrast'].forEach((id) =>
    document.getElementById(id).addEventListener('change', saveSettings));
  $('#btn-export').addEventListener('click', async () => {
    const r = await window.bam.exportData();
    if (r.ok) toast('Exported', `Your data was saved to ${r.path}`);
  });
  $('#btn-clear').addEventListener('click', async () => {
    if (!confirm('Clear all BamBoost history, impact counters and discoveries? Settings are kept. This cannot be undone.')) return;
    await window.bam.clearData();
    toast('Cleared', 'History, impact and discoveries were cleared. Settings were kept.');
    loadPage(state.page);
  });

  // New feature buttons
  $('#btn-refresh-boot').addEventListener('click', loadBootTime);
  $('#btn-cleanup-scan').addEventListener('click', loadCleanup);
  $('#btn-filescan').addEventListener('click', loadFilescan);
  $('#btn-refresh-staging').addEventListener('click', loadStaging);
  $('#btn-breach').addEventListener('click', async () => {
    const pw = $('#breach-pw').value;
    const el = $('#breach-result');
    el.innerHTML = '<p class="hint">Checking… (only 5 characters of the hash are sent)</p>';
    const r = await window.bam.breachCheckPassword(pw);
    $('#breach-pw').value = '';
    if (!r.ok) { el.innerHTML = `<p style="color:var(--amber);">${esc(r.error)}</p>`; return; }
    el.innerHTML = r.breached
      ? `<p style="color:var(--red);">⛔ This password has appeared in <b>${r.count.toLocaleString()} breach(es)</b>. Change it everywhere you use it — use a password manager to make a unique one.</p><p class="hint">${esc(r.sent)}</p>`
      : `<p style="color:var(--green);">✓ This password was not found in any known breach.</p><p class="hint">${esc(r.sent)}</p>`;
  });
  $('#btn-browser-audit').addEventListener('click', loadBrowserAudit);
  $('#btn-game-libs').addEventListener('click', loadGameLibs);
  let overlayOn = false;
  $('#btn-overlay').addEventListener('click', async () => {
    overlayOn = !overlayOn;
    await window.bam.gameOverlay(overlayOn);
    $('#btn-overlay').textContent = overlayOn ? 'Hide live overlay' : 'Show live overlay';
    toast(overlayOn ? 'Overlay on' : 'Overlay off', overlayOn ? 'Live CPU / RAM / ping in the corner of your screen. FPS is not measured — BamBoost does not hook the game.' : 'Overlay hidden.');
  });
  $('#btn-updates-all').addEventListener('click', loadUpdatesAll);
  $('#btn-backup-check').addEventListener('click', loadBackup);
  $('#btn-lan-sweep').addEventListener('click', loadLan);
  $('#btn-debloat').addEventListener('click', loadDebloat);
  $('#btn-usage').addEventListener('click', loadUsage);
  $('#btn-rescue').addEventListener('click', loadRescue);
  $('#rescue-days').addEventListener('change', loadRescue);
  $('#btn-sfc').addEventListener('click', async () => {
    const el = $('#sfc-result');
    el.innerHTML = '<p class="hint">Running System File Checker — this takes several minutes…</p>';
    const r = await window.bam.rescueSfc();
    if (r.cancelled) { el.innerHTML = ''; return; }
    el.innerHTML = r.ok ? `<p style="color:var(--green);">✓ System File Checker finished.</p><pre class="mono" style="white-space:pre-wrap; font-size:12px;">${esc(r.output || '')}</pre>` : `<p style="color:var(--amber);">${esc(r.error)}</p>`;
  });
  $('#btn-fam-add').addEventListener('click', async () => {
    const name = $('#fam-name').value.trim();
    if (!name) { toast('Name needed', 'Give the PC a name first.'); return; }
    await window.bam.familyAdd({ name, owner: $('#fam-owner').value.trim(), notes: $('#fam-notes').value.trim() });
    $('#fam-name').value = ''; $('#fam-owner').value = ''; $('#fam-notes').value = '';
    toast('PC added', 'Manual profile created — it shows as "not connected" until real status is added.');
    loadFamily();
  });
  $('#btn-privacy-notes').addEventListener('click', async () => {
    const el = $('#privacy-notes');
    el.innerHTML = '<p class="hint">Checking installed apps against the known-telemetry list…</p>';
    const res = await window.bam.privacyTelemetryNotes();
    if (!res.available) { el.innerHTML = `<p class="hint">${esc(res.reason)}</p>`; return; }
    el.innerHTML = res.notes.length ? res.notes.map((n) => `
      <div style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><b>${esc(n.name)}</b><br><span class="hint">${esc(n.note)}</span></div>`).join('')
      : '<p style="color:var(--green);">✓ None of your installed apps match the known telemetry-heavy list.</p>';
  });

  // Tab Intelligence / Self-heal / Behavioral shield / Canary
  $('#btn-refresh-tabs').addEventListener('click', loadTabs);
  $('#btn-tab-rules').addEventListener('click', async () => {
    const r = await window.bam.tabsSleepRulesSet({ enabled: $('#tab-autosleep').checked, idleMinutes: Number($('#tab-idle-min').value) || 30 });
    toast('Auto-sleep rule saved', r.rules.enabled ? `Idle renderers will be slept after ${r.rules.idleMinutes} min near 0% CPU.` : 'Auto-sleep is off.');
  });
  $('#btn-shadows').addEventListener('click', loadShadows);
  $('#btn-behavioral-refresh').addEventListener('click', loadBehavioral);
  $('#btn-canary-arm').addEventListener('click', async () => {
    const r = await window.bam.canaryArm();
    if (r.cancelled) return;
    if (r.ok) { toast('Canaries planted', `${r.planted.length} tripwire file(s) in place. Do not delete them — that is the point.`); loadCanary(); }
    else toast('Failed', 'Could not plant canary files.');
  });
  $('#btn-canary-disarm').addEventListener('click', async () => {
    const r = await window.bam.canaryDisarm();
    if (r.cancelled) return;
    if (r.ok) { toast('Canaries removed', 'Tripwires disarmed.'); loadCanary(); }
  });
  $('#set-canary-autokill').addEventListener('change', async (e) => {
    const wanted = e.target.checked;
    const r = await window.bam.canarySetAutokill(wanted);
    if (r && r.ok) {
      // Paint the confirmed saved value, never assume the flip stuck.
      e.target.checked = !!r.autoKill;
      toast('Auto-kill ' + (e.target.checked ? 'enabled' : 'disabled'), e.target.checked ? 'On a canary trip, the suspect will be killed immediately.' : 'On a canary trip, BamBoost will ask first.');
    } else {
      // A failed save must not leave a lying toggle behind.
      e.target.checked = !wanted;
      toast('Could not change', (r && r.error) || 'Unknown error');
    }
  });
  if (window.bam.onShieldIncident) window.bam.onShieldIncident((inc) => {
    toast(inc.canaryTrip ? 'CANARY TRIP — possible ransomware' : 'Possible ransomware burst', (inc.reasons || []).join('; '));
    if (state.page === 'security') loadBehavioral();
  });
  if (window.bam.onSelfhealAction) window.bam.onSelfhealAction((a) => {
    toast('Self-heal: ' + a.what, a.why);
    if (state.page === 'coach') loadSelfheal();
  });
  if (window.bam.onTabsSlept) window.bam.onTabsSlept(() => { if (state.page === 'performance') loadTabs(); });

  // Control Centre events pushed from the main process
  if (window.bam.onCcProfile) window.bam.onCcProfile((p) => {
    if (!p || !p.id) toast('Profile cleared', 'Your previous settings were restored.');
    else toast('Profile switched', p.message || (p.name + ' is now active.'));
    if (state.page === 'settings') loadControlCentre();
    // Profiles set telemetryPoll (e.g. Battery Saver → 30 s) — re-read
    // the rate so the switch takes effect immediately.
    refreshPollRate();
  });
  if (window.bam.onCcTempRestored) window.bam.onCcTempRestored((t) => {
    // M63: the old toast always claimed the setting was back to its
    // old value — but if the catalogue row was gone, main restored
    // nothing and the toast lied. `restored` says whether it happened.
    if (t.restored === false) toast('“Try it for a day” ended', `“${t.name}” could not be restored automatically (its setting is no longer in the Control Centre). Check it in Settings.`);
    else toast('“Try it for a day” ended', `"${t.name}" is back to ${t.restoredTo ? 'on' : 'off'}. Did that feel better? — flip it in Settings if you liked the change.`);
    if (state.page === 'settings') loadControlCentre();
  });
  if (window.bam.onCcRamDelta) window.bam.onCcRamDelta((d) => {
    if (state.page === 'settings') loadControlCentre();
  });
  if (window.bam.onCcScheduleDue) window.bam.onCcScheduleDue((s) => {
    toast(s.id === 'idle-cleanup-prompt' ? 'Disk space is low' : 'Scheduled job done', s.message || s.label);
    if (state.page === 'settings') loadControlCentre();
  });

  // Control Centre — search, import/export, advanced rules
  $('#cc-search').addEventListener('input', () => { if (ccStateCache) renderCcCatalogue(ccStateCache, $('#cc-search').value.trim().toLowerCase()); });
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (state.page !== 'settings') showPage('settings');
      setTimeout(() => { const s = $('#cc-search'); if (s) s.focus(); }, 50);
    }
  });
  $('#btn-cc-refresh').addEventListener('click', loadControlCentre);
  $('#btn-cc-export').addEventListener('click', async () => {
    const r = await window.bam.ccExport();
    if (r.ok) $('#cc-io-result').innerHTML = `<p style="color:var(--green);">✓ Exported to ${esc(r.path)}</p>`;
    else $('#cc-io-result').innerHTML = `<p style="color:var(--amber);">${esc(r.error || 'Export failed')}</p>`;
  });
  $('#btn-cc-import').addEventListener('click', async () => {
    const r = await window.bam.ccImport();
    if (r.cancelled) return;
    $('#cc-io-result').innerHTML = r.ok ? `<p style="color:var(--green);">✓ Imported — ${r.applied} setting(s) applied${r.skipped.length ? `, ${r.skipped.length} skipped: ${esc(r.skipped.join('; '))}` : ''}.</p>` : `<p style="color:var(--amber);">${esc(r.error || 'Import failed')}</p>`;
    if (r.ok) loadControlCentre();
  });
  $('#btn-cc-rule-add').addEventListener('click', async () => {
    const exe = $('#cc-rule-exe').value.trim(); if (!exe) { toast('App needed', 'Type the app exe name, e.g. chrome.exe.'); return; }
    const r = await window.bam.ccProcRuleAdd(exe, $('#cc-rule-prio').value);
    if (!r.ok) { toast('Could not add rule', r.error || ''); return; }
    $('#cc-rule-exe').value = ''; toast('Priority rule added', `${exe} will run at ${$('#cc-rule-prio').value} priority.`);
    loadControlCentre();
  });
  $('#btn-cc-disallowed-add').addEventListener('click', async () => {
    const exe = $('#cc-disallowed-exe').value.trim(); if (!exe) { toast('App needed', 'Type the app exe name to block.'); return; }
    const r = await window.bam.ccDisallowedAdd(exe);
    if (!r.ok) { toast('Could not block', r.error || ''); return; }
    $('#cc-disallowed-exe').value = ''; toast('App disallowed', `${exe} will be ended on sight.`);
    loadControlCentre();
  });
  $('#btn-cc-keep-add').addEventListener('click', async () => {
    const exe = $('#cc-keep-exe').value.trim(); const path = $('#cc-keep-path').value.trim();
    if (!exe || !path) { toast('App and path needed', 'Type the exe name and the full path to launch it from.'); return; }
    const r = await window.bam.ccKeepRunningAdd(exe, path);
    if (!r.ok) { toast('Could not add', r.error || ''); return; }
    $('#cc-keep-exe').value = ''; $('#cc-keep-path').value = ''; toast('Keep-running added', `${exe} will be relaunched if it exits.`);
    loadControlCentre();
  });

  // Sleep Mode / Responsiveness guard / File shredder
  $('#btn-sleep-refresh').addEventListener('click', loadSleepMode);
  $('#btn-resp-refresh').addEventListener('click', loadRespGuard);
  $('#btn-shred').addEventListener('click', async () => {
    const p = $('#shred-path').value.trim();
    if (!p) { toast('Path needed', 'Paste the full path to a file to shred.'); return; }
    const r = await window.bam.shredderShred([p]);
    if (r.cancelled) return;
    $('#shredder-result').innerHTML = r.ok ? `<p style="color:var(--green);">✓ Shredded ${r.shredded} file(s), ${fmtBytes(r.bytes)} — ${r.results.map((x) => esc(x.file)).join(', ')}</p>` : `<p style="color:var(--amber);">${esc(r.error || 'Shred failed')}</p>`;
  });
  $('#btn-shred-vault').addEventListener('click', async () => {
    const r = await window.bam.shredderVault();
    if (r.cancelled) return;
    $('#shredder-result').innerHTML = r.ok ? `<p style="color:var(--green);">✓ Quarantine vault shredded — ${r.shredded} file(s), ${fmtBytes(r.bytes)}.</p>` : `<p style="color:var(--amber);">${esc(r.error || 'Nothing to shred')}</p>`;
  });
  $('#btn-shredder-log').addEventListener('click', async () => {
    const log = await window.bam.shredderLog();
    $('#shredder-result').innerHTML = log.length ? log.slice(0, 10).map((e) => `<p class="hint">${fmtTime(e.ts)} — ${e.files} file(s), ${fmtBytes(e.bytes)}, ${e.passes} passes</p>`).join('') : '<p class="hint">Nothing shredded yet.</p>';
  });

  // Remediation copies / Safe Banking / Cloud reputation
  // I56/I6: "Restore all copies" is now a one-by-one review — the bulk
  // restore is gone; each saved copy gets its own keep / restore / delete.
  const remBtn = $('#btn-remediation-restore');
  remBtn.textContent = 'Review saved copies one by one';
  remBtn.addEventListener('click', () => { loadRemediationReview(); });
  $('#btn-remediation-cap').addEventListener('click', async () => {
    const cap = Number($('#remediation-cap').value) || 2;
    await window.bam.remediationSetCap(cap);
    toast('Cap set', `Remediation vault cap is now ${cap} GB.`);
    loadRemediation();
  });
  $('#btn-banking-start').addEventListener('click', async () => {
    const r = await window.bam.bankingStart($('#banking-url').value.trim());
    if (r.cancelled) return;
    if (r.ok) toast('Banking session started', 'Hardened session — throwaway profile, incognito, extensions off.');
    else toast('Could not start', r.error || '');
    loadBanking();
  });
  $('#btn-banking-end').addEventListener('click', async () => { await window.bam.bankingEnd(); toast('Banking session ended', 'Profile deleted.'); loadBanking(); });
  $('#btn-cloudrep-save').addEventListener('click', async () => {
    const r = await window.bam.cloudrepSet($('#cloudrep-provider').value, $('#cloudrep-feed-url').value.trim(), $('#cloudrep-key').value.trim());
    toast(r.ok ? 'Cloud reputation saved' : 'Could not save', r.error || '');
    $('#cloudrep-key').value = '';
    loadCloudRepStatus();
  });
  $('#btn-cloudrep-check').addEventListener('click', async () => {
    const p = $('#cloudrep-path').value.trim();
    if (!p) { toast('Path needed', 'Paste a file path to check.'); return; }
    const el = $('#cloudrep-result');
    el.innerHTML = '<p class="hint">Checking hash in the cloud…</p>';
    const r = await window.bam.cloudrepCheck(p);
    if (!r.ok) el.innerHTML = `<p style="color:var(--amber);">${esc(r.error || r.reason || 'Check failed')}</p>`;
    else if (r.verdict === 'malicious') el.innerHTML = `<p style="color:var(--red);">⛔ Known bad — ${esc(r.source || '')} ${esc(r.detail || '')}</p>`;
    else if (r.verdict === 'clean') el.innerHTML = `<p style="color:var(--green);">✓ Known good — ${esc(r.source || '')} ${esc(r.detail || '')}</p>`;
    else el.innerHTML = `<p class="hint">Unknown — ${esc(r.reason || 'no record of this hash.')}</p>`;
  });

  // Real backup
  $('#btn-rb-dest').addEventListener('click', async () => {
    const r = await window.bam.realbackupSetDest();
    if (r.ok) { toast('Backup drive set', r.dest); loadRealBackup(); }
  });
  $('#btn-rb-run').addEventListener('click', async () => {
    const el = $('#rb-status');
    el.innerHTML = '<p class="hint">Backing up… (robocopy — the first run takes a while)</p>';
    const r = await window.bam.realbackupRun();
    if (r.cancelled) { loadRealBackup(); return; }
    toast(r.ok ? 'Backup complete' : 'Backup failed', r.ok ? `${r.copied} file(s) copied to ${r.dest}.` : (r.error || ''));
    loadRealBackup();
  });
  $('#btn-rb-verify').addEventListener('click', async () => {
    const r = await window.bam.realbackupVerify();
    toast(r.ok ? 'Restore verified' : 'Restore check failed', r.ok ? `Restored ${r.file} and the hash ${r.hashMatch ? 'matches' : 'does NOT match'} — ${r.hashMatch ? 'your backup works.' : 'do not trust this backup.'}` : (r.error || ''));
    loadRealBackup();
  });

  // Email breach monitoring
  $('#btn-breachmail-key').addEventListener('click', async () => {
    const r = await window.bam.breachmailKey($('#breachmail-key').value.trim());
    toast(r.ok ? 'Key saved' : 'Could not save', r.error || '');
    $('#breachmail-key').value = '';
    loadBreachMail();
  });
  $('#btn-breachmail-add').addEventListener('click', async () => {
    const em = $('#breachmail-email').value.trim();
    if (!em) { toast('Email needed', 'Type an email address to monitor.'); return; }
    const r = await window.bam.breachmailAdd(em);
    toast(r.ok ? 'Monitoring ' + em : 'Could not add', r.error || '');
    loadBreachMail();
  });
  $('#btn-breachmail-check').addEventListener('click', async () => {
    const el = $('#breachmail-status');
    el.innerHTML = '<p class="hint">Checking monitored emails…</p>';
    const r = await window.bam.breachmailCheck();
    if (!r.ok) toast('Check failed', r.error || r.reason || '');
    else if ((r.newFindings || []).length) toast('New breach found', r.newFindings.map((f) => `${f.email} in ${f.breach.title || f.breach.name}`).join('; ') + ' — change those passwords now.');
    else toast('Check complete', `${r.checked} email(s) checked — no new breaches.`);
    loadBreachMail();
  });

  // Game settings optimiser
  $('#btn-gameopt-refresh').addEventListener('click', loadGameOpt);
  $('#btn-gameopt-apply').addEventListener('click', async () => {
    const game = $('#gameopt-game').value;
    const fps = Number($('#gameopt-fps').value) || 60;
    const el = $('#gameopt-result');
    el.innerHTML = '<p class="hint">Writing settings…</p>';
    const r = await window.bam.gameoptApply(game, fps);
    if (r.cancelled) { el.innerHTML = ''; return; }
    el.innerHTML = r.ok ? `<p style="color:var(--green);">✓ Applied — ${r.changes.map((c) => `${esc(c.key)}: ${esc(String(c.from))} → ${esc(String(c.to))}`).join(', ')}</p><p class="hint">Config: ${esc(r.configPath)} · backup: ${esc(r.backupPath)} · revert any time from the list below or Time Machine.</p>` : `<p style="color:var(--amber);">${esc(r.error || 'Could not apply')}</p>`;
    loadGameOpt();
  });

  // Tamper Protection
  $('#btn-tamper-check').addEventListener('click', async () => {
    const r = await window.bam.tamperCheck();
    if (r.ok && r.restored) toast('Tampering repaired', 'Settings were changed outside BamBoost — the last-known-good backup was restored.');
    else if (r.ok) toast('Integrity OK', r.note || 'Settings match the last-known-good backup.');
    else toast('Check failed', r.error || '');
    loadTamperStatus();
  });

  // Pushed events from the main process
  if (window.bam.onPollMode) window.bam.onPollMode((mode) => { mainPollMode = mode; updatePollRate(); });
  if (window.bam.onShieldFinding) window.bam.onShieldFinding((f) => {
    if (f.issues.length) toast('BamShield flagged a download', `${f.file} — ${f.issues[0].kind === 'mimic' ? 'mimics a Windows system process' : 'unsigned'}. See the Security page.`);
    if (state.page === 'security') loadShield();
  });
  if (window.bam.onGuardBurst) window.bam.onGuardBurst((b) => {
    toast('Unusual file changes', `${b.changes} changes in ${b.windowSec}s in ${b.dir}. Check the Security page.`);
    if (state.page === 'security') loadCFA();
  });
  if (window.bam.onCfaOffer) window.bam.onCfaOffer(() => {
    toast('Controlled Folder Access is off', 'Windows is not guarding your folders. Open Security to switch it on.');
    if (state.page === 'security') loadCFA();
  });
  if (window.bam.onUsbNewDevice) window.bam.onUsbNewDevice((d) => {
    toast('New USB device', `${(d.devices || []).map((x) => x.name).join(', ')} — first seen just now. Check the Security page.`);
    if (state.page === 'security') loadUsb();
  });
  if (window.bam.onShieldScanResult) window.bam.onShieldScanResult((r) => {
    if (state.page === 'security') runScan();
  });
  if (window.bam.onPortsAudit) window.bam.onPortsAudit(() => { if (state.page === 'network') loadPorts(); });
  if (window.bam.onGameDetected) window.bam.onGameDetected((g) => {
    const el = $('#game-detected');
    if (el) el.innerHTML = `<p>🎮 <b>${esc(g.game)}</b> detected in the foreground. <button class="btn small" id="btn-game-boost-now">Boost for ${esc(g.game)}</button> <button class="btn ghost small" id="btn-game-save-profile">Save as profile</button></p>`;
    toast('Game detected', `${g.game} is running — open Gaming to boost it.`);
    const btn = $('#btn-game-boost-now');
    if (btn) btn.addEventListener('click', async () => {
      const r = await window.bam.gameBoost(g.game);
      if (r.ok) { toast('Game boost on', `${g.game} boost applied.`); loadGameRecords(); }
    });
    const saveBtn = $('#btn-game-save-profile');
    if (saveBtn) saveBtn.addEventListener('click', () => {
      loadGameProfiles(g.game, g.process ? g.process + '.exe' : '');
      toast('Profile form ready', `Pick a power plan for ${g.game} and save — it will apply automatically next time.`);
    });
  });
  if (window.bam.onGameRecord) window.bam.onGameRecord(() => { if (state.page === 'gaming') loadGameRecords(); });
  // Ideas build (F3): after 2+ manual boosts of the same game, the
  // main process suggests saving it as a profile. The suggestion
  // shows in the same banner as a detected game, with Save / Dismiss.
  if (window.bam.onGameProfileSuggest) window.bam.onGameProfileSuggest((d) => {
    const suggestions = (d && d.suggestions) || [];
    if (!suggestions.length) return;
    const el = $('#game-detected');
    const s = suggestions[0];
    if (el) el.innerHTML = `<p>💡 You have boosted <b>${esc(s.game)}</b> ${s.boosts} time(s) — save it as a profile so it applies automatically? <button class="btn small" id="btn-gp-suggest-save">Save profile</button> <button class="btn ghost small" id="btn-gp-suggest-dismiss">Dismiss</button></p>`;
    const saveBtn = $('#btn-gp-suggest-save');
    if (saveBtn) saveBtn.addEventListener('click', async () => {
      const r = await window.bam.gameprofilesSaveFromBoost(s.game);
      toast(r.ok ? 'Profile saved' : 'Could not save profile', r.ok ? `${s.game} will use its current boost setup automatically.` : (r.error || 'Unknown error'));
      if (r.ok && el) el.innerHTML = '';
    });
    const disBtn = $('#btn-gp-suggest-dismiss');
    if (disBtn) disBtn.addEventListener('click', async () => {
      await window.bam.gameprofilesSuggestDismiss(s.game);
      if (el) el.innerHTML = '';
    });
  });

  // The 25 ideas — button bindings
  $('#btn-crash').addEventListener('click', loadCrash);
  $('#btn-ssd').addEventListener('click', loadSsd);
  $('#btn-ram').addEventListener('click', loadRam);
  $('#btn-fan').addEventListener('click', loadFan);
  $('#btn-energy').addEventListener('click', loadEnergy);
  $('#btn-stage-update').addEventListener('click', async () => {
    const el = $('#rollback-status');
    el.innerHTML = '<p class="hint">Creating a restore point and a driver capsule… (may take a minute)</p>';
    const r = await window.bam.rollbackStage('BamBoost update staging');
    if (r.cancelled) { loadRollback(); return; }
    toast(r.restorePoint.ok && r.capsule.ok ? 'Safety net ready' : 'Safety net partial',
      `Restore point: ${r.restorePoint.ok ? 'created' : 'failed'}. Driver capsule: ${r.capsule.ok ? r.capsule.record.drivers + ' drivers' : 'failed'}.`);
    loadRollback(); loadCapsule();
  });
  $('#btn-recovery').addEventListener('click', loadRecovery);
  $('#btn-capsule-snap').addEventListener('click', async () => {
    const el = $('#capsule-list');
    el.innerHTML = '<p class="hint">Exporting the driver store… (may take a minute)</p>';
    const r = await window.bam.capsuleSnapshot('Manual snapshot');
    if (r.ok) { toast('Capsule created', `${r.record.drivers} drivers snapshotted.`); loadCapsule(); }
    else toast('Snapshot failed', r.error || 'Unknown error');
  });
  $('#btn-capsule-list').addEventListener('click', loadCapsule);
  $('#btn-export-pdf').addEventListener('click', async () => {
    const el = $('#pdf-result');
    el.innerHTML = '<p class="hint">Building your one-page report…</p>';
    const r = await window.bam.exportPdf();
    if (r.cancelled) { el.innerHTML = ''; return; }
    el.innerHTML = r.ok ? `<p style="color:var(--green);">✓ Saved to ${esc(r.path)}</p>` : `<p style="color:var(--amber);">${esc(r.error || 'Export failed')}</p>`;
  });
  $('#btn-reputation').addEventListener('click', async () => {
    const el = $('#reputation-result');
    const p = $('#rep-path').value.trim();
    if (!p) { el.innerHTML = '<p class="hint">Paste a file path first — or check a download from the BamShield list above.</p>'; return; }
    el.innerHTML = '<p class="hint">Hashing the file locally…</p>';
    const r = await window.bam.reputationCheck(p);
    if (!r.ok) { el.innerHTML = `<p style="color:var(--amber);">${esc(r.error)}</p>`; return; }
    el.innerHTML = `<p style="font-size:14px;">Verdict: <b style="color:${r.verdict === 'bad' ? 'var(--red)' : r.verdict === 'known' ? 'var(--green)' : 'var(--amber)'}">${esc(r.verdict)}</b></p>
      <p class="hint">${esc(r.reason || '')}</p><p class="hint mono" style="font-size:11px;">SHA-256: ${esc(r.hash)}</p>`;
    loadReputationHistory();
  });
  $('#set-clipboard-guard').addEventListener('change', async (e) => {
    await window.bam.clipboardSet(e.target.checked);
    toast('Clipboard Guardian ' + (e.target.checked ? 'on' : 'off'), e.target.checked ? 'Watching for swapped wallet addresses. Nothing leaves this PC.' : 'Clipboard watching stopped.');
    loadClipboardLog();
  });
  $('#btn-clipboard-clear').addEventListener('click', async () => {
    const r = await window.bam.clipboardClear();
    toast(r.ok ? 'Clipboard cleared' : 'Failed', r.ok ? 'The clipboard is now empty.' : (r.error || ''));
  });
  $('#btn-clipboard-log').addEventListener('click', loadClipboardLog);
  $('#btn-usb-list').addEventListener('click', loadUsb);
  $('#btn-usb-block').addEventListener('click', async () => {
    const r = await window.bam.usbSetStorageBlocked(true);
    if (r.cancelled) return;
    if (r.ok) { toast('USB storage blocked', 'New USB storage devices will not work until you turn this off.'); loadUsb(); }
    else toast('Failed', r.error || 'Unknown error');
  });
  $('#btn-threat-digest').addEventListener('click', loadThreatDigest);
  $('#btn-profile-doctor').addEventListener('click', loadProfileDoctor);
  $('#btn-miccam').addEventListener('click', loadMiccam);
  $('#btn-gamedoctor').addEventListener('click', loadGamedoctor);
  $('#btn-wifi').addEventListener('click', loadWifi);
  $('#btn-ports').addEventListener('click', loadPorts);
  $('#btn-photos').addEventListener('click', loadPhotos);
  $('#btn-installers').addEventListener('click', loadInstallers);
  $('#btn-contextmenu').addEventListener('click', loadContextmenu);
  $('#btn-hibernate-check').addEventListener('click', loadHibernate);
  $('#btn-hibernate-now').addEventListener('click', async () => {
    const r = await window.bam.hibernateNow();
    if (r.cancelled) return;
    if (!r.ok) toast('Hibernation failed', r.error || 'Unknown error');
  });
  $('#btn-pp-add').addEventListener('click', async () => {
    const exe = $('#pp-exe').value.trim();
    const sel = $('#pp-plan');
    if (!exe || !sel.value) { toast('Need an app and a plan', 'Type the app exe (e.g. chrome.exe) and pick a power plan.'); return; }
    await window.bam.powerprofilesSet(exe, sel.value, sel.options[sel.selectedIndex].text);
    $('#pp-exe').value = '';
    toast('Power rule added', `${exe} will switch to that plan when it is in front.`);
    loadPowerProfiles();
  });
  $('#btn-focus-start').addEventListener('click', async () => {
    const r = await window.bam.focusStart(Number($('#focus-mins').value) || 30);
    if (r.ok) { toast('Focus Mode on', 'Notifications muted. It ends automatically.'); loadFocusStatus(); }
    else toast('Failed', r.error || 'Unknown error');
  });
  $('#btn-focus-end').addEventListener('click', async () => {
    await window.bam.focusEnd();
    toast('Focus Mode off', 'Notifications are back on.');
    loadFocusStatus();
  });
  if (window.bam.onClipboardAddress) window.bam.onClipboardAddress((a) => {
    toast(`Wallet address on clipboard (${a.kind})`, 'Verify it character-by-character before sending — clipboard-swapping malware changes addresses silently.');
    if (state.page === 'security') loadClipboardLog();
  });

  // Part 2 — AI optimization bindings
  $('#btn-aimode').addEventListener('click', async () => {
    const r = await window.bam.aimodeStart();
    if (r.cancelled) return;
    if (r.ok) { toast('AI Mode on', `Freed about ${r.session.ramFreedMB != null ? r.session.ramFreedMB + ' MB RAM' : 'RAM'} — ${r.session.slept} tab(s) slept. End it from the Dashboard or Performance page.`); loadAimode(); }
    else toast('Failed', r.error || 'Unknown error');
  });
  $('#btn-aimode-stop').addEventListener('click', async () => {
    const r = await window.bam.aimodeStop();
    if (r.ok) { toast('AI Mode off', `${r.woken} tab(s) woken, priorities restored.`); loadAimode(); }
    else toast('Not running', r.error || 'AI Mode is not on.');
  });
  $('#btn-aimode-refresh').addEventListener('click', loadAimode);
  $('#btn-vram').addEventListener('click', loadVram);
  $('#btn-models').addEventListener('click', loadModels);
  $('#btn-mempressure').addEventListener('click', loadMempressure);
  $('#btn-standby').addEventListener('click', async () => {
    const el = $('#standby-result');
    el.innerHTML = '<p class="hint">Purging the standby list…</p>';
    const r = await window.bam.standbyPurge();
    el.innerHTML = r.ok
      ? `<p style="color:var(--green);">✓ Freed ${r.freedMB != null ? r.freedMB + ' MB' : 'standby memory'} — available RAM went from ${r.beforeAvailMB} MB to ${r.afterAvailMB} MB.</p><p class="hint">${esc(r.note)}</p>`
      : `<p style="color:var(--amber);">${esc(r.error)}</p>`;
  });
  $$('[data-governor]').forEach((b) => b.addEventListener('click', async () => {
    const el = $('#governor-result');
    el.innerHTML = '<p class="hint">Sleeping tabs…</p>';
    const r = await window.bam.governorApply(b.dataset.governor);
    if (r.cancelled) { el.innerHTML = ''; return; }
    el.innerHTML = r.ok
      ? `<p style="color:var(--green);">✓ ${r.slept} tab(s) slept, ${r.freedMB != null ? r.freedMB + ' MB freed' : 'memory still held'}.</p><p class="hint">${esc(r.note)}</p>${r.kept.length ? r.kept.map((k) => `<p class="hint">Kept awake: ${esc(k.name)} (PID ${k.pid}) — ${esc(k.why)}</p>`).join('') : ''}`
      : `<p style="color:var(--amber);">${esc(r.error || 'Failed')}</p>`;
  }));
  $('#btn-storage').addEventListener('click', loadStorage);

  // Part 3 — BamShield Engine bindings
  $('#btn-engine-status').addEventListener('click', loadEngineStatus);
  $('#btn-engine-quick').addEventListener('click', async () => {
    const el = $('#engine-results');
    el.innerHTML = '<p class="hint">Quick scan running — running processes, startup entries, Temp, AppData, Downloads…</p>';
    const r = await window.bam.engineQuick();
    renderEngineResults(r);
    loadEngineStatus();
  });
  $('#btn-engine-full').addEventListener('click', async () => {
    const el = $('#engine-results');
    el.innerHTML = '<p class="hint">Full scan running — whole user profile + common malware locations. This takes a while…</p>';
    const r = await window.bam.engineFull();
    renderEngineResults(r);
    loadEngineStatus();
  });
  $('#btn-engine-vault').addEventListener('click', loadEngineVault);
  $('#btn-engine-feed-save').addEventListener('click', async () => {
    const url = $('#engine-feed-url').value.trim();
    await window.bam.engineFeedSet(url || null);
    toast('Feed saved', url ? `Update feed set to ${url}` : 'Feed cleared — bundled list only.');
    loadEngineStatus();
  });
  $('#btn-engine-feed-update').addEventListener('click', async () => {
    const el = $('#engine-status');
    el.innerHTML = '<p class="hint">Fetching the feed…</p>';
    const r = await window.bam.engineFeedUpdate();
    if (r.ok) toast('Signatures updated', `${r.count} hashes from the feed (dated ${r.date}).`);
    else toast('Update failed', r.error || 'Unknown error');
    loadEngineStatus();
  });
  if (window.bam.onEngineProgress) window.bam.onEngineProgress((p) => {
    const el = $('#engine-progress');
    if (el) el.innerHTML = `<p class="hint">Scanning… ${p.scanned || 0} files so far${p.total ? ' of ' + p.total : ''}.</p>`;
  });
  // M62: filescan/LAN progress events were wired in preload and sent
  // by main, but the renderer never subscribed — the screen sat on a
  // static "Scanning…" with no live progress. Now it renders them.
  if (window.bam.onFilescanProgress) window.bam.onFilescanProgress((p) => {
    const el = $('#filescan-results');
    if (el) el.innerHTML = `<p class="hint">Scanning… ${p.scanned || 0} files so far.</p>`;
  });
  if (window.bam.onLanProgress) window.bam.onLanProgress((p) => {
    const el = $('#lan-results');
    if (el) el.innerHTML = `<p class="hint">Sweeping… ${p.done || 0} of ${p.total != null ? p.total : '?'} hosts checked.</p>`;
  });
  if (window.bam.onLanGuardian) window.bam.onLanGuardian((g) => {
    toast('Network guardian', `${g.brandNewUnknown.length ? g.brandNewUnknown.length + ' new device(s) on your network. ' : ''}Wi-Fi: ${g.security}. Check the Network page.`);
  });

  // First paint + live loop
  await refreshLive();
  await loadPage('dashboard');
  await refreshPollRate();
  // Refresh the current page's heavy data every 30s (not the live dashboard)
  // — and not while the window is hidden: a hidden page gains nothing
  // from rebuilding the process table, and the next visible tick
  // refreshes it anyway.
  setInterval(() => { if (state.page === 'performance' && !document.hidden) loadProcesses(); }, 30000);
  // First-run Health Report — the first thing a new user sees.
  await showFirstRunReport();
});

/* ---------------- The 25 ideas: renderer loaders ---------------- */

async function loadCrash() {
  const el = $('#crash-list');
  el.innerHTML = '<p class="hint">Reading the crash logs…</p>';
  const crashes = await window.bam.crashRecent(Number($('#rescue-days') ? $('#rescue-days').value : 7) || 7);
  if (!crashes.available) { el.innerHTML = `<p class="hint">${esc(crashes.reason)}</p>`; return; }
  if (!crashes.crashes.length) { el.innerHTML = '<p style="color:var(--green);">✓ No blue screens or app crashes in this period. That is the honest report — not a promise there never will be.</p>'; return; }
  el.innerHTML = crashes.crashes.map((c) => `
    <div style="padding:10px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <b>${esc(c.title)}</b> <span class="hint">· ${fmtTime(c.ts)}</span><br>
      <span class="hint">${esc(c.plain)}</span><br>
      <span style="font-size:13px;">Fix to try first: ${esc(c.fix)}</span>
      ${c.known ? '' : '<br><span class="hint">This crash is not in BamBoost\'s known list — the cause is unknown, and it will not guess.</span>'}
    </div>`).join('');
}

async function loadSsd() {
  const el = $('#ssd-list');
  el.innerHTML = '<p class="hint">Reading SMART data…</p>';
  const res = await window.bam.ssdForecast();
  if (!res.available) { el.innerHTML = `<p class="hint">${esc(res.reason)}</p>`; return; }
  el.innerHTML = res.drives.map((d) => `
    <div style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <b>${esc(d.label)}</b> — wear ${d.wearPct != null ? d.wearPct + '%' : 'unknown'} · ${fmtBytes(d.sizeBytes || 0)}<br>
      <span class="hint">${esc(d.verdict)}</span>
    </div>`).join('') || '<p class="hint">No drives reported SMART data.</p>';
}

async function loadRam() {
  const el = $('#ram-advice');
  el.innerHTML = '<p class="hint">Analysing a week of memory pressure…</p>';
  const v = await window.bam.ramVerdict();
  if (!v.ready) { el.innerHTML = `<p class="hint">${esc(v.reason)}</p><p class="hint">Samples so far: ${v.samples}.</p>`; return; }
  el.innerHTML = `<p style="font-size:16px;"><b>${esc(v.text)}</b></p><p class="hint">${esc(v.recommendation)}</p>
    <p class="hint" style="margin-top:8px;">Average hard faults: ${v.avg}/s · peak: ${v.peak}/s · average memory use: ${v.memAvg}% · ${v.days} days of data (${v.samples} samples) · ${v.totalGB != null ? v.totalGB + ' GB installed' : ''}</p>`;
}

async function loadFan() {
  const el = $('#fan-status');
  el.innerHTML = '<p class="hint">Probing for fan control…</p>';
  const p = await window.bam.fanProbe();
  el.innerHTML = `
    <p class="hint">CPU temperature: ${p.cpuTemp != null ? p.cpuTemp + ' °C' : 'not available'}</p>
    ${p.danger ? '<p style="color:var(--red);">⚠ CPU is at 90 °C or above — check airflow, vents and load. If it stays hot, the laptop needs cleaning or a repair-shop look.</p>' : ''}
    <p class="hint">${esc(p.verdict)}</p>
    ${p.vendorTools.length ? `<p class="hint">Vendor control installed: ${p.vendorTools.map(esc).join(', ')} — use that app for fan curves; BamBoost will not fight it.</p>` : ''}`;
}

async function loadEnergy() {
  const el = $('#energy-list');
  el.innerHTML = '<p class="hint">Reading the Windows battery report…</p>';
  const r = await window.bam.energyReport();
  if (!r.available) { el.innerHTML = `<p class="hint">${esc(r.reason)}</p>`; return; }
  el.innerHTML = (r.apps.length ? r.apps.map((a) => `
    <div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><span class="grow">${esc(a.name)}</span><span class="num">${a.mwh} mWh</span></div>`).join('') : '<p class="hint">No battery-powered app usage recorded in the last 3 days.</p>')
    + `<p class="hint" style="margin-top:8px;">${esc(r.note)}</p>`;
}

async function loadRollback() {
  const el = $('#rollback-status');
  const s = await window.bam.rollbackStatus();
  if (!s.available) { el.innerHTML = `<p class="hint">${esc(s.reason)}</p>`; return; }
  el.innerHTML = s.points.length
    ? `<p class="hint">Restore points on this PC: ${s.points.map((p) => `${esc(p.Description || 'Restore point')} (${fmtTime(p.CreationTime)})`).join(' · ')}</p>`
    : `<p class="hint">No restore points exist yet on this PC. Create one below before your next update.</p>`;
}

async function loadRecovery() {
  const el = $('#recovery-list');
  el.innerHTML = '<p class="hint">Reading the Recycle Bin…</p>';
  const items = await window.bam.recoveryList();
  if (!items.length) { el.innerHTML = '<p class="hint">The Recycle Bin is empty — nothing to recover.</p>'; return; }
  el.innerHTML = items.slice(0, 30).map((it) => `
    <div class="row-flex" style="padding:7px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow mono" style="font-size:12px; word-break:break-all;">${esc(it.originalPath)}<br><span class="hint">Deleted ${it.deletedAt ? fmtTime(it.deletedAt) : 'unknown time'} · ${fmtBytes(it.size)}</span></span>
      <button class="btn ghost small" data-recover='${esc(JSON.stringify(it))}'>Restore</button>
    </div>`).join('');
  $$('#recovery-list [data-recover]').forEach((b) => b.addEventListener('click', async () => {
    const item = JSON.parse(b.dataset.recover);
    const r = await window.bam.recoveryRestore(item);
    if (r.ok) { toast('Recovered', `Restored to ${r.restoredTo}`); loadRecovery(); }
    else toast('Restore failed', r.error || 'Unknown error');
  }));
}

async function loadCapsule() {
  const el = $('#capsule-list');
  const list = await window.bam.capsuleList();
  el.innerHTML = list.length ? list.map((c) => `
    <div class="row-flex" style="padding:7px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow"><b>${esc(c.label)}</b><br><span class="hint">${c.drivers} drivers · ${fmtBytes(c.bytes)} · ${fmtTime(c.at)}</span></span>
      <button class="btn ghost small" data-capsule-restore="${esc(c.id)}">Restore this set</button>
    </div>`).join('') : '<p class="hint">No driver capsules yet. Snapshot before your next driver update.</p>';
  $$('#capsule-list [data-capsule-restore]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.capsuleRestore(b.dataset.capsuleRestore);
    if (r.cancelled) return;
    if (r.ok) toast('Drivers restored', 'The snapshotted drivers were reinstalled. ' + (r.note || ''));
    else toast('Restore failed', r.error || 'Unknown error');
  }));
}

async function loadReputationHistory() {
  const el = $('#reputation-history');
  if (!el) return;
  const hist = await window.bam.reputationHistory();
  el.innerHTML = hist.length ? hist.slice(0, 20).map((h) => `
    <div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><b>${esc(h.file)}</b> — <span style="color:${h.verdict === 'bad' ? 'var(--red)' : h.verdict === 'known' ? 'var(--green)' : 'var(--amber)'}">${esc(h.verdict)}</span><br><span class="hint">${esc(h.reason || '')} · ${fmtTime(h.ts)}</span></div>`).join('')
    : '<p class="hint">No files checked yet.</p>';
}

async function loadClipboardLog() {
  const el = $('#clipboard-log');
  const s = await window.bam.clipboardStatus();
  const box = $('#set-clipboard-guard');
  if (box) box.checked = !!s.enabled;
  el.innerHTML = s.log.length ? s.log.map((l) => `
    <div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      ${l.kind === 'changed' ? 'Clipboard contents changed' : `⚠ ${esc(l.kind)} wallet address on clipboard`}
      <span class="hint">· ${fmtTime(l.ts)}</span>
    </div>`).join('') : '<p class="hint">No clipboard events recorded yet.</p>';
}

async function loadUsb() {
  const el = $('#usb-list');
  el.innerHTML = '<p class="hint">Listing USB devices…</p>';
  let res = await window.bam.usbCheck();
  if (!res.available) res = await window.bam.usbList();
  const blocked = await window.bam.usbStorageBlocked();
  if (!res.available) { el.innerHTML = `<p class="hint">${esc(res.reason)}</p>`; return; }
  const removable = await window.bam.usbRemovable().catch(() => null);
  const removableHtml = (removable && removable.available && removable.drives && removable.drives.length)
    ? `<h3 style="margin:14px 0 6px;">💾 Removable drives</h3>` + removable.drives.map((drv) => `
      <div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <span class="grow"><b>${esc(drv.letter || '')}</b> ${esc(drv.label || 'Removable drive')}<br><span class="hint">${drv.freeSpace != null ? fmtBytes(drv.freeSpace) + ' free of ' + fmtBytes(drv.size) : 'Size unknown'}</span></span>
        <button class="btn ghost small" data-usb-eject="${esc(drv.letter || '')}">Safely eject</button>
      </div>`).join('')
    : '';
  el.innerHTML = `
    <p class="hint">USB storage blocking: <b style="color:var(--text)">${blocked === true ? 'ON — new USB storage devices will not work' : blocked === false ? 'OFF — USB storage works normally' : 'unknown'}</b></p>
    ${res.devices.length ? res.devices.map((d) => `
      <div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <span class="grow"><b>${esc(d.name)}</b><br><span class="hint mono" style="font-size:11px;">${esc(d.deviceId)}${d.seenBefore && d.firstSeen ? ' · first seen ' + fmtTime(d.firstSeen) : ''}</span></span>
        ${d.known ? '<span class="pill">Known</span> <button class="btn ghost small" data-usb-forget="' + esc(d.deviceId) + '">Forget</button>' : `<button class="btn ghost small" data-usb-known="${esc(d.deviceId)}" data-usb-name="${esc(d.name)}">Mark as mine</button>`}
      </div>`).join('') : '<p class="hint">No USB devices found.</p>'}
    ${removableHtml}
    <p class="hint" style="margin-top:8px;">A brand-new device appearing here is worth a look — but a device you recognise is just yours. This cannot stop a BadUSB device pretending to be a keyboard; no software on Windows can, reliably.</p>`;
  $$('#usb-list [data-usb-eject]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.usbEject(b.dataset.usbEject);
    if (r.cancelled) return;
    toast(r.ok ? 'Drive ejected' : 'Could not eject', r.ok ? `${b.dataset.usbEject} is safe to remove.` : (r.reason || 'Unknown error'));
    if (r.ok) loadUsb();
  }));
  $$('#usb-list [data-usb-known]').forEach((b) => b.addEventListener('click', async () => {
    await window.bam.usbMarkKnown(b.dataset.usbKnown, b.dataset.usbName);
    toast('Device marked as yours', b.dataset.usbName);
    loadUsb();
  }));
  $$('#usb-list [data-usb-forget]').forEach((b) => b.addEventListener('click', async () => {
    await window.bam.usbForget(b.dataset.usbForget);
    toast('Device forgotten', 'It will be flagged as brand-new if it is still plugged in.');
    loadUsb();
  }));
}

async function loadThreatDigest() {
  const el = $('#threat-digest');
  el.innerHTML = '<p class="hint">Building your digest…</p>';
  const d = await window.bam.threatDigest();
  el.innerHTML = `
    <p style="font-size:14px;"><b>${esc(d.verdict)}</b></p>
    <h3 style="margin:12px 0 6px;">What to know this week</h3>
    ${d.curated.map((c) => `<div style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><b>${esc(c.title)}</b> <span class="hint">· ${esc(c.date)}</span><br><span class="hint">${esc(c.detail)}</span><br><span class="hint">Source: ${esc(c.source)}</span></div>`).join('')}
    ${d.guardLines && d.guardLines.length ? `<h3 style="margin:12px 0 6px;">🛡 From your guards</h3>${d.guardLines.map((l) => `<p style="font-size:13px;">• ${esc(l)}</p>`).join('')}` : ''}
    ${d.auditLines && d.auditLines.length ? `<h3 style="margin:12px 0 6px;">🔍 From your audits</h3>${d.auditLines.map((l) => `<p style="font-size:13px;">• ${esc(l)}</p>`).join('')}` : ''}
    <p class="hint" style="margin-top:8px;">Generated ${fmtTime(d.generatedAt)}.</p>`;
}

async function loadProfileDoctor() {
  const el = $('#profile-doctor');
  let lastCheck = null;
  try { lastCheck = await window.bam.profiledoctorLastCheck(); } catch (e) { /* last-check line is best-effort */ }
  const lastLine = lastCheck
    ? `<p class="hint" style="margin-bottom:10px;">Last weekly check: ${fmtTime(lastCheck.at)} — ${esc(lastCheck.summary || lastCheck.reason || '')}</p>`
    : '<p class="hint" style="margin-bottom:10px;">Weekly checks run every Monday at 8:30 AM when the Browser Profile Doctor toggle is on. Nothing has run yet.</p>';
  // Ideas build (F4): size trend across weekly checks — only the
  // largest real growth is named, and only when it is ≥100 MB.
  const trend = lastCheck && lastCheck.trend;
  const trendLine = trend
    ? (trend.available
      ? `<p class="hint" style="margin-bottom:10px;">📈 Trend since the previous weekly check: ${trend.largestGrowth ? `${esc(trend.largestGrowth.browser)} — ${esc(trend.largestGrowth.profile)} grew by ${esc(trend.largestGrowth.deltaText)}` : 'no profile grew'}${trend.deltas && trend.deltas.length ? ` (${trend.deltas.length} profile(s) compared)` : ''}.</p>`
      : `<p class="hint" style="margin-bottom:10px;">📈 Trend: ${esc(trend.reason || 'Not enough history yet.')}</p>`)
    : '';
  let profiles = null;
  await safeLoad(el, 'Sizing browser profiles…', async () => { profiles = await window.bam.profiledoctorSummary(); });
  if (!profiles) return;
  if (!profiles.length) { el.innerHTML = lastLine + trendLine + '<p class="hint">No browser profiles found on this PC.</p>'; return; }
  el.innerHTML = lastLine + trendLine + profiles.map((p) => `
    <div style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <b>${esc(p.browser)}</b> — ${fmtBytes(p.totalBytes)} total (${p.totalFiles} files)<br>
      ${p.profiles.map((sp) => `
        <div class="row-flex" style="padding:4px 0;"><span class="grow mono" style="font-size:12px;">${esc(sp.name)} — ${fmtBytes(sp.bytes)}</span>
        <button class="btn ghost small" data-clear-cache="${esc(p.root)}" data-sub="${esc(sp.name)}">Clear cache</button></div>
        ${sp.cacheParts.length ? `<span class="hint">Cache: ${sp.cacheParts.map((c) => `${esc(c.name)} ${fmtBytes(c.bytes)}`).join(' · ')}</span>` : ''}`).join('')}
    </div>`).join('') + '<p class="hint" style="margin-top:8px;">Clear cache keeps logins, history and bookmarks. Close the browser first.</p>';
  $$('#profile-doctor [data-clear-cache]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.profiledoctorClearCache(b.dataset.clearCache, b.dataset.sub);
    if (r.cancelled) return;
    // I52: surface the refusal reason and the partial-size note.
    if (r.ok) {
      const note = r.partial ? ' Only part of the cache could be counted (sizes stopped at the count limit), so the freed amount is a lower bound.' : '';
      toast('Cache cleared', `${fmtBytes(r.freed)} freed.${note}`);
      loadProfileDoctor();
    } else toast('Could not clear cache', (r.errors || [])[0] || 'Unknown error');
  }));
}

async function loadMiccam() {
  const el = $('#miccam-list');
  let h = null;
  await safeLoad(el, 'Reading mic & camera access history…', async () => { h = await window.bam.miccamHistory(); });
  if (!h) return;
  const live = await window.bam.miccamLive().catch(() => null);
  const liveLine = (cap, label) => {
    if (!live || !live[cap]) return '';
    const st = live[cap];
    if (st.state === 'live') return `<b style="color:var(--amber);">${label} in use right now: ${esc(st.apps.join(', '))}</b>`;
    if (st.state === 'uncertain') return `${label} may still be in use (${esc(st.apps.join(', '))}) — Windows never wrote a stop time.`;
    if (st.state === 'idle') return `${label} idle.`;
    return `${label}: ${esc(st.note || 'unknown')}`;
  };
  const renderCap = (cap, capability, emoji) => {
    if (!cap.available) return `<p class="hint">${esc(cap.reason)}</p>`;
    const master = `<button class="btn ghost small" data-miccam-master="${capability}" style="margin:6px 0;">Block ${capability === 'microphone' ? 'microphone' : 'camera'} for all apps</button>`;
    if (!cap.apps.length) return master + '<p class="hint">No apps have used this device.</p>';
    return master + cap.apps.map((a) => `
      <div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <b>${esc(a.displayName || a.name)}</b> — ${a.allowed ? 'allowed' : 'blocked'}${a.allowed ? ` <button class="btn ghost small" data-miccam-block="${capability}" data-miccam-app="${esc(a.name)}">Block ${emoji} for this app</button>` : ''}<br>
        <span class="hint">${a.used ? `Last used: ${a.lastStart ? fmtTime(a.lastStart) : 'recorded'}${a.lastStop ? ' to ' + fmtTime(a.lastStop) : ''}` : 'Windows has no record of this app using the device — that does not prove it never did.'}</span>
      </div>`).join('');
  };
  el.innerHTML = `<p class="hint" style="margin-bottom:8px;">${liveLine('microphone', '🎙 Microphone')} ${live ? '· ' : ''}${liveLine('webcam', '📷 Camera')}${live && live.checkedAt ? ` <span class="hint">(as of ${fmtTime(live.checkedAt)} — read from the last access log, not a live sensor)</span>` : ''}</p>
    <h3 style="margin:10px 0 6px;">🎙 Microphone</h3>${renderCap(h.microphone, 'microphone', '🎙')}
    <h3 style="margin:14px 0 6px;">📷 Camera</h3>${renderCap(h.webcam, 'webcam', '📷')}
    <p class="hint" style="margin-top:8px;">${esc((h.microphone && h.microphone.note) || '')}</p>`;
  $$('#miccam-list [data-miccam-block]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.miccamSetAccess(b.dataset.miccamBlock, b.dataset.miccamApp, false);
    if (r.cancelled) return;
    toast(r.ok ? 'Blocked' : 'Could not block', r.ok ? `${b.dataset.miccamApp} can no longer use the ${b.dataset.miccamBlock}.` : (r.error || 'Unknown error'));
    if (r.ok) loadMiccam();
  }));
  $$('#miccam-list [data-miccam-master]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.miccamSetMaster(b.dataset.miccamMaster, false);
    if (r.cancelled) return;
    toast(r.ok ? 'Blocked for all apps' : 'Could not block', r.ok ? `No app can use the ${b.dataset.miccamMaster} now.` : (r.error || 'Unknown error'));
    if (r.ok) loadMiccam();
  }));
  const lg = await window.bam.miccamLog();
  el.innerHTML += `<h3 style="margin:14px 0 6px;">🕒 Recent uses</h3>` +
    (lg.enabled ? '' : '<p class="hint">Logging is off in Control Centre — these are the last entries recorded before it was switched off.</p>') +
    (lg.log.length ? lg.log.slice(-20).reverse().map((e) => `
      <div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <b>${esc(e.displayName || e.app || 'Unattributed use')}</b> — ${e.device === 'microphone' ? '🎙 Microphone' : '📷 Camera'}<br>
        <span class="hint">${fmtTime(e.at)}${e.stopped ? ' to ' + fmtTime(e.stopped) : ' (still in use when last checked)'}${e.attributed ? '' : ' · Windows did not say which app'}</span>
      </div>`).join('') : '<p class="hint">No mic or camera uses recorded yet.</p>');
}

async function loadGamedoctor() {
  const el = $('#gamedoctor-results');
  el.innerHTML = '<p class="hint">Scanning game libraries…</p>';
  const d = await window.bam.gamedoctorDiagnose();
  el.innerHTML = `
    ${d.findings.map((f) => `<div style="padding:7px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><b style="color:${f.level === 'warning' ? 'var(--amber)' : f.level === 'ok' ? 'var(--green)' : 'var(--text)'}">${esc(f.title)}</b><br><span class="hint">${esc(f.detail)}</span></div>`).join('')}
    <p class="hint" style="margin-top:10px;">Steam games: ${d.steam.length}${d.steamAvailable ? '' : ' — ' + esc(d.steamReason || '')} · Epic games: ${d.epic.length}${d.epicAvailable ? '' : ' — ' + esc(d.epicReason || '')}</p>
    <p class="hint">To verify a game's files: open Steam → Library → right-click the game → Properties → Installed Files → Verify integrity of game files. Some fixes only the game's own launcher can do — BamBoost hands you to the right button instead of pretending.</p>`;
}

async function loadWifi() {
  const el = $('#wifi-results');
  el.innerHTML = '<p class="hint">Scanning nearby networks…</p>';
  const s = await window.bam.wifiScan();
  if (!s.available) { el.innerHTML = `<p class="hint">${esc(s.reason)}</p>`; return; }
  el.innerHTML = `
    ${s.recommendation.map((r) => `<p style="font-size:13px;">• ${esc(r)}</p>`).join('')}
    <p class="hint" style="margin-top:10px;">Networks found: ${s.networks.length} · 2.4 GHz least-busy channel: ${s.best24 ? s.best24.channel + ' (' + s.best24.count + ' networks)' : '—'}${s.best5 ? ' · 5 GHz least-busy: ' + s.best5.channel + ' (' + s.best5.count + ' networks)' : ''}</p>`;
}

async function loadPorts() {
  const el = $('#port-results');
  el.innerHTML = '<p class="hint">Reading listening ports…</p>';
  const [res, fw] = await Promise.all([window.bam.portsList(), window.bam.portsFirewall()]);
  if (!res.available) { el.innerHTML = `<p class="hint">${esc(res.reason)}</p>`; return; }
  let audit = await window.bam.portsAudit();
  if (!audit || !audit.available) audit = await window.bam.portsAuditLast();
  const auditHtml = audit && audit.findings && audit.findings.length
    ? `<div style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><b>Audit findings</b> <span class="hint">· ${fmtTime(audit.at)}</span>${audit.findings.map((x) => `<div style="margin-top:6px;"><b style="color:${x.severity === 'warning' ? 'var(--amber)' : 'var(--text)'}">${esc(x.title)}</b><br><span class="hint">${esc(x.detail || '')}</span></div>`).join('')}</div>`
    : '<p class="hint">No audit has run yet — the auditor runs when the PC is idle.</p>';
  el.innerHTML = auditHtml + `
    ${fw.available ? `<p class="hint">Windows Firewall: ${Object.entries(fw.profiles).map(([k, v]) => `${esc(k)}: ${esc(v)}`).join(' · ')}</p>` : `<p class="hint">${esc(fw.reason || 'Firewall status unavailable.')}</p>`}
    ${res.ports.length ? res.ports.map((p) => `
      <div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
        <span class="grow"><b>${esc(p.protocol || 'TCP')} port ${p.port}</b> — ${esc(p.service || p.note || 'Uncommon port')}<br><span class="hint">${esc(p.process || 'Unknown process')} (PID ${p.pid != null ? p.pid : '?'})${p.path ? ' · ' + esc(p.path) : ''}</span></span>
      </div>`).join('') : '<p style="color:var(--green);">✓ No listening ports found.</p>'}
    <p class="hint" style="margin-top:8px;">A listening port is not a vulnerability by itself — it means a program is ready to accept connections. Check anything you do not recognise.</p>`;
}

async function loadPhotos() {
  const el = $('#photo-results');
  el.innerHTML = '<p class="hint">Scanning Pictures… (perceptual hashing takes a while on big libraries)</p>';
  const res = await window.bam.photosFind();
  if (!res.groups.length) { el.innerHTML = `<p style="color:var(--green);">✓ No near-duplicate photos found in ${res.scanned} images.</p>`; return; }
  el.innerHTML = `<p class="hint">${res.groups.length} duplicate group(s) in ${res.scanned} images.${res.capped ? ' Stopped at the 5,000-file safety cap — this is not the whole library, re-scan a smaller folder to cover the rest.' : ''}</p>` + res.groups.slice(0, 10).map((g) => `
    <div style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="hint">${g.files.length} similar photos · ${fmtBytes(g.totalBytes)} total — tick the ones to delete:</span>
      ${g.files.map((f) => `
        <label class="row-flex" style="padding:3px 0; cursor:pointer;">
          <input type="checkbox" class="photo-check" value="${esc(f.path)}">
          <span class="grow mono" style="font-size:12px; word-break:break-all;">${esc(f.path)}</span><span class="num">${fmtBytes(f.size)}</span>
        </label>`).join('')}
    </div>`).join('') + `<button class="btn danger" id="btn-photos-delete" style="margin-top:12px;">Delete selected photos</button><div id="photo-result" style="margin-top:10px;"></div>`;
  $('#btn-photos-delete').addEventListener('click', async () => {
    const paths = $$('.photo-check:checked').map((c) => c.value);
    if (!paths.length) { toast('Nothing selected', 'Tick photos to delete.'); return; }
    const r = await window.bam.photosDelete(paths);
    if (r.cancelled) return;
    if (r.ok) { $('#photo-result').innerHTML = `<p style="color:var(--green);">✓ Deleted ${r.deleted} photo(s), freed ${fmtBytes(r.freed)}.</p>`; loadPhotos(); }
    else toast('Delete failed', (r.errors || []).join('; ') || 'Unknown error');
  });
}

async function loadInstallers() {
  const el = $('#installer-results');
  el.innerHTML = '<p class="hint">Scanning Downloads and Desktop…</p>';
  const items = await window.bam.installersScan();
  if (!items.length) { el.innerHTML = '<p style="color:var(--green);">✓ No forgotten installers in Downloads or Desktop.</p>'; return; }
  const total = items.reduce((a, i) => a + i.size, 0);
  el.innerHTML = `<p class="hint">${items.length} installer(s) · ${fmtBytes(total)} total. Tick what to remove.</p>` + items.slice(0, 30).map((i) => `
    <label class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05); cursor:pointer;">
      <input type="checkbox" class="installer-check" value="${esc(i.path)}">
      <span class="grow mono" style="font-size:12px; word-break:break-all;">${esc(i.name)}<br><span class="hint">${esc(i.dir)} · ${i.ageDays} day(s) old</span></span><span class="num">${fmtBytes(i.size)}</span>
    </label>`).join('') + `<button class="btn danger" id="btn-installers-delete" style="margin-top:12px;">Delete selected installers</button><div id="installer-result" style="margin-top:10px;"></div>`;
  $('#btn-installers-delete').addEventListener('click', async () => {
    const paths = $$('.installer-check:checked').map((c) => c.value);
    if (!paths.length) { toast('Nothing selected', 'Tick installers to delete.'); return; }
    const r = await window.bam.installersDelete(paths);
    if (r.cancelled) return;
    if (r.ok) { $('#installer-result').innerHTML = `<p style="color:var(--green);">✓ Deleted ${r.deleted} installer(s), freed ${fmtBytes(r.freed)}.</p>`; loadInstallers(); }
    else toast('Delete failed', (r.errors || []).join('; ') || 'Unknown error');
  });
}

async function loadContextmenu() {
  const el = $('#contextmenu-list');
  el.innerHTML = '<p class="hint">Reading right-click handlers…</p>';
  const [res, backups] = await Promise.all([window.bam.contextmenuList(), window.bam.contextmenuBackups()]);
  if (!res.available) { el.innerHTML = `<p class="hint">${esc(res.reason)}</p>`; return; }
  el.innerHTML = (res.items.length ? res.items.map((i) => `
    <div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow"><b>${esc(i.name)}</b><br><span class="hint">${esc(i.scope)}${i.clsid ? ' · ' + esc(i.clsid) : ''}${i.windowsOwn ? ' · Windows\' own handler — never offered for removal' : ''}</span></span>
      ${i.windowsOwn ? '' : `<button class="btn ghost small" data-cm-disable="${esc(i.key)}" data-cm-name="${esc(i.name)}">Disable</button>`}
    </div>`).join('') : '<p class="hint">No right-click handlers found.</p>')
    + (backups.length ? `<h3 style="margin:12px 0 6px;">Disabled (backed up — restore any time)</h3>` + backups.map((b) => `
      <div class="row-flex" style="padding:6px 0;"><span class="grow"><b>${esc(b.name || b.key)}</b><br><span class="hint">Disabled ${fmtTime(b.disabledAt)}</span></span>
      <button class="btn ghost small" data-cm-restore="${esc(b.key)}">Restore</button></div>`).join('') : '');
  $$('#contextmenu-list [data-cm-disable]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.contextmenuDisable(b.dataset.cmDisable, b.dataset.cmName);
    if (r.cancelled) return;
    if (r.ok) { toast('Handler disabled', 'Backup recorded — restore any time.'); loadContextmenu(); }
    else toast('Failed', r.error || 'Unknown error');
  }));
  $$('#contextmenu-list [data-cm-restore]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.contextmenuRestore(b.dataset.cmRestore);
    if (r.ok) { toast('Handler restored', 'The right-click entry is back.'); loadContextmenu(); }
    else toast('Failed', r.error || 'Unknown error');
  }));
}

async function loadScoreHistory() {
  const el = $('#score-history');
  const hist = await window.bam.scoreHistory();
  if (!hist.length) { el.innerHTML = '<p class="hint">No daily scores recorded yet — the first entry is recorded today, and the graph fills in from here.</p>'; return; }
  const w = 640, h = 160, pad = 30;
  const scores = hist.map((x) => x.score);
  const min = Math.min(...scores, 0), max = Math.max(...scores, 100);
  const x = (i) => pad + (i / Math.max(1, hist.length - 1)) * (w - pad * 2);
  const y = (v) => h - pad - ((v - min) / Math.max(1, max - min)) * (h - pad * 2);
  const pts = hist.map((d, i) => `${x(i)},${y(d.score)}`).join(' ');
  el.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" style="width:100%; height:auto; background:rgba(255,255,255,0.02); border-radius:8px;">
      <polyline points="${pts}" fill="none" stroke="#00D9FF" stroke-width="2"/>
      ${hist.map((d, i) => `<circle cx="${x(i)}" cy="${y(d.score)}" r="3" fill="#00D9FF"><title>${esc(d.date)}: ${d.score} — ${esc(d.mood || '')}</title></circle>`).join('')}
      <text x="${pad}" y="${h - 8}" fill="#8fa3c8" font-size="11">${esc(hist[0].date)}</text>
      <text x="${w - pad}" y="${h - 8}" fill="#8fa3c8" font-size="11" text-anchor="end">${esc(hist[hist.length - 1].date)}</text>
    </svg>
    <p class="hint" style="margin-top:8px;">${hist.length} day(s) recorded · latest: ${hist[hist.length - 1].score}/100 (${esc(hist[hist.length - 1].mood || '')}) on ${esc(hist[hist.length - 1].date)}.</p>`;
}

async function loadHibernate() {
  const el = $('#hibernate-status');
  const a = await window.bam.hibernateAvailability();
  if (!a.available) { el.innerHTML = `<p class="hint">${esc(a.reason)}</p>`; return; }
  el.innerHTML = `
    <p class="hint">Hibernation supported: <b style="color:var(--text)">${a.hibernateSupported ? 'yes' : 'no'}</b>${a.ramGB != null ? ` · RAM: ${a.ramGB} GB · free space: ${a.freeGB} GB` : ''}</p>
    ${a.reason ? `<p style="color:var(--amber);">${esc(a.reason)}</p>` : '<p style="color:var(--green);">✓ Ready — hibernation will work.</p>'}
    <p class="hint">BamBoost learns your usual "stopped for the night" time from a week of idle history, then hibernates instead of sleeping on long idle. One toggle, fully reversible.</p>`;
  const sh = await window.bam.smarthibernateStatus();
  el.innerHTML += sh.available
    ? `<p class="hint">Smart Hibernation: ${sh.state === 'learned' ? `learned — usual stop about ${String(sh.nightHour).padStart(2, '0')}:00` : `still learning (${sh.samples} of ${sh.samplesNeeded} nights recorded)`}${sh.lastFired ? ` · last hibernated ${fmtTime(sh.lastFired.at)}` : ''}.</p>`
    : `<p class="hint">Smart Hibernation: ${esc(sh.reason)}</p>`;
  // Ideas build (F3): "wake for updates" pairing — which devices can
  // wake the PC, shown next to the learned stop time. Read-only.
  const wake = await window.bam.smarthibernateWake().catch(() => null);
  if (wake && wake.available !== false) {
    el.innerHTML += `<p class="hint">${esc(wake.summary || 'Wake-for-updates: no wake-capable devices found.')}</p>`;
  } else if (wake && wake.reason) {
    el.innerHTML += `<p class="hint">Wake-for-updates: ${esc(wake.reason)}</p>`;
  }
}

async function loadPowerProfiles() {
  const [plans, rules] = await Promise.all([window.bam.powerprofilesPlans(), window.bam.powerprofilesList()]);
  const sel = $('#pp-plan');
  if (sel) sel.innerHTML = plans.available ? plans.plans.map((p) => `<option value="${esc(p.guid)}">${esc(p.name)}${p.active ? ' (current)' : ''}</option>`).join('') : '<option value="">No plans found</option>';
  const el = $('#pp-list');
  el.innerHTML = rules.length ? rules.map((r) => `
    <div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow"><b>${esc(r.exe)}</b> → ${esc(r.planName)}</span>
      <button class="btn ghost small" data-pp-remove="${esc(r.exe)}">Remove</button>
    </div>`).join('') : '<p class="hint">No per-app power rules yet.</p>';
  $$('#pp-list [data-pp-remove]').forEach((b) => b.addEventListener('click', async () => {
    await window.bam.powerprofilesRemove(b.dataset.ppRemove);
    loadPowerProfiles();
  }));
}

async function loadFocusStatus() {
  const el = $('#focus-status');
  const st = await window.bam.focusStatus();
  el.innerHTML = st
    ? `<p class="hint">Focus Mode is on — notifications muted until ${new Date(st.until).toLocaleTimeString()} (${st.minutes} min session).</p>`
    : '<p class="hint">Focus Mode is off.</p>';
}

/* ---------------- Part 2: AI optimization loaders ---------------- */

async function loadAimode() {
  const st = await window.bam.aimodeStatus();
  const html = st.active && st.session
    ? `<p style="color:var(--green);"><b>AI Mode is ON</b> — started ${fmtTime(st.session.startedAt)}</p>
       <p class="hint">RAM freed: ${st.session.ramFreedMB != null ? st.session.ramFreedMB + ' MB' : 'unknown'} · ${st.session.slept} tab(s) slept · ${st.session.lowered.length} background process(es) quieted · AI process: ${st.session.aiPids.length ? st.session.aiPids.map((a) => esc(a.label)).join(', ') : 'not found running'}</p>
       ${st.session.steps.map((s) => `<p class="hint">• ${esc(s.name)}: ${esc(s.detail)}</p>`).join('')}`
    : '<p class="hint">AI Mode is off.</p>';
  const dash = $('#dash-aimode');
  if (dash) dash.innerHTML = html;
  const det = $('#aimode-detail');
  if (det) det.innerHTML = html;
}

async function loadVram() {
  const el = $('#vram-list');
  el.innerHTML = '<p class="hint">Reading nvidia-smi…</p>';
  const s = await window.bam.vramStatus();
  if (!s.available) { el.innerHTML = `<p class="hint">${esc(s.reason)}</p>`; return; }
  el.innerHTML = s.gpus.map((g) => `
    <p style="font-size:15px;"><b>${esc(g.name)}</b></p>
    <div class="num" style="font-size:28px;">${g.usedMB != null ? g.usedMB.toLocaleString() : '—'} / ${g.totalMB != null ? g.totalMB.toLocaleString() : '—'} MB used (${s.usedPct != null ? s.usedPct + '%' : '—'})</div>
    <p class="hint">Free: ${g.freeMB != null ? g.freeMB.toLocaleString() + ' MB' : '—'} · Temp: ${g.tempC != null ? g.tempC + ' °C' : '—'} · GPU load: ${g.utilPct != null ? g.utilPct + '%' : '—'}</p>
    ${s.warning ? `<p style="color:var(--red);">⚠ ${esc(s.warning)}</p>` : '<p style="color:var(--green);">✓ VRAM headroom is fine.</p>'}
    ${s.processes.length ? `<h3 style="margin:10px 0 6px;">VRAM by process</h3>` + s.processes.slice(0, 8).map((p) => `<div class="row-flex" style="padding:4px 0;"><span class="grow">${esc(p.name || 'unknown')} (PID ${p.pid})</span><span class="num">${p.usedMB != null ? p.usedMB + ' MB' : '—'}</span></div>`).join('') : '<p class="hint">No process is using GPU memory right now.</p>'}`).join('');
}

async function loadModels() {
  const el = $('#model-list');
  el.innerHTML = '<p class="hint">Scanning for AI models… (large folders take a while)</p>';
  const res = await window.bam.modelsScan();
  if (!res.models.length) { el.innerHTML = `<p class="hint">No AI model files found in the usual locations (${res.roots.map(esc).join(', ')}). Models live wherever you put them — the scan covers the standard Fooocus / SD WebUI / ComfyUI folders and Downloads.</p>`; return; }
  el.innerHTML = `<p class="hint">${res.models.length} model(s) · ${fmtBytes(res.totalBytes)} total${res.duplicates.length ? ` · <b style="color:var(--amber);">${res.duplicates.length} duplicate group(s)</b>` : ''}</p>`
    + res.models.slice(0, 30).map((m) => `
    <div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow mono" style="font-size:12px; word-break:break-all;">${esc(m.name)}<br><span class="hint">${esc(m.path)} · last used ${fmtTime(m.modifiedAt)}</span></span>
      <span class="num">${fmtBytes(m.size)}</span>
      <button class="btn ghost small" data-model-move="${esc(m.path)}">Move to D:</button>
    </div>`).join('')
    + (res.duplicates.length ? `<h3 style="margin:12px 0 6px;">Duplicates (same file, by hash)</h3>` + res.duplicates.map((g) => `<p class="hint">${g.length} copies · ${fmtBytes(g[0].size)} each: ${g.map((f) => esc(f.path)).join(' · ')}</p>`).join('') : '');
  $$('#model-list [data-model-move]').forEach((b) => b.addEventListener('click', async () => {
    const dest = 'D:\\AI-Models';
    const r = await window.bam.modelsMove(b.dataset.modelMove, dest);
    if (r.cancelled) return;
    if (r.ok) {
      toast('Model moved', `${fmtBytes(r.size)} freed on the source drive. Follow the Fooocus steps shown below.`);
      el.innerHTML = `<p style="color:var(--green);">✓ Moved to ${esc(r.dest)} — verified byte-for-byte before the original was deleted.</p>
        <h3 style="margin:12px 0 6px;">Point Fooocus at the new location</h3>
        ${r.fooocusSteps.map((s) => `<p class="hint">• ${esc(s)}</p>`).join('')}`;
    } else toast('Move failed', r.error || 'Unknown error');
  }));
}

async function loadMempressure() {
  const el = $('#mempressure-list');
  el.innerHTML = '<p class="hint">Reading memory counters…</p>';
  const s = await window.bam.mempressureSnapshot();
  el.innerHTML = `
    <div class="kv">
      <dt>Hard faults / sec</dt><dd class="num">${s.hardFaultsPerSec != null ? s.hardFaultsPerSec : 'Not available'}</dd>
      <dt>Memory in use</dt><dd class="num">${s.memPct != null ? s.memPct + '%' : '—'}</dd>
      <dt>Free RAM</dt><dd class="num">${s.freeMB != null ? fmtBytes(s.freeMB * 1024 * 1024) : '—'}</dd>
      <dt>Standby (cached, reclaimable)</dt><dd class="num">${s.standbyMB != null ? fmtBytes(s.standbyMB * 1024 * 1024) : '—'}</dd>
      <dt>Pagefile use</dt><dd class="num">${s.pagefileUsedMB != null ? fmtBytes(s.pagefileUsedMB * 1024 * 1024) + ' of ' + fmtBytes(s.pagefileTotalMB * 1024 * 1024) : '—'}</dd>
      <dt>Compressed memory</dt><dd class="num">${s.compressedMB != null ? fmtBytes(s.compressedMB * 1024 * 1024) : 'Not available'}</dd>
    </div>
    <p class="hint" style="margin-top:8px;">${esc(s.standbyNote)}</p>
    ${s.compressedNote ? `<p class="hint">${esc(s.compressedNote)}</p>` : ''}
    ${s.advisor && s.advisor.ready ? `<p style="margin-top:10px;"><b>RAM Upgrade Advisor:</b> ${esc(s.advisor.text)} ${esc(s.advisor.recommendation)}</p>` : `<p class="hint" style="margin-top:10px;">${s.advisor ? esc(s.advisor.reason) : ''}</p>`}`;
}

async function loadStorage() {
  const el = $('#storage-list');
  el.innerHTML = '<p class="hint">Checking system files and forecast…</p>';
  const [sys, fc] = await Promise.all([window.bam.storageSystemFiles(), window.bam.storageForecast()]);
  el.innerHTML = sys.available ? `
    <p class="hint">hiberfil.sys: <b style="color:var(--text)">${sys.hiberfilMB != null ? sys.hiberfilMB.toLocaleString() + ' MB' : 'not present'}</b> · pagefile.sys: <b style="color:var(--text)">${sys.pagefileMB != null ? sys.pagefileMB.toLocaleString() + ' MB' : 'not found'}</b></p>
    <p class="hint">${esc(sys.hibernateNote)}</p>
    <p class="hint">${esc(sys.pagefileNote)}</p>
    <div class="row-flex" style="margin:10px 0;"><button class="btn ghost small" id="btn-hiber-off">Disable hibernation (free hiberfil.sys)</button><button class="btn ghost small" id="btn-onedrive-free">OneDrive: free up space in Pictures</button></div>
    <div id="storage-action" style="margin-top:8px;"></div>`
    : `<p class="hint">${esc(sys.reason)}</p>`;
  el.innerHTML += fc.ready
    ? `<p style="margin-top:10px;"><b>Storage forecast:</b> ${esc(fc.verdict)}</p>`
    : `<p class="hint" style="margin-top:10px;">${esc(fc.reason)}</p>`;
  const off = $('#btn-hiber-off');
  if (off) off.addEventListener('click', async () => {
    const r = await window.bam.storageHibernation(false);
    if (r.cancelled) return;
    $('#storage-action').innerHTML = r.ok ? '<p style="color:var(--green);">✓ Hibernation disabled — hiberfil.sys is gone. Sleep still works.</p>' : `<p style="color:var(--amber);">${esc(r.error)}</p>`;
    loadStorage();
  });
  const od = $('#btn-onedrive-free');
  if (od) od.addEventListener('click', async () => {
    const r = await window.bam.storageFreeUp('Pictures');
    if (r.cancelled) return;
    $('#storage-action').innerHTML = r.ok ? `<p style="color:var(--green);">✓ Freed ${fmtBytes(r.freedBytes)} — OneDrive files in Pictures are now cloud-only.</p>` : `<p style="color:var(--amber);">${esc(r.error)}</p>`;
  });
}

/* ---------------- Part 3: BamShield Engine loaders ---------------- */

async function loadEngineStatus() {
  const el = $('#engine-status');
  if (!el) return;
  const s = await window.bam.engineStatus();
  const feed = $('#engine-feed-url');
  if (feed && !feed.value) feed.value = s.feedUrl || '';
  el.innerHTML = `
    <p class="hint">Bundled signature list: <b style="color:var(--text)">${s.signatureCount} hash(es)</b>, dated ${esc(s.bundledDate)} · Update feed: <b style="color:var(--text)">${s.feedUrl ? esc(s.feedUrl) : 'not configured'}</b>${s.lastUpdate ? ' · last updated ' + fmtTime(s.lastUpdate) : ''}</p>
    ${!s.feedUrl ? '<p style="color:var(--amber);">No update feed configured yet — the database is the bundled list only. It is NOT claimed to be current.</p>' : ''}
    <p class="hint">${esc(s.note)}</p>
    ${s.scans.length ? `<h3 style="margin:10px 0 6px;">Recent scans</h3>` + s.scans.map((sc) => `<p class="hint">${esc(sc.mode)} scan · ${fmtTime(sc.at)} · ${sc.scanned} files · ${sc.findings} finding(s) · ${(sc.durationMs / 1000).toFixed(1)}s</p>`).join('') : '<p class="hint">No scans run yet.</p>'}
    ${s.threatLog.length ? `<h3 style="margin:10px 0 6px;">Threat log</h3>` + s.threatLog.map((t) => `<p class="hint">${fmtTime(t.at)} — ${esc(t.file)} · ${esc(t.detail)} (${esc(t.action)})</p>`).join('') : ''}`;
}

function renderEngineResults(res) {
  const el = $('#engine-results');
  const prog = $('#engine-progress');
  if (prog) prog.innerHTML = '';
  if (!res.findings.length) {
    el.innerHTML = `<p style="color:var(--green);">✓ ${res.mode === 'quick' ? 'Quick' : 'Full'} scan clean — ${res.scanned} files checked, nothing flagged. (A clean scan means nothing in the bundled list or heuristics matched — it is not a guarantee the PC is clean.)</p>
      <p class="hint">Scanned ${res.scanned} files in ${(res.record.durationMs / 1000).toFixed(1)}s.</p>`;
    return;
  }
  el.innerHTML = `<p style="color:var(--amber);"><b>${res.findings.length} file(s) flagged</b> in ${res.scanned} scanned. Every finding shows the evidence — check it before quarantining.</p>` + res.findings.map((f) => `
    <div style="padding:10px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <b class="mono" style="font-size:12px; word-break:break-all;">${esc(f.file)}</b><br>
      <span class="hint">SHA-256: ${esc(f.sha256.slice(0, 16))}… · ${fmtBytes(f.size)}</span><br>
      ${f.findings.map((x) => `<p style="font-size:13px; margin:4px 0;">• <b style="color:${x.severity === 'danger' ? 'var(--red)' : 'var(--amber)'}">${esc(x.check)}</b> — ${esc(x.detail)}</p>`).join('')}
      <button class="btn danger small" data-engine-quarantine="${esc(f.file)}">Quarantine this file</button>
    </div>`).join('');
  $$('#engine-results [data-engine-quarantine]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.bam.engineQuarantine(b.dataset.engineQuarantine);
    if (r.cancelled) return;
    if (r.ok) { toast('Quarantined', 'File moved to the vault. Restore any time from the vault.'); loadEngineVault(); }
    else toast('Failed', r.error || 'Unknown error');
  }));
}

async function loadEngineVault() {
  const el = $('#engine-results');
  const [vault, status] = await Promise.all([window.bam.engineVault(), window.bam.engineStatus()]);
  // Original paths are recorded in the threat log when a file is quarantined.
  const origByName = new Map((status.threatLog || []).filter((t) => t.action === 'quarantined').map((t) => [t.file.split(/[\\/]/).pop(), t.file]));
  el.innerHTML = vault.length ? `<h3>Quarantine vault</h3>` + vault.map((v) => {
    const orig = origByName.get(v.name);
    return `
    <div class="row-flex" style="padding:7px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow mono" style="font-size:12px;">${esc(v.name)}<br><span class="hint">${fmtBytes(v.size)} · quarantined ${fmtTime(v.quarantinedAt)}${orig ? '<br>From: ' + esc(orig) : ''}</span></span>
      ${orig ? `<button class="btn ghost small" data-vault-restore="${esc(v.path)}" data-vault-dest="${esc(orig)}">Restore to original location</button>` : '<span class="hint">Original location unknown — restore is unavailable for this file.</span>'}
    </div>`; }).join('') + '<p class="hint" style="margin-top:8px;">Restore puts the file back where it came from. The vault never deletes anything.</p>'
    : '<p class="hint">The quarantine vault is empty — nothing has been flagged and quarantined.</p>';
  $$('#engine-results [data-vault-restore]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm(`Restore ${b.dataset.vaultDest}?`)) return;
    const r = await window.bam.engineRestore(b.dataset.vaultRestore, b.dataset.vaultDest);
    if (r.ok) { toast('Restored', `File restored to ${b.dataset.vaultDest}`); loadEngineVault(); }
    else toast('Failed', r.error || 'Unknown error');
  }));
}

/* ---------------- Batch 3: AI Threat Shield + next wave + Repair Centre ---------------- */

function bindBatch3() {
  const on = (id, fn) => { const el = document.getElementById(id); if (el) el.addEventListener('click', fn); };
  on('btn-intake-scan', runIntakeScan);
  on('btn-intake-file', runIntakeFile);
  on('btn-agentguard', runAgentGuard);
  on('btn-agentguard-text', runAgentGuardText);
  on('btn-agentguard-cmd', runAgentGuardCmd);
  on('btn-scam-text', runScamText);
  on('btn-scam-url', runScamUrl);
  on('btn-recall', runRecall);
  on('btn-hardware', runHardware);
  on('btn-predictive', loadPredictive);
  on('btn-gamelauncher', loadGameLauncher);
  on('btn-parental-refresh', loadParental);
  on('btn-par-add', addParentalChild);
  on('btn-routerscan', runRouterScan);
  on('btn-repair-diagnose', loadRepair);
  on('btn-updater-check', runUpdaterCheck);
  const autoEl = document.getElementById('set-updater-auto');
  if (autoEl) autoEl.addEventListener('change', async () => {
    await window.bam.ccSetToggle('updateCheckAuto', autoEl.checked, 'manual');
    toast(autoEl.checked ? 'Automatic update checks on' : 'Automatic update checks off', autoEl.checked ? 'BamBoost will check for updates when it starts. It never auto-installs.' : 'Updates are only checked when you ask.');
    loadUpdaterStatus();
  });
  const wEl = document.getElementById('set-widget');
  if (wEl) wEl.addEventListener('change', async () => {
    await window.bam.ccSetToggle('desktopWidget', wEl.checked, 'manual');
    toast(wEl.checked ? 'Desktop widget on' : 'Desktop widget off', wEl.checked ? 'The small always-on-top window is open.' : 'The widget window is closed.');
    loadWidgetStatus();
  });
  const defEl = document.getElementById('agentguard-default');
  if (defEl) defEl.addEventListener('change', async () => {
    await window.bam.agentGuardSetDefaultMode(defEl.value);
    toast('Agent Guard default: ' + defEl.value, 'New agents start with this rule. Destructive commands and credential reads are still denied automatically.');
  });
  if (window.bam.onShieldLolbin) window.bam.onShieldLolbin((p) => {
    const el = document.getElementById('lolbin-results');
    if (!el) return;
    el.innerHTML = renderLolbin(p);
  });
  if (window.bam.onUpdaterAvailable) window.bam.onUpdaterAvailable((r) => {
    toast('BamBoost update available: ' + r.latestVersion, 'Open Settings → BamBoost updates and press Update when you’re ready. It installs only when you say yes.');
    loadUpdaterStatus();
  });
  if (window.bam.onUpdaterProgress) window.bam.onUpdaterProgress((p) => {
    const bar = document.getElementById('updater-progress-bar');
    const label = document.getElementById('updater-progress-label');
    if (bar) bar.style.width = (p.percent || 0) + '%';
    if (label) label.textContent = (p.percent || 0) + '% downloaded';
  });
  if (window.bam.onUpdaterInstallReady) window.bam.onUpdaterInstallReady((r) => {
    const resEl = document.getElementById('updater-update-result');
    if (resEl) resEl.innerHTML = `<p style="color:var(--green);">✓ Update ${esc(r.version)} downloaded — ready to install.</p>`;
    loadUpdaterStatus();
  });
  if (window.bam.onParentalUpdate) window.bam.onParentalUpdate(() => loadParental());
}

function levelPill(level) {
  if (level === 'dangerous' || level === 'high') return '<span class="pill" style="background:rgba(255,102,122,.15); color:#FF667A;">Dangerous</span>';
  if (level === 'suspicious' || level === 'medium') return '<span class="pill" style="background:rgba(255,204,102,.15); color:#FFCC66;">Suspicious</span>';
  if (level === 'low' || level === 'clear') return '<span class="pill" style="background:rgba(54,231,161,.15); color:#36E7A1;">Clear</span>';
  return '<span class="pill">Unknown</span>';
}

function renderIntake(v) {
  if (!v || !v.ok) return `<p style="color:var(--amber);">${esc((v && v.error) || 'No verdict produced.')}</p>`;
  return `<div style="padding:10px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
    <b>${esc(v.name || v.file)}</b> ${levelPill(v.level)} <span class="hint">${esc(v.verdict || '')}</span><br>
    <span class="hint">Format: ${esc(v.format || 'unknown')} — ${esc(v.formatNote || '')}</span><br>
    <span class="hint">Hash: ${esc(v.hashVerdict || 'unknown')} — ${esc(v.hashDetail || '')}</span>
    ${(v.signs && v.signs.length) ? '<ul style="margin:8px 0 0 18px; font-size:13px;">' + v.signs.map((s) => `<li>${esc(s)}</li>`).join('') + '</ul>' : '<br><span class="hint">No signs found.</span>'}
    <p class="hint" style="margin-top:8px;">${esc(v.note || '')}</p>
  </div>`;
}

async function runIntakeScan() {
  const el = $('#intake-results');
  el.innerHTML = '<p class="hint">Scanning your model library… this computes a SHA-256 of every model, so a 6 GB file takes a while. Don\u2019t close the app.</p>';
  try {
    const res = await window.bam.modelsScanIntake();
    if (!res.models.length) { el.innerHTML = '<p class="hint">No AI model files found in the usual locations. Models live wherever you put them — the scan covers the standard Fooocus / SD WebUI / ComfyUI folders and Downloads.</p>'; return; }
    el.innerHTML = `<p class="hint">${res.models.length} model(s) scanned · ${res.intakeFlagged} flagged · ${fmtBytes(res.totalBytes)} total</p>`
      + res.models.map((m) => renderIntake(m.intake)).join('');
  } catch (e) {
    el.innerHTML = `<p style="color:var(--amber);">Scan failed: ${esc(e.message)}</p>`;
  }
}

async function runIntakeFile() {
  const file = $('#intake-path').value.trim();
  const el = $('#intake-results');
  if (!file) { el.innerHTML = '<p class="hint">Paste a model file path first.</p>'; return; }
  el.innerHTML = '<p class="hint">Scanning… (hashing a large file takes a while)</p>';
  const v = await window.bam.intakeScanFile(file);
  el.innerHTML = renderIntake(v);
}

async function loadAiShield() {
  const el = $('#intake-results');
  if (el && !el.dataset.loaded) { el.innerHTML = '<p class="hint">Press “Scan my model library” to check every model before it loads.</p>'; el.dataset.loaded = '1'; }
  loadScamHistory();
  const defEl = $('#agentguard-default');
  if (defEl) { try { const inv = await window.bam.agentGuardInventory(); defEl.value = inv.defaultMode || 'ask'; } catch (e) {} }
}

async function runAgentGuard() {
  const el = $('#agentguard-results');
  el.innerHTML = '<p class="hint">Inventorying local AI servers and tools…</p>';
  const inv = await window.bam.agentGuardInventory();
  if (!inv.available) { el.innerHTML = `<p class="hint">${esc(inv.reason || 'Inventory unavailable.')}</p>`; return; }
  let html = '';
  if (inv.servers.length) {
    html += '<h3>Listening AI servers</h3>' + inv.servers.map((s) => `<div style="padding:6px 0;"><b>${esc(s.name)}</b> — port ${s.port} is listening.<br><span class="hint">${esc(s.note)}</span></div>`).join('');
  } else {
    html += '<p class="hint">No known AI server ports are listening right now' + (inv.portsAvailable ? '.' : ' (' + esc(inv.portsReason || 'port list unavailable') + ').') + '</p>';
  }
  if (inv.tools.length) {
    html += '<h3 style="margin-top:12px;">Installed AI tools</h3>' + inv.tools.map((t) => `<div style="padding:6px 0;"><b>${esc(t.name)}</b><br><span class="hint">${esc(t.note)}</span></div>`).join('');
  } else {
    html += '<p class="hint">No known AI tools (Ollama, Fooocus, Claude Code, Cursor, OpenClaw) were found installed.</p>';
  }
  if (inv.bragjack) {
    html += `<p style="color:var(--red); margin-top:12px;">⚠️ BragJack risk: ${esc(inv.bragjack.detail)}</p>`;
  } else if (inv.aiExtensions.length) {
    html += '<p class="hint" style="margin-top:12px;">AI assistants found in the browser, but no network-powerful extension sits next to them — no BragJack pattern.</p>';
  }
  if (inv.agents && inv.agents.length) {
    html += '<h3 style="margin-top:12px;">Rules per agent</h3><p class="hint">Default is Ask. Destructive commands, credential-store reads and download-pipe-to-shell are denied automatically, whatever you pick here.</p>'
      + inv.agents.map((a) => `<div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><span class="grow"><b>${esc(a.name)}</b><br><span class="hint">${esc(a.detail)}</span></span><select class="search" style="max-width:120px;" data-agent="${esc(a.id)}">${['allow', 'ask', 'deny'].map((m) => `<option value="${m}" ${a.mode === m ? 'selected' : ''}>${m[0].toUpperCase() + m.slice(1)}</option>`).join('')}</select></div>`).join('');
  }
  if (inv.rules) {
    html += '<h3 style="margin-top:12px;">The rules</h3>' + inv.rules.map((r) => `<div style="padding:4px 0;"><b>${esc(r.name)}</b> — ${esc(r.desc)} <span class="hint">(${esc(r.mode)})</span></div>`).join('');
  }
  html += `<p class="hint" style="margin-top:12px;">${esc(inv.note || '')}</p>`;
  el.innerHTML = html;
  $$('#agentguard-results [data-agent]').forEach((sel) => sel.addEventListener('change', async () => {
    await window.bam.agentGuardSetAgentMode(sel.dataset.agent, sel.value);
    toast('Agent rule saved', sel.dataset.agent + ' is now ' + sel.value + '.');
  }));
}

async function runAgentGuardText() {
  const text = $('#agentguard-text').value;
  const el = $('#agentguard-text-result');
  if (!text.trim()) { el.innerHTML = '<p class="hint">Paste some text first.</p>'; return; }
  el.innerHTML = '<p class="hint">Scanning…</p>';
  const r = await window.bam.agentGuardScanText(text);
  el.innerHTML = r.suspicious
    ? `<p style="color:var(--amber);">⚠️ ${esc(r.verdict)}</p><ul style="margin:8px 0 0 18px; font-size:13px;">${r.hits.map((h) => `<li>${esc(h.why)}</li>`).join('')}</ul><p class="hint" style="margin-top:8px;">${esc(r.note)}</p>`
    : `<p style="color:var(--green);">✓ ${esc(r.verdict)}</p><p class="hint" style="margin-top:8px;">${esc(r.note)}</p>`;
}

async function runAgentGuardCmd() {
  const cmd = $('#agentguard-cmd').value;
  const el = $('#agentguard-text-result');
  if (!cmd.trim()) { el.innerHTML = '<p class="hint">Type a command first.</p>'; return; }
  const r = await window.bam.agentGuardDecide(cmd);
  el.innerHTML = `<p>Decision: <b>${esc(r.decision.toUpperCase())}</b> — ${esc(r.why)}${r.rule ? ` (rule: ${esc(r.rule)})` : ''}</p><p class="hint">This judges the command text only. BamBoost cannot see what an agent actually runs — that is the honest limit.</p>`;
}

async function runScamText() {
  const text = $('#scam-text').value;
  const el = $('#scam-result');
  if (!text.trim()) { el.innerHTML = '<p class="hint">Paste a message first.</p>'; return; }
  el.innerHTML = '<p class="hint">Checking…</p>';
  const r = await window.bam.scamCheckText(text);
  renderScam(r, el);
  loadScamHistory();
}

async function runScamUrl() {
  const url = $('#scam-url').value.trim();
  const el = $('#scam-result');
  if (!url) { el.innerHTML = '<p class="hint">Paste a link first.</p>'; return; }
  el.innerHTML = '<p class="hint">Checking…</p>';
  const r = await window.bam.scamCheckUrl(url);
  renderScam(r, el);
  // Ideas build (F2): follow a short link before scoring it — opt-in
  // only, never automatic. It fetches the URL (headers only, max 5
  // hops), so it only runs when Brody taps this button.
  el.innerHTML += `<p style="margin-top:10px;"><button class="btn ghost small" id="btn-scam-follow">Follow this link first, then score where it lands</button> <span class="hint">Short links hide their destination — following it first scores the real page. Only runs when you tap it.</span></p><div id="scam-follow-result" style="margin-top:8px;"></div>`;
  const fb = $('#btn-scam-follow');
  if (fb) fb.addEventListener('click', async () => {
    const resEl = $('#scam-follow-result');
    if (resEl) resEl.innerHTML = '<p class="hint">Following…</p>';
    const res = await window.bam.scamResolveShortLink(url);
    if (!res.ok) { if (resEl) resEl.innerHTML = `<p style="color:var(--amber);">${esc(res.error || 'Could not follow the link.')}</p>`; return; }
    if (resEl) resEl.innerHTML = `<p class="hint">Landed on: <span class="mono">${esc(res.final)}</span>${res.redirected ? ` (via ${res.hops.length} redirect(s))` : ' (no redirect)'}</p>`;
    $('#scam-url').value = res.final;
    await runScamUrl();
    loadScamHistory();
  });
  loadScamHistory();
}

function renderScam(r, el) {
  if (!r.ok) { el.innerHTML = `<p style="color:var(--amber);">${esc(r.error || 'Check failed.')}</p>`; return; }
  el.innerHTML = `<p><b>Likelihood: ${esc(r.likelihood.toUpperCase())}</b> ${levelPill(r.likelihood)}</p><p>${esc(r.summary)}</p>`
    + (r.signs && r.signs.length ? '<ul style="margin:8px 0 0 18px; font-size:13px;">' + r.signs.map((s) => `<li>${esc(s)}</li>`).join('') + '</ul>' : '<p class="hint">No scam signs found — that does not prove it is safe.</p>')
    + (r.cloud && r.cloud.ok && r.cloud.verdict ? `<p style="margin-top:8px;"><b>Cloud reputation (${esc(r.cloud.source || 'VirusTotal')}):</b> ${esc(r.cloud.verdict)} — ${esc(r.cloud.detail || '')}</p>` : '')
    + (r.cloud && r.cloud.available === false && r.cloud.reason ? `<p class="hint" style="margin-top:8px;">${esc(r.cloud.reason)}</p>` : '')
    + `<p class="hint" style="margin-top:8px;">${esc(r.note || '')}</p>`;
}

async function loadScamHistory() {
  const el = $('#scam-history');
  if (!el) return;
  const h = await window.bam.scamHistory();
  if (!h.length) { el.innerHTML = '<p class="hint">No scam checks yet.</p>'; return; }
  el.innerHTML = '<h3>Recent checks</h3>' + h.slice(0, 10).map((x) => `<div style="padding:5px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><span class="hint">${fmtTime(x.at)} · ${esc(x.kind)}</span> ${levelPill(x.level)} <span class="mono" style="font-size:12px;">${esc((x.text || '').slice(0, 80))}</span></div>`).join('');
}

async function runRecall() {
  const el = $('#recall-results');
  el.innerHTML = '<p class="hint">Auditing Recall &amp; AI features…</p>';
  const r = await window.bam.recallAudit();
  if (!r.available) { el.innerHTML = `<p class="hint">${esc(r.reason)}</p>`; return; }
  let html = `<p style="font-size:16px;"><b>${esc(r.headline)}</b></p><p>${esc(r.detail)}</p>`;
  html += `<div class="kv" style="margin-top:10px;">
    <dt>Windows build</dt><dd>${esc(String(r.windowsBuild || 'unknown'))} (${esc(r.windowsVersion || 'unknown')})</dd>
    <dt>Copilot+ PC</dt><dd>${r.looksCopilotPlus ? 'Looks like one (' + esc(r.processor || '') + ')' : 'No (' + esc(r.processor || 'unknown CPU') + ')'}</dd>
    <dt>Recall policy</dt><dd>${r.policyDisabled ? 'Disabled by policy (AllowRecallEnablement = 0)' : (r.policyAllowRecall != null ? 'Set to ' + r.policyAllowRecall : 'No policy set')}</dd>
    <dt>Snapshot store</dt><dd>${r.store.exists ? fmtBytes(r.store.bytes) + ' in ' + r.store.files + ' file(s)' : 'No snapshot store found'}</dd>
    <dt>Copilot app</dt><dd>${r.copilotInstalled ? 'Installed (' + r.copilotPackages.map(esc).join(', ') + ')' : 'Not installed'}</dd>
  </div>`;
  html += `<p class="hint" style="margin-top:10px;">${esc(r.filterWarning)}</p><p class="hint">${esc(r.aiPermissionsNote)}</p>`;
  if (r.disableAiDataAnalysis) html += `<p class="hint" style="margin-top:8px;">Snapshot saving is stopped by policy (DisableAIDataAnalysis = 1).</p>`;
  // Ideas build (F2): Recall as an optional feature + the Click to Do
  // audit — same Copilot+ surface, honest "unknown" when Windows
  // exposes no on/off value.
  if (r.optionalFeature) {
    html += `<h3 style="margin-top:12px;">Recall as an optional feature</h3><p class="hint">${r.optionalFeature.available ? esc(r.optionalFeature.detail || ('State: ' + r.optionalFeature.state)) : esc(r.optionalFeature.reason || 'Could not be read.')}</p>`;
  }
  if (r.clickToDo) {
    const ctd = r.clickToDo;
    html += `<h3 style="margin-top:12px;">Click to Do</h3><p class="hint">${ctd.available === false ? esc(ctd.reason || 'Could not be read.') : esc(ctd.detail || ctd.status || 'Unknown')}</p><button class="btn ghost small" id="btn-click-to-do" style="margin-top:6px;">Re-check Click to Do</button> <span id="click-to-do-result" class="hint"></span>`;
  }
  if (r.genAi && r.genAi.storeExists) {
    html += `<h3 style="margin-top:12px;">Apps with generative-AI access</h3>` + (r.genAi.apps.length
      ? '<ul style="margin:6px 0 0 18px; font-size:13px;">' + r.genAi.apps.map((a) => `<li>${esc(a.app)} — ${esc(a.value)}</li>`).join('') + '</ul>'
      : '<p class="hint">No app has asked for AI access yet.</p>');
  }
  if (r.status === 'on' || r.store.exists) {
    html += `<div class="row-flex" style="margin-top:12px;"><button class="btn danger" id="btn-recall-delete">Delete Recall snapshots</button><button class="btn ghost" id="btn-recall-disable">Switch Recall off</button></div>`;
  }
  el.innerHTML = html;
  const del = document.getElementById('btn-recall-delete');
  if (del) del.addEventListener('click', async () => { const res = await window.bam.recallDelete(); toast(res.ok ? 'Snapshots deleted' : 'Delete failed', res.ok ? (res.detail || '') : (res.error || 'Unknown error')); runRecall(); });
  const dis = document.getElementById('btn-recall-disable');
  if (dis) dis.addEventListener('click', async () => { const res = await window.bam.recallDisable(); toast(res.ok ? 'Recall switched off' : 'Could not switch off', res.ok ? (res.detail || '') : (res.error || 'Unknown error')); runRecall(); });
  const ctdBtn = document.getElementById('btn-click-to-do');
  if (ctdBtn) ctdBtn.addEventListener('click', async () => {
    const resEl = document.getElementById('click-to-do-result');
    if (resEl) resEl.textContent = 'Checking…';
    const res = await window.bam.recallClickToDo();
    if (resEl) resEl.textContent = res.available === false ? (res.reason || 'Could not be read.') : (res.detail || res.status || 'Unknown');
  });
}

async function loadRecall() {
  const el = $('#recall-results');
  if (el && !el.dataset.loaded) { el.innerHTML = '<p class="hint">Press “Audit Recall &amp; AI features” to check this PC.</p>'; el.dataset.loaded = '1'; }
}

async function loadHardware() {
  // Auto-runs the Hardware trust check when the Security page opens.
  // HOTFIX 1.2.5: this was CALLED by loadPage (security branch) but
  // never defined anywhere, so opening Security threw
  // "loadHardware is not defined" on every visit (and the global
  // unhandledrejection handler toasted it). It runs the same check
  // the "Check my hardware trust" button runs; a failure shows
  // "unavailable" in place instead of throwing.
  const el = $('#hardware-results');
  if (!el) return;
  try { await runHardware(); }
  catch (e) { el.innerHTML = '<p class="hint">Hardware check unavailable.</p>'; }
}

async function runHardware() {
  const el = $('#hardware-results');
  el.innerHTML = '<p class="hint">Reading firmware and security state…</p>';
  const r = await window.bam.hardwareCheck();
  if (!r.available) { el.innerHTML = `<p class="hint">${esc(r.reason)}</p>`; return; }
  const statePill = (s) => s === 'good' ? '<span class="pill" style="background:rgba(54,231,161,.15); color:#36E7A1;">Good</span>' : s === 'warn' ? '<span class="pill" style="background:rgba(255,204,102,.15); color:#FFCC66;">Needs attention</span>' : s === 'bad' ? '<span class="pill" style="background:rgba(255,102,122,.15); color:#FF667A;">Off</span>' : '<span class="pill">Unknown</span>';
  el.innerHTML = `<p><b>${esc(r.summary)}</b></p>`
    + r.checks.map((c) => `<div style="padding:8px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><b>${esc(c.name)}</b> ${statePill(c.state)}<br><span class="hint">${esc(c.detail)}</span></div>`).join('')
    + `<p class="hint" style="margin-top:10px;">${esc(r.lapsNote)}</p><p class="hint">${esc(r.note)}</p>`
    // Ideas build (F2): firmware update check — asks Windows Update
    // whether the vendor has published one. Manual button only: the
    // search can take up to ~2 minutes and is never scheduled.
    + `<div style="margin-top:12px;"><button class="btn ghost small" id="btn-firmware">Check for firmware updates (Windows Update)</button> <span class="hint">Can take up to ~2 minutes. Changes nothing — it only asks.</span></div><div id="firmware-result" style="margin-top:8px;"></div>`;
  const fwBtn = $('#btn-firmware');
  if (fwBtn) fwBtn.addEventListener('click', async () => {
    const resEl = $('#firmware-result');
    if (resEl) resEl.innerHTML = '<p class="hint">Asking Windows Update… (up to ~2 minutes)</p>';
    const fw = await window.bam.hardwareFirmwareUpdate();
    if (!resEl) return;
    if (!fw.available) { resEl.innerHTML = `<p class="hint">${esc(fw.reason || 'Firmware check unavailable.')}</p>`; return; }
    resEl.innerHTML = `<p>${fw.status === 'update-available' ? '<b style="color:var(--amber);">A firmware update is available.</b>' : '<b style="color:var(--green);">✓ No firmware update listed.</b>'}</p><p class="hint">${esc(fw.detail || '')}</p>` + (fw.vendorSupportUrl ? `<p class="hint">Vendor support page: <span class="mono">${esc(fw.vendorSupportUrl)}</span></p>` : '');
  });
}

function renderLolbin(p) {
  let html = '';
  if (p.tripwire && p.tripwire.triggered) {
    html += `<p style="color:var(--red);"><b>🚨 SHADOW-COPY TRIPWIRE</b></p><ul style="margin:6px 0 0 18px; font-size:13px;">${p.tripwire.reasons.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`;
  }
  const ev = p.evidence || [];
  if (!ev.length) return html + '<p style="color:var(--green);">✓ No suspicious system-tool use seen in the last check.</p>';
  return html + ev.map((e) => `<div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><b style="color:${e.level === 'danger' ? 'var(--red)' : 'var(--amber)'};">${e.level === 'danger' ? '⚠️' : '⚠'} ${esc(e.binary)}</b> (pid ${e.pid}${e.parent ? ', launched by ' + esc(e.parent) : ''})<br><span class="hint">${esc(e.detail)}</span></div>`).join('')
    + '<p class="hint" style="margin-top:8px;">A LOLBin is a legitimate Windows tool — what makes it suspicious is the context. This is evidence, never a verdict.</p>';
}

async function loadPredictive() {
  const el = $('#predictive-results');
  el.innerHTML = '<p class="hint">Building your timeline from real measurements…</p>';
  const r = await window.bam.predictiveTimeline();
  if (!r.available) { el.innerHTML = `<p class="hint">${esc(r.reason || 'Timeline unavailable.')}</p>`; return; }
  let html = '';
  if (r.items.length) {
    html += r.items.map((it) => `<div style="padding:10px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <b>${esc(it.what)}</b><br>
      <span style="font-size:15px;">Earliest ${esc(it.earliest)} · <b>likely ${esc(it.likely)}</b> · latest ${esc(it.latest)}</span> <span class="hint">(${esc(it.confidence)})</span><br>
      <span class="hint">${it.evidence.map(esc).join(' · ')}</span><br>
      <span style="font-size:13px;">${esc(it.note)}</span><br>
      <span class="hint">Suggested: ${esc(it.action)} — ${esc(it.actionHint)}</span>
    </div>`).join('');
  } else {
    html += '<p class="hint">No dated forecasts yet — see below for what is missing.</p>';
  }
  if (r.pending.length) {
    html += '<h3 style="margin-top:12px;">Not forecastable yet</h3>' + r.pending.map((p) => `<div style="padding:6px 0;"><b>${esc(p.what)}</b><br><span class="hint">${esc(p.reason)}</span></div>`).join('');
  }
  html += `<p class="hint" style="margin-top:10px;">${esc(r.note)}</p>`;
  el.innerHTML = html;
}

async function loadGameLauncher() {
  const el = $('#gamelauncher-list');
  if (!el) return;
  el.innerHTML = '<p class="hint">Scanning Steam and Epic libraries…</p>';
  const res = await window.bam.gameLauncherList();
  if (!res.available) { el.innerHTML = `<p class="hint">${esc(res.reason || 'Library scan unavailable.')}</p>`; return; }
  if (!res.games.length) {
    el.innerHTML = '<p class="hint">No games found.' + (res.sources || []).map((s) => ` ${esc(s.source)}: ${esc(s.reason || s.count + ' game(s)')}.`).join('') + '</p>';
    return;
  }
  el.innerHTML = `<p class="hint">${res.games.length} game(s) · ${res.sources.map((s) => esc(s.source) + ' ' + s.count).join(' · ')}</p>`
    + res.games.slice(0, 60).map((g, i) => `<div class="row-flex" style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <span class="grow"><b>${esc(g.name)}</b> <span class="hint">· ${esc(g.source)}${g.sizeOnDisk ? ' · ' + fmtBytes(g.sizeOnDisk) : ''}${g.launches ? ' · launched ' + g.launches + '×' : ''}</span></span>
      <button class="btn ghost small" data-gamelaunch="${i}">Launch</button>
      <button class="btn small" data-gamelaunch-boost="${i}">Launch boosted</button>
    </div>`).join('');
  const launch = async (idx, boosted) => {
    const g = res.games[idx];
    const r = await window.bam.gameLauncherLaunch(g, boosted);
    toast(r.ok ? 'Launched ' + g.name : 'Could not launch', r.ok ? r.detail : r.error);
  };
  $$('#gamelauncher-list [data-gamelaunch]').forEach((b) => b.addEventListener('click', () => launch(Number(b.dataset.gamelaunch), false)));
  $$('#gamelauncher-list [data-gamelaunch-boost]').forEach((b) => b.addEventListener('click', () => launch(Number(b.dataset.gamelaunchBoost), true)));
}

async function loadParental() {
  const listEl = $('#parental-list');
  const filtEl = $('#parental-filters');
  if (!listEl) return;
  const res = await window.bam.parentalList();
  if (filtEl) {
    filtEl.innerHTML = '<h3>Web content filtering — the two real options</h3>' + (res.filterSteps || []).map((f) => `<div style="padding:6px 0;"><b>${esc(f.name)}</b><ol style="margin:6px 0 0 18px; font-size:13px;">${f.steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol></div>`).join('');
  }
  if (!res.children.length) { listEl.innerHTML = '<p class="hint">No child profiles yet. Add one above — screen-time limits and app blocking start working as soon as the toggle is on.</p>'; return; }
  listEl.innerHTML = res.children.map((c) => `<div style="padding:10px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
    <b>${esc(c.name)}</b> <span class="hint">· ${esc(c.ageBand)} · ${c.dailyMinutes} min/day · ${esc(c.allowedStart)}–${esc(c.allowedEnd)} · ${c.enabled ? 'enabled' : 'disabled'}</span><br>
    <span class="hint">Today: ${c.usage.minutes} min used${c.dailyMinutes ? ' of ' + c.dailyMinutes : ''} · watched: ${esc((c.watchedApps || []).join(', ') || 'none')} · blocked: ${esc((c.blockedApps || []).join(', ') || 'none')} · auto-close ${c.autoClose ? 'on' : 'off'}</span><br>
    <span class="row-flex" style="margin-top:6px;">
      <button class="btn ghost small" data-par-autoclose="${esc(c.id)}">${c.autoClose ? 'Auto-close: on' : 'Auto-close: off'}</button>
      <button class="btn ghost small" data-par-toggle="${esc(c.id)}">${c.enabled ? 'Disable' : 'Enable'}</button>
      <button class="btn danger small" data-par-remove="${esc(c.id)}">Remove</button>
    </span>
  </div>`).join('');
  $$('#parental-list [data-par-autoclose]').forEach((b) => b.addEventListener('click', async () => {
    const c = res.children.find((x) => x.id === b.dataset.parAutoclose);
    await window.bam.parentalUpdate(c.id, { autoClose: !c.autoClose });
    toast('Parental controls updated', c.name + ': auto-close ' + (!c.autoClose ? 'on — watched apps close when time is up.' : 'off — BamBoost warns but does not close.'));
    loadParental();
  }));
  $$('#parental-list [data-par-toggle]').forEach((b) => b.addEventListener('click', async () => {
    const c = res.children.find((x) => x.id === b.dataset.parToggle);
    await window.bam.parentalUpdate(c.id, { enabled: !c.enabled });
    loadParental();
  }));
  $$('#parental-list [data-par-remove]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm('Remove this child profile? Their limits and usage history are deleted.')) return;
    await window.bam.parentalRemove(b.dataset.parRemove);
    loadParental();
  }));
}

async function addParentalChild() {
  const name = $('#par-name').value.trim();
  if (!name) { toast('Name needed', 'Give the child a name first.'); return; }
  const apps = $('#par-apps').value.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  const c = await window.bam.parentalAdd({
    name,
    dailyMinutes: Number($('#par-minutes').value) || 120,
    allowedStart: $('#par-start').value || '07:00',
    allowedEnd: $('#par-end').value || '20:00',
    watchedApps: apps,
    blockedApps: [],
    autoClose: false,
  });
  toast('Child profile added', c.name + ' — ' + c.dailyMinutes + ' minutes a day, ' + c.allowedStart + '–' + c.allowedEnd + '. Turn on Parental controls in the Control Centre if it is off.');
  $('#par-name').value = ''; $('#par-apps').value = '';
  loadParental();
}

async function runRouterScan() {
  const el = $('#routerscan-results');
  el.innerHTML = '<p class="hint">Sweeping your network and probing the router… (this takes up to a minute)</p>';
  const r = await window.bam.routerScan();
  if (!r.available) { el.innerHTML = `<p class="hint">${esc(r.reason)}</p>`; return; }
  let html = `<p><b>Gateway:</b> ${esc(r.gateway || 'not found')}${r.vendor ? ' · ' + esc(r.vendor) : ''} · ${r.devices.length} device(s) on the network</p>`;
  if (r.findings && r.findings.length) {
    html += r.findings.map((f) => `<p style="color:${f.level === 'danger' ? 'var(--red)' : 'var(--amber)'};">${f.level === 'danger' ? '⛔' : '⚠️'} ${esc(f.text)}</p>`).join('');
  } else {
    html += '<p style="color:var(--green);">✓ Nothing alarming found on the router or the network.</p>';
  }
  html += (r.checks || []).map((c) => `<div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><b>${esc(c.name)}</b> — ${esc(c.result)}<br><span class="hint">${esc(c.detail)}</span></div>`).join('');
  if (r.cannotCheck && r.cannotCheck.length) {
    html += '<h3 style="margin-top:12px;">What BamBoost cannot check from this PC</h3><ul style="margin:6px 0 0 18px; font-size:13px;">' + r.cannotCheck.map((x) => `<li>${esc(x)}</li>`).join('') + '</ul>';
  }
  html += `<p class="hint" style="margin-top:10px;">${esc(r.note || '')}</p>`;
  el.innerHTML = html;
}

async function loadRepair() {
  const diagEl = $('#repair-diagnose');
  const fixesEl = $('#repair-fixes');
  const logEl = $('#repair-log');
  if (diagEl) diagEl.innerHTML = '<p class="hint">Reading device state… (this takes a few seconds)</p>';
  const r = await window.bam.repairDiagnose();
  if (!r.available) {
    if (diagEl) diagEl.innerHTML = `<p class="hint">${esc(r.reason)}</p>`;
    return;
  }
  let html = `<p><b>${esc(r.summary)}</b></p>`;
  if (r.bluetooth && r.bluetooth.note) html += `<p class="hint">Bluetooth: ${esc(r.bluetooth.note)}</p>`;
  if (!r.problems.length) {
    html += '<p style="color:var(--green);">✓ No problem devices found. If a device still does not work, try it in a different port or on another PC — if it fails everywhere, the device itself is the problem, not the driver.</p>';
  } else {
    html += r.problems.map((p, i) => `<div style="padding:10px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
      <b>${esc(p.name)}</b> <span class="hint">· ${esc(p.category)} · error ${p.errorCode}</span><br>
      <b>${esc(p.title)}</b><br>
      <span class="hint">${esc(p.detail)}</span><br>
      <span class="hint">Driver: ${esc(p.driverVersion || 'unknown')}${p.driverDate ? ' · ' + esc(p.driverDate) : ''}${p.driverProvider ? ' · ' + esc(p.driverProvider) : ''}</span><br>
      <span style="font-size:13px;">${esc(p.likelyCause)}</span><br>
      <button class="btn ghost small" style="margin-top:6px;" data-repair-guide="${i}">Guide me through the fix</button>
      <div id="repair-guide-${i}" style="margin-top:8px;"></div>
    </div>`).join('');
  }
  if (diagEl) diagEl.innerHTML = html;
  // Repair Centre (feature build 2026-12-02): per-class verdicts.
  try {
    const centre = await window.bam.repairCentre();
    if (centre && centre.available && centre.classes && diagEl) {
      diagEl.innerHTML += `<h3 style="margin:14px 0 6px;">By device class</h3>` + Object.entries(centre.classes).map(([name, c]) => `
        <div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><b>${esc(name)}</b> — ${esc(c.verdict)}<br><span class="hint">${(c.notes || []).map(esc).join(' ')}</span></div>`).join('');
    }
  } catch (e) { /* centre classes are best-effort */ }
  // Fixes per problem.
  if (fixesEl) {
    let fhtml = '';
    for (let i = 0; i < r.problems.length; i++) {
      const fixes = await window.bam.repairFixesFor(r.problems[i]);
      if (!fixes.length) continue;
      fhtml += `<div style="padding:8px 0;"><b>${esc(r.problems[i].name)}</b>` + fixes.map((f) => `<div class="row-flex" style="margin-top:6px;"><span class="grow" style="font-size:13px;">${esc(f.label)}<br><span class="hint">${esc(f.note)}</span></span><button class="btn small" data-repair-fix="${i}" data-fix-kind="${esc(f.kind)}">Run fix</button> <button class="btn ghost small" data-repair-queue="${i}" data-fix-kind="${esc(f.kind)}">Queue in background</button></div>`).join('') + '</div>';
      // Store the fix objects for the click handler.
      fixesEl.dataset['fixes' + i] = JSON.stringify(fixes);
    }
    fixesEl.innerHTML = fhtml || '<p class="hint">No fixes offered for the devices found — see the diagnosis above for what to try by hand.</p>';
    $$('#repair-fixes [data-repair-fix]').forEach((b) => b.addEventListener('click', async () => {
      const idx = Number(b.dataset.repairFix);
      const fixes = JSON.parse(fixesEl.dataset['fixes' + idx] || '[]');
      const fix = fixes.find((f) => f.kind === b.dataset.fixKind);
      if (!fix) return;
      fix.deviceId = r.problems[idx].deviceId;
      fix.deviceName = r.problems[idx].name;
      b.disabled = true;
      b.textContent = 'Running… (drivers are snapshotted first)';
      try {
        const res = await window.bam.repairRunFix(fix);
        if (res.cancelled) { toast('Fix cancelled', 'Nothing was changed.'); return; }
        toast(res.ok ? 'Fix ran' : 'Fix failed', res.ok ? (res.detail || '') + (res.needsRestart ? ' It may need a restart — restart when you are ready.' : '') : (res.error || 'Unknown error'));
      } catch (e) {
        toast('Fix failed', e && e.message ? e.message : String(e));
      } finally {
        b.disabled = false;
        b.textContent = 'Run fix';
      }
      loadRepair();
    }));
    $$('#repair-fixes [data-repair-queue]').forEach((b) => b.addEventListener('click', async () => {
      const idx = Number(b.dataset.repairQueue);
      const fixes = JSON.parse(fixesEl.dataset['fixes' + idx] || '[]');
      const fix = fixes.find((f) => f.kind === b.dataset.fixKind);
      if (!fix) return;
      fix.deviceId = r.problems[idx].deviceId;
      fix.deviceName = r.problems[idx].name;
      b.disabled = true;
      try {
        const res = await window.bam.repairQueueAdd(fix, { holdForRestart: fix.needsRestart === true });
        if (res.cancelled) { toast('Not queued', 'Nothing was changed.'); return; }
        toast(res.ok ? 'Fix queued' : 'Could not queue fix', res.ok ? `"${fix.label || fix.kind}" will run in the background when the PC is idle.` : (res.error || 'Unknown error'));
      } catch (e) {
        toast('Could not queue fix', e && e.message ? e.message : String(e));
      } finally {
        b.disabled = false;
      }
      loadRepair();
    }));
    $$('#repair-diagnose [data-repair-guide]').forEach((b) => b.addEventListener('click', async () => {
      const idx = Number(b.dataset.repairGuide);
      const problem = r.problems[idx];
      const box = $('#repair-guide-' + idx);
      if (box) box.innerHTML = '<p class="hint">Building your step-by-step guide…</p>';
      const g = await window.bam.repairGuide(problem);
      if (!box) return;
      box.innerHTML = `<b>${esc(g.title || 'Fix guide')}</b>` + (g.steps || []).map((s) => `
        <div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
          <b>${s.n}. ${esc(s.title)}</b><br><span class="hint">${esc(s.detail || '')}</span>
          ${s.action && s.action.type === 'fix' ? `<br><button class="btn small" style="margin-top:6px;" data-guide-fix="${idx}" data-fix-kind="${esc(s.action.fix.kind)}">Run this step</button>` : ''}
        </div>`).join('');
      $$('#repair-guide-' + idx + ' [data-guide-fix]').forEach((rb) => rb.addEventListener('click', async () => {
        const gg = await window.bam.repairGuide(problem);
        const step = (gg.steps || []).find((x) => x.action && x.action.type === 'fix' && x.action.fix.kind === rb.dataset.fixKind);
        if (!step) return;
        const fix = step.action.fix;
        fix.deviceId = problem.deviceId;
        fix.deviceName = problem.name;
        rb.disabled = true;
        try {
          const res = await window.bam.repairRunFix(fix);
          if (res.cancelled) { toast('Fix cancelled', 'Nothing was changed.'); return; }
          toast(res.ok ? 'Fix ran' : 'Fix failed', res.ok ? (res.detail || '') + (res.needsRestart ? ' It may need a restart — restart when you are ready.' : '') : (res.error || 'Unknown error'));
        } catch (e) {
          toast('Fix failed', e && e.message ? e.message : String(e));
        } finally {
          rb.disabled = false;
        }
        loadRepair();
      }));
    }));
  }
  if (logEl) {
    const log = await window.bam.repairLog();
    logEl.innerHTML = log.length
      ? log.slice(0, 20).map((e) => `<div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);"><span class="hint">${fmtTime(e.at)}</span> <b>${esc(e.kind)}</b> — ${esc(e.device || '')}<br><span class="hint">${esc(e.detail || '')}${e.needsRestart ? ' · Needs a restart.' : ''}${e.snapshot ? ' · Snapshot: ' + esc(e.snapshot) : ''}</span></div>`).join('')
      : '<p class="hint">No fixes run yet.</p>';
  }
  const qEl = $('#repair-queue');
  if (qEl) {
    const q = await window.bam.repairQueue();
    if (!q.enabled) {
      qEl.innerHTML = '<p class="hint">Background repair queue is off in Control Centre — every fix waits for you to watch it.</p>';
    } else if (!q.queue.length) {
      qEl.innerHTML = '<p class="hint">Queue is empty.</p>';
    } else {
      // Ideas build (F4): lightweight per-kind undo is offered only
      // when the fix has a real inverse (e.g. enable-device → disable
      // it again); the check is pure and runs once per render.
      const light = {};
      for (const e of q.queue) {
        if (e.status === 'applied' || e.status === 'waiting-for-restart') {
          try { const inv = await window.bam.repairQueueInverseUndo(e.id); light[e.id] = (inv && inv.undoable) ? inv : null; } catch (err) { light[e.id] = null; }
        }
      }
      qEl.innerHTML = q.queue.map((e) => `
        <div style="padding:6px 0; border-bottom:1px solid rgba(232,241,255,0.05);">
          <b>${esc(e.label || e.kind)}</b> <span class="hint">· ${esc(e.deviceName || '')} · ${esc(e.status)}${e.heldForRestart ? ' · waiting for your say-so (needs a restart)' : ''}${e.needsRestart ? ' · needs a restart' : ''}</span><br>
          ${e.recheck ? `<span class="hint">Re-checked ${fmtTime(e.recheck.at)}: ${e.recheck.cleared === true ? 'still clear ✓' : e.recheck.cleared === false ? 'still broken — ' + esc(e.recheck.detail || '') : 'could not re-check' + (e.recheck.error ? ' — ' + esc(e.recheck.error) : '')}.</span><br>` : ''}
          <span style="margin-top:4px; display:inline-block;">
            ${e.heldForRestart ? `<button class="btn small" data-q-release="${esc(e.id)}">Run it now</button> ` : ''}
            ${e.status === 'queued' ? `<button class="btn ghost small" data-q-cancel="${esc(e.id)}">Cancel</button> ` : ''}
            ${(e.status === 'applied' || e.status === 'waiting-for-restart') ? `<button class="btn ghost small" data-q-undo="${esc(e.id)}">Undo</button> ` : ''}
            ${light[e.id] ? `<button class="btn ghost small" data-q-undo-light="${esc(e.id)}" title="${esc(light[e.id].detail || 'Undo by reversing the fix directly, without a full snapshot restore.')}">Undo (light)</button> ` : ''}
            ${['failed', 'undone', 'cancelled'].includes(e.status) ? `<button class="btn ghost small" data-q-remove="${esc(e.id)}">Remove</button>` : ''}
          </span>
        </div>`).join('')
        + `<div style="margin-top:10px;"><button class="btn small" id="btn-q-run">Apply queued fixes now</button> <button class="btn ghost small" id="btn-q-recheck">Re-check applied fixes</button></div>`;
      const recheckBtn = $('#btn-q-recheck');
      if (recheckBtn) recheckBtn.addEventListener('click', async () => {
        const res = await window.bam.repairQueueRecheck();
        toast(res.ok === false ? 'Re-check did not run' : 'Re-check done', res.ok === false ? (res.error || '') : `${res.checked || 0} fix(es) re-diagnosed, ${res.cleared || 0} still clear.`);
        loadRepair();
      });
      const runBtn = $('#btn-q-run');
      if (runBtn) runBtn.addEventListener('click', async () => {
        try {
          const res = await window.bam.repairQueueRun();
          toast(res.ok === false ? 'Queue did not run' : 'Queued fixes attempted', res.ok === false ? (res.error || '') : `${res.applied || 0} applied, ${res.failed || 0} failed, ${res.waitingForRestart || 0} waiting for a restart.`);
        } catch (e) {
          toast('Queue did not run', e && e.message ? e.message : String(e));
        }
        loadRepair();
      });
      $$('#repair-queue [data-q-release]').forEach((b) => b.addEventListener('click', async () => { await window.bam.repairQueueRelease(b.dataset.qRelease); loadRepair(); }));
      $$('#repair-queue [data-q-cancel]').forEach((b) => b.addEventListener('click', async () => { await window.bam.repairQueueCancel(b.dataset.qCancel); loadRepair(); }));
      $$('#repair-queue [data-q-undo]').forEach((b) => b.addEventListener('click', async () => {
        const res = await window.bam.repairQueueUndo(b.dataset.qUndo);
        toast(res.ok ? 'Fix undone' : 'Could not undo', res.ok ? '' : (res.error || 'Unknown error'));
        loadRepair();
      }));
      $$('#repair-queue [data-q-undo-light]').forEach((b) => b.addEventListener('click', async () => {
        const res = await window.bam.repairQueueUndoLight(b.dataset.qUndoLight);
        if (res.cancelled) return;
        toast(res.ok ? 'Fix undone (light)' : 'Could not undo', res.ok ? 'The fix was reversed directly, without a full snapshot restore.' : (res.error || 'Unknown error'));
        loadRepair();
      }));
      $$('#repair-queue [data-q-remove]').forEach((b) => b.addEventListener('click', async () => { await window.bam.repairQueueRemove(b.dataset.qRemove); loadRepair(); }));
    }
  }
}

async function loadUpdaterStatus() {
  const el = $('#updater-status');
  const autoEl = $('#set-updater-auto');
  const wEl = $('#set-widget');
  if (!el) return;
  const st = await window.bam.updaterStatus();
  if (autoEl) autoEl.checked = !!st.auto;
  if (wEl) { try { const s = await window.bam.ccState(); const row = (s.catalogue || []).find((r) => r.id === 'desktopWidget'); if (row) wEl.checked = !!row.value; } catch (e) {} }
  let html = `<p>Current version: <b>${esc(st.version)}</b></p>`;
  html += '<p class="hint">Updates come from GitHub Releases. One click downloads the new version, installs it, and restarts BamBoost on it — nothing ever installs without you pressing Update.</p>';
  if (st.status === 'available' && st.latestVersion) {
    html += `<p><b>Version ${esc(st.latestVersion)} is available</b> (you have ${esc(st.version)}).</p>`;
    if (st.releaseNotes) html += `<p class="hint">${esc(st.releaseNotes)}</p>`;
    html += `<div class="row-flex" style="margin-top:8px;"><button class="btn" id="btn-updater-update">Update to ${esc(st.latestVersion)}</button></div>
    <div id="updater-update-result" style="margin-top:8px;"></div>`;
  } else if (st.status === 'up-to-date') {
    html += `<p style="color:var(--green);">✓ You're on the latest version${st.latestVersion ? ' (' + esc(st.latestVersion) + ')' : ''}.</p>`;
  } else if (st.status === 'downloading' && st.progress) {
    html += `<p class="hint">Downloading update…</p><div class="meter"><div id="updater-progress-bar" style="width:${st.progress.percent || 0}%"></div></div><p class="hint" id="updater-progress-label">${st.progress.percent || 0}% downloaded</p>`;
  } else if (st.status === 'installing') {
    html += '<p class="hint">Installing — BamBoost will restart on the new version.</p>';
  } else if (st.status === 'install-ready') {
    html += `<p style="color:var(--green);">✓ Update ${esc(st.latestVersion || '')} downloaded — ready to install.</p>`;
  } else if (st.error) {
    html += `<p class="hint">${esc(st.error)}</p>`;
  }
  el.innerHTML = html;
  const updateBtn = document.getElementById('btn-updater-update');
  if (updateBtn) updateBtn.addEventListener('click', runUpdaterUpdate);
}

function loadWidgetStatus() {
  const el = $('#widget-status');
  if (el) el.innerHTML = '<p class="hint">Widget setting saved. Close the widget from the widget itself to switch it off.</p>';
}

async function runUpdaterCheck() {
  const el = $('#updater-status');
  const btn = document.getElementById('btn-updater-check');
  if (btn) btn.disabled = true;
  let r = null;
  await safeLoad(el, 'Checking GitHub Releases…', async () => { r = await window.bam.updaterCheck(); });
  if (btn) btn.disabled = false;
  if (!r) return;
  if (r.status === 'available') { loadUpdaterStatus(); return; }
  if (r.status === 'up-to-date') {
    el.innerHTML = `<p style="color:var(--green);">✓ You're on the latest version (${esc(r.latestVersion || r.version)}).</p>`;
    return;
  }
  el.innerHTML = `<p class="hint">${esc(r.error || 'Couldn’t reach the update feed — check again later.')}</p>`;
}

async function runUpdaterUpdate() {
  const resEl = $('#updater-update-result');
  const btn = document.getElementById('btn-updater-update');
  if (btn) btn.disabled = true;
  if (resEl) resEl.innerHTML = '<p class="hint">Downloading…</p><div class="meter"><div id="updater-progress-bar" style="width:0%"></div></div><p class="hint" id="updater-progress-label">0%</p>';
  try {
    const r = await window.bam.updaterUpdate();
    if (!r.ok) {
      if (resEl) resEl.innerHTML = `<p style="color:var(--red);">${esc(r.error)}</p>`;
      loadUpdaterStatus();
      return;
    }
    if (r.testMode) {
      if (resEl) resEl.innerHTML = `<p style="color:var(--green);">✓ ${esc(r.detail)}</p>`;
      return;
    }
    if (resEl) resEl.innerHTML = `<p style="color:var(--green);">✓ ${esc(r.detail)}</p><p class="hint">BamBoost will close and restart on the new version.</p>`;
  } catch (e) {
    if (resEl) resEl.innerHTML = `<p style="color:var(--red);">${esc(e && e.message ? e.message : String(e))}</p>`;
    loadUpdaterStatus();
  } finally {
    if (btn) btn.disabled = false;
  }
}
