'use strict';
/**
 * smarthibernation.js — Smart Hibernation (Control Centre:
 * smartHibernation).
 *
 * Learns when you stop for the night and hibernates to save battery.
 *
 * Honest version:
 *   - LEARNING: every minute the app is running, it notes when the PC
 *     first sits idle 30+ minutes with the idle starting in the night
 *     window (18:00–05:59). One entry per night, kept in
 *     store.data.idleNightHours as { date, idleStartHour } — the slot
 *     the store already reserved for this. The usual hour is the
 *     circular mean from hibernate.learnNightHour (needs >= 3 nights;
 *     spread-out hours mean "no usual hour"). Until then the feature
 *     says "still learning" and does NOTHING — it never invents a
 *     bedtime.
 *   - FIRING: all of these must agree — learned hour + now within an
 *     hour before to two hours after it + idle 45+ minutes + on
 *     battery + no game in the foreground + no fullscreen app + no
 *     render/encode/stream process running + hibernation actually
 *     available (powercfg) with enough free disk. Anything that
 *     disagrees is reported as the reason it did not fire.
 *   - SAFETY: hibernation writes RAM to disk and restores it, so
 *     unsaved work is NOT lost by hibernating (unlike a shutdown) —
 *     but a game, a render, or a recording must never be interrupted,
 *     so those block it outright. It fires at most once per night.
 *
 * F3 follow-ups (2026-12-02):
 *   - WAKE PAIRING (idea 3): `getWakeArmedDevices()` reads
 *     `powercfg /devicequery wake_armed` through the shared shell and
 *     `wakePairingSummary()` pairs that list with the learned stop
 *     time. Read-only — it only reports which devices can wake the
 *     PC; it never arms or disarms anything.
 *   - NIGHT-STOP REUSE (idea 6): `afterNightStop()`, `isQuietHours()`
 *     and `heavyWorkRunAt()` let other features reuse the learned
 *     stop time — heavy scans/updates run just after the stop, and
 *     non-urgent notifications are suppressed after it. Until >= 3
 *     nights are learned every helper reports "not learned yet" and
 *     the caller must behave exactly as before (no behaviour change
 *     while still learning).
 *   - OBS REFINEMENT (idea 7): Smart Hibernation used to block on
 *     OBS merely running. `getObsRecordingState()` asks OBS itself,
 *     over its websocket API, whether it is actually recording — an
 *     idle OBS no longer blocks hibernation. When the websocket is
 *     not enabled or cannot be reached, the result says so honestly
 *     and the caller falls back to the presence block (never pretends
 *     to know the recording state). Nothing in OBS is ever enabled
 *     or changed — GetRecordStatus / GetStreamStatus are reads only.
 *     The trigger stays a DIRECT trigger (no dialog) — that is
 *     Brody's pending call, not this module's.
 *
 * This module is settings-free and takes explicit args: the toggle
 * check (settings.smartHibernation === false) lives at the scheduled
 * hook in main.js. It never shells out itself — hibernation itself is
 * hibernate.hibernateNow() (`shutdown /h`, a real Windows call), and
 * the idle/battery/game facts are passed in by the caller.
 */

const net = require('net');
const crypto = require('crypto');
const { learnNightHour } = require('./hibernate');

const NIGHT_IDLE_MS = 30 * 60 * 1000; // idle this long = "stopped for the night"
const HIBERNATE_IDLE_MS = 45 * 60 * 1000; // idle this long before hibernating
const NIGHT_START_HOUR = 18; // a night stop starts 18:00–05:59
const NIGHT_END_HOUR = 6;
const HISTORY_MAX = 14; // keep the last two weeks of nights
// Heavy work (scans/updates) runs this long after the learned stop.
const HEAVY_WORK_DELAY_MIN = 30;
// OBS websocket defaults (Tools → obs-websocket Settings in OBS).
const OBS_HOST = '127.0.0.1';
const OBS_PORT = 4455;
const OBS_TIMEOUT_MS = 3000;
const OBS_EXE = 'obs64.exe';

/** Processes that mean real work is in progress — never hibernate under them. */
const RENDER_EXES = [
  'ffmpeg.exe', // encoding / transcoding
  'blender.exe', // 3D render
  'handbrake.exe', 'handbrakecli.exe', // video encode
  'resolve.exe', // DaVinci Resolve render
  'afterfx.exe', // After Effects render
  'adobe premiere pro.exe', // Premiere render/export
  'obs64.exe', // OBS Studio — may be recording or streaming
  'vegas pro.exe', // Vegas render
];

function fmtDate(d) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

/**
 * Which night does an idle-start belong to? Idle starting after
 * midnight (00:00–05:59) is still "last night", so it is filed under
 * the previous calendar date — otherwise one night would record twice.
 */
function nightDateFor(idleStart) {
  const d = new Date(idleStart);
  if (d.getHours() < NIGHT_END_HOUR) d.setDate(d.getDate() - 1);
  return fmtDate(d);
}

/**
 * Record one night stop. Call with the current idleMs every minute;
 * it only records once per night, only when the idle began in the
 * night window, and only once the idle has lasted 30 minutes.
 * Returns { recorded, entry? , reason? }.
 */
function recordNightStop(store, idleMs, now) {
  const at = now instanceof Date ? now : new Date(now);
  if (typeof idleMs !== 'number' || idleMs < NIGHT_IDLE_MS) {
    return { recorded: false, reason: `Idle ${Math.round((idleMs || 0) / 1000)}s — a night stop needs 30 minutes idle.` };
  }
  const idleStart = new Date(at.getTime() - idleMs);
  const hour = idleStart.getHours();
  if (!(hour >= NIGHT_START_HOUR || hour < NIGHT_END_HOUR)) {
    return { recorded: false, reason: `Idle began at ${String(hour).padStart(2, '0')}:00 — outside the night window (18:00–06:00).` };
  }
  const history = store.data.idleNightHours || [];
  const date = nightDateFor(idleStart);
  if (history.some((h) => h.date === date)) {
    return { recorded: false, reason: `Already recorded a stop for the night of ${date}.` };
  }
  const entry = { date, idleStartHour: hour };
  history.push(entry);
  history.sort((a, b) => (a.date < b.date ? -1 : 1));
  store.data.idleNightHours = history.slice(-HISTORY_MAX);
  store.save();
  return { recorded: true, entry };
}

/** Learning state: how many nights, the usual hour (null = not learned yet). */
function status(store) {
  const history = store.data.idleNightHours || [];
  const nightHour = learnNightHour(history);
  return {
    state: nightHour == null ? 'learning' : 'learned',
    samples: history.length,
    samplesNeeded: 3,
    nightHour,
    history: history.slice(),
    lastFired: store.data.lastSmartHibernate || null,
  };
}

// --- Wake-for-updates pairing (F3 idea 3) ---------------------------
// `powercfg /devicequery wake_armed` lists the devices that can wake
// the PC from sleep/hibernation — the "wake for updates" side of
// Smart Hibernation. Read-only: this only reports the list, it never
// arms or disarms a device.

/** Parse raw `powercfg /devicequery wake_armed` output: one device per line. */
function parseWakeArmed(out) {
  return (out || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
}

/**
 * Read the wake-armed device list.
 *   runPs: powershell.runPs (injected, so tests can pass a stub).
 * Returns { available, devices: [name, ...], reason? } — an empty list
 * is a real answer (nothing can wake the PC), not a failure; only a
 * missing powercfg answer is available:false.
 */
async function getWakeArmedDevices(runPs) {
  if (typeof runPs !== 'function') {
    return { available: false, devices: [], reason: 'No PowerShell helper was provided to read wake-armed devices.' };
  }
  const out = await runPs('powercfg /devicequery wake_armed', { timeoutMs: 10000 });
  if (out == null) {
    return { available: false, devices: [], reason: 'Could not read wake-armed devices — powercfg gave no answer.' };
  }
  return { available: true, devices: parseWakeArmed(out) };
}

/**
 * Pair the wake-armed list with the Smart Hibernation status (pure).
 * wake: the result of getWakeArmedDevices().
 * Returns { text, nightHour, state, devices } — one honest line the
 * Power page can show next to the hibernation status. It never claims
 * an update WILL wake the PC — only that these devices CAN wake it.
 */
function wakePairingSummary(store, wake) {
  const st = status(store);
  const devices = (wake && wake.devices) || [];
  if (!wake || wake.available !== true) {
    return {
      text: `Smart Hibernation is ${st.state === 'learned' ? `learned — your usual stop is about ${st.nightHour}:00` : `still learning your nightly stop time (${st.samples} of ${st.samplesNeeded} nights recorded)`}. Which devices can wake the PC could not be read${wake && wake.reason ? ` — ${wake.reason}` : '.'}`,
      nightHour: st.nightHour, state: st.state, devices,
    };
  }
  const stopBit = st.state === 'learned'
    ? `your usual stop is about ${st.nightHour}:00`
    : `still learning your nightly stop time (${st.samples} of ${st.samplesNeeded} nights recorded)`;
  const wakeBit = devices.length === 0
    ? 'no device can wake this PC, so nothing will wake it for updates once it hibernates'
    : `${devices.length} device${devices.length === 1 ? '' : 's'} can wake this PC: ${devices.join(', ')}`;
  return {
    text: `Smart Hibernation: ${stopBit}. ${wakeBit}.`,
    nightHour: st.nightHour, state: st.state, devices,
  };
}

/** Names of render/encode/stream processes currently running, if any. */
function checkRenders(processList) {
  const found = [];
  for (const p of processList || []) {
    const name = (p.name || '').toLowerCase();
    if (RENDER_EXES.includes(name)) found.push(p.name);
  }
  return [...new Set(found)];
}

function firedToday(store, now) {
  const last = store.data.lastSmartHibernate;
  if (!last || !last.at) return false;
  const at = now instanceof Date ? now : new Date(now);
  return fmtDate(new Date(last.at)) === fmtDate(at);
}

function markFired(store, nightHour, now) {
  const at = now instanceof Date ? now : new Date(now);
  store.data.lastSmartHibernate = { at: at.toISOString(), nightHour };
  store.save();
}

// --- Night-stop reuse (F3 idea 6) ------------------------------------
// Other features reuse the learned stop time: heavy scans/updates run
// just after it (the user is away), and non-urgent notifications are
// suppressed after it. Until >= 3 nights are learned every helper
// here reports "not learned yet" and the caller MUST behave exactly
// as before — no behaviour change while still learning.
// The quiet window runs from the learned stop until 06:00 the next
// morning. `afterNightStop` and `isQuietHours` cover the same window
// by design — the first is the schedule-facing name, the second the
// notification-facing name.

/**
 * Tonight's learned stop as a Date, or null while still learning.
 * When the stop is still ahead this evening the Date is in the future
 * (for scheduling); after midnight it is last night's stop.
 */
function nightStopAt(store, now) {
  const st = status(store);
  if (st.nightHour == null) return null;
  const at = now instanceof Date ? now : new Date(now);
  const stop = new Date(at);
  stop.setHours(st.nightHour, 0, 0, 0);
  // After midnight, an evening-hour stop (18:00–23:00) "today" is
  // still in the future — it was last night's stop, so step back a
  // day. A morning-hour stop (00:00–05:59) "today" is genuinely
  // upcoming, so it is left alone.
  if (stop > at && at.getHours() < NIGHT_END_HOUR && st.nightHour >= NIGHT_START_HOUR) {
    stop.setDate(stop.getDate() - 1);
  }
  return stop;
}

/** When the quiet window ends for a given stop: 06:00 the morning after it. */
function quietWindowEnd(stop) {
  const end = new Date(stop);
  if (stop.getHours() >= NIGHT_START_HOUR) end.setDate(end.getDate() + 1);
  end.setHours(NIGHT_END_HOUR, 0, 0, 0);
  return end;
}

/**
 * Is `now` at/after tonight's learned stop (and before 06:00)?
 * Returns { after, nightHour, stopAt, reason }.
 */
function afterNightStop(store, now) {
  const st = status(store);
  if (st.nightHour == null) {
    return { after: false, nightHour: null, stopAt: null, reason: `Still learning your nightly stop time (${st.samples} of ${st.samplesNeeded} nights recorded) — behaving as before.` };
  }
  const at = now instanceof Date ? now : new Date(now);
  const stop = nightStopAt(store, at);
  const after = at >= stop && at < quietWindowEnd(stop);
  return {
    after,
    nightHour: st.nightHour,
    stopAt: stop.toISOString(),
    reason: after
      ? `Past tonight's usual stop (about ${st.nightHour}:00).`
      : `Before tonight's usual stop (about ${st.nightHour}:00).`,
  };
}

/**
 * Should non-urgent notifications be suppressed right now?
 * Same window as afterNightStop — quiet from the stop until 06:00.
 * Returns { quiet, nightHour, stopAt, reason }.
 */
function isQuietHours(store, now) {
  const r = afterNightStop(store, now);
  return {
    quiet: r.after,
    nightHour: r.nightHour,
    stopAt: r.stopAt,
    reason: r.after
      ? `After your usual stop (about ${r.nightHour}:00) — non-urgent notifications are held until morning.`
      : r.reason,
  };
}

/** The quiet-hours window for notification gating, or null while learning. */
function quietHours(store) {
  const st = status(store);
  if (st.nightHour == null) return null;
  return { startHour: st.nightHour, endHour: NIGHT_END_HOUR };
}

/**
 * When should heavy work (a scan, an update check) run tonight?
 * delayMinutes after the learned stop (default 30). Returns
 * { runAt: ISO|null, nightHour, reason }. null means "keep the
 * existing schedule": still learning, or tonight's post-stop time
 * already passed (the user is still up — heavy work must not start
 * while the PC is in use).
 */
function heavyWorkRunAt(store, now, delayMinutes) {
  const st = status(store);
  if (st.nightHour == null) {
    return { runAt: null, nightHour: null, reason: `Still learning your nightly stop time (${st.samples} of ${st.samplesNeeded} nights recorded) — keeping the existing schedule.` };
  }
  const at = now instanceof Date ? now : new Date(now);
  const delay = typeof delayMinutes === 'number' ? delayMinutes : HEAVY_WORK_DELAY_MIN;
  const runAt = new Date(nightStopAt(store, at).getTime() + delay * 60 * 1000);
  if (runAt <= at) {
    const hh = String(runAt.getHours()).padStart(2, '0');
    const mm = String(runAt.getMinutes()).padStart(2, '0');
    return { runAt: null, nightHour: st.nightHour, reason: `Tonight's post-stop time (${hh}:${mm}) already passed — keeping the existing schedule.` };
  }
  return { runAt: runAt.toISOString(), nightHour: st.nightHour, reason: `Scheduled ${delay} minutes after your usual stop (about ${st.nightHour}:00).` };
}

/**
 * The fire decision. Pure: every fact is an explicit input, so the
 * reason it did NOT fire is always a real measured fact.
 *
 * input: {
 *   nightHour, now (Date), idleMs,
 *   battery: { hasBattery, isCharging, acConnected, unknown, percent },
 *   gameRunning (bool), fullscreen (bool), renderNames: [exe, ...],
 *   hibernate: { supported, reason, spaceOk },  // from hibernate.availability()
 *   alreadyFiredToday (bool),
 *   obsRecording (bool | null | undefined),
 *                              // F3 idea 7 — from getObsRecordingState(),
 *                              // only meaningful when obs64.exe is in
 *                              // renderNames. true = OBS is actually
 *                              // recording (blocks, with its own reason);
 *                              // false = OBS is open but idle (no block);
 *                              // null/undefined = not checked — the old
 *                              // presence block applies unchanged.
 * }
 * Returns { fire, blockedBy: [reasons] }.
 */
function evaluate(input) {
  const blockedBy = [];
  const now = input.now instanceof Date ? input.now : new Date(input.now);

  if (input.nightHour == null) {
    blockedBy.push('Still learning your nightly stop time — no usual hour yet.');
  } else {
    // Within 1 hour before to 2 hours after the learned hour (circular).
    const hour = now.getHours();
    const diff = ((hour - input.nightHour) % 24 + 24) % 24;
    const inWindow = diff <= 2 || diff === 23;
    if (!inWindow) {
      blockedBy.push(`It is ${String(hour).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')} — your usual stop time is about ${String(input.nightHour).padStart(2, '0')}:00.`);
    }
  }

  if (typeof input.idleMs !== 'number') {
    blockedBy.push('Idle time could not be read.');
  } else if (input.idleMs < HIBERNATE_IDLE_MS) {
    blockedBy.push(`Last input ${Math.round(input.idleMs / 60000)} minute(s) ago — need 45 minutes idle.`);
  }

  const batt = input.battery || {};
  if (batt.unknown) {
    blockedBy.push('Battery state could not be read — hibernation waits until it can be checked.');
  } else if (!batt.hasBattery) {
    blockedBy.push('This PC has no battery, so hibernating saves nothing.');
  } else if (batt.isCharging || batt.acConnected) {
    blockedBy.push('Plugged in — no battery to save.');
  }

  if (input.gameRunning) blockedBy.push('A game is running.');
  if (input.fullscreen) blockedBy.push('A fullscreen app is in the foreground.');
  // OBS refinement (F3 idea 7): OBS merely running no longer blocks
  // once its recording state is known — only an actual recording does.
  // When the state was not checked (obsRecording null/undefined) the
  // old presence block applies byte-for-byte, so existing callers see
  // no change in wording or behaviour.
  const renderNames = input.renderNames || [];
  const obsPresent = renderNames.some((n) => (n || '').toLowerCase() === OBS_EXE);
  let effectiveRenders = renderNames;
  if (input.obsRecording === true || input.obsRecording === false) {
    effectiveRenders = renderNames.filter((n) => (n || '').toLowerCase() !== OBS_EXE);
  }
  if (effectiveRenders.length) {
    blockedBy.push(`Work in progress: ${effectiveRenders.join(', ')} running — hibernation waited so it is not interrupted.`);
  }
  if (obsPresent && input.obsRecording === true) {
    blockedBy.push('OBS is recording — hibernation waited so the recording is not interrupted.');
  }

  const hib = input.hibernate || {};
  if (hib.supported === false) {
    blockedBy.push(hib.reason || 'Hibernation is not available on this PC.');
  }
  if (hib.spaceOk === false) {
    blockedBy.push(hib.reason || 'Not enough free disk space for hibernation.');
  }

  if (input.alreadyFiredToday) blockedBy.push('Already hibernated once tonight.');

  return { fire: blockedBy.length === 0, blockedBy };
}

// --- OBS recording check (F3 idea 7) ---------------------------------
// OBS Studio exposes its state over obs-websocket (Tools →
// obs-websocket Settings, default 127.0.0.1:4455). This asks it
// whether it is actually recording — GetRecordStatus / GetStreamStatus
// are reads only; nothing in OBS is ever enabled, configured or
// changed. Electron 33's Node 20 has no built-in WebSocket client in
// the main process and the app has no `ws` dependency, so the client
// below is a minimal handshake + framing implementation over the
// built-in `net` + `crypto` modules only.
// The session state machine (createObsSession) is transport-free so
// it can be driven by scripted messages in tests; getObsRecordingState
// wires it to a real socket. Any failure — refused connection,
// timeout, auth challenge with no password — returns
// { available:false, recording:null, reason } and the caller falls
// back to the presence block honestly.

/**
 * OBS websocket auth string (obs-websocket protocol):
 * secret = base64(sha256(password + salt));
 * auth = base64(sha256(secret + challenge)).
 */
function obsAuthString(password, salt, challenge) {
  const secret = crypto.createHash('sha256').update(String(password) + String(salt)).digest('base64');
  return crypto.createHash('sha256').update(secret + String(challenge)).digest('base64');
}

/** One masked client text frame (client frames must be masked). */
function encodeWsFrame(text) {
  const payload = Buffer.from(text, 'utf8');
  const mask = crypto.randomBytes(4);
  let header;
  if (payload.length < 126) {
    header = Buffer.from([0x81, 0x80 | payload.length]);
  } else if (payload.length < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81; header[1] = 0xFE;
    header.writeUInt16BE(payload.length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81; header[1] = 0xFF;
    header.writeBigUInt64BE(BigInt(payload.length), 2);
  }
  const masked = Buffer.alloc(payload.length);
  for (let i = 0; i < payload.length; i += 1) masked[i] = payload[i] ^ mask[i % 4];
  return Buffer.concat([header, mask, masked]);
}

/**
 * Parse complete WebSocket frames out of a buffer.
 * Returns { frames: [{ fin, opcode, payload }], rest } — an incomplete
 * frame stays in `rest` for the next chunk. Handles 16/64-bit lengths
 * and (unexpected from a server) masked frames.
 */
function parseWsFrames(buf) {
  const frames = [];
  let offset = 0;
  for (;;) {
    if (buf.length - offset < 2) break;
    const b0 = buf[offset];
    const b1 = buf[offset + 1];
    const fin = (b0 & 0x80) !== 0;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let pos = offset + 2;
    if (len === 126) {
      if (buf.length - pos < 2) break;
      len = buf.readUInt16BE(pos); pos += 2;
    } else if (len === 127) {
      if (buf.length - pos < 8) break;
      const big = buf.readBigUInt64BE(pos);
      if (big > BigInt(Number.MAX_SAFE_INTEGER)) break;
      len = Number(big); pos += 8;
    }
    let mask = null;
    if (masked) {
      if (buf.length - pos < 4) break;
      mask = buf.slice(pos, pos + 4); pos += 4;
    }
    if (buf.length - pos < len) break;
    let payload = buf.slice(pos, pos + len);
    if (mask) {
      const unmasked = Buffer.alloc(payload.length);
      for (let i = 0; i < payload.length; i += 1) unmasked[i] = payload[i] ^ mask[i % 4];
      payload = unmasked;
    }
    frames.push({ fin, opcode, payload });
    offset = pos + len;
  }
  return { frames, rest: buf.slice(offset) };
}

/**
 * The obs-websocket conversation, transport-free.
 * opts: { password?, send(text), onDone(result) }.
 * The server speaks first (Hello, op 0) -> Identify (op 1) ->
 * Identified (op 2) -> GetRecordStatus -> GetStreamStatus -> done.
 * onDone fires exactly once with { available, recording, streaming,
 * reason? }. Events (op 5) and anything unrecognised are ignored.
 */
function createObsSession(opts) {
  const password = opts && opts.password != null ? String(opts.password) : null;
  const send = opts.send;
  const onDone = opts.onDone;
  let done = false;
  let recording = null;
  function finish(result) {
    if (done) return;
    done = true;
    onDone(result);
  }
  function fail(reason) {
    finish({ available: false, recording: null, streaming: null, reason });
  }
  function handleMessage(text) {
    if (done) return;
    let msg;
    try {
      msg = JSON.parse(text);
    } catch (e) {
      fail('OBS websocket sent a reply BamBoost could not read.');
      return;
    }
    const d = msg.d || {};
    if (msg.op === 0) {
      // Hello — may carry an auth challenge.
      if (d.authentication && d.authentication.challenge) {
        if (!password) {
          fail('OBS websocket needs its password — set it in Settings, or turn the password off in OBS → Tools → obs-websocket Settings.');
          return;
        }
        const auth = obsAuthString(password, d.authentication.salt, d.authentication.challenge);
        send(JSON.stringify({ op: 1, d: { rpcVersion: 1, authentication: auth } }));
      } else {
        send(JSON.stringify({ op: 1, d: { rpcVersion: 1 } }));
      }
    } else if (msg.op === 2) {
      send(JSON.stringify({ op: 6, d: { requestType: 'GetRecordStatus', requestId: 'bamboost-record' } }));
    } else if (msg.op === 7) {
      if (d.requestId === 'bamboost-record') {
        if (!d.requestStatus || d.requestStatus.result !== true) {
          fail(`OBS answered but refused the recording-status request${d.requestStatus && d.requestStatus.comment ? `: ${d.requestStatus.comment}` : '.'}`);
          return;
        }
        recording = !!(d.responseData && d.responseData.outputActive);
        send(JSON.stringify({ op: 6, d: { requestType: 'GetStreamStatus', requestId: 'bamboost-stream' } }));
      } else if (d.requestId === 'bamboost-stream') {
        const streaming = d.requestStatus && d.requestStatus.result === true && d.responseData
          ? !!d.responseData.outputActive : null;
        finish({ available: true, recording, streaming });
      }
    }
    // op 5 (Event) and anything else: ignored — only the two answers matter.
  }
  return { handleMessage };
}

/**
 * Ask OBS itself whether it is recording, over its websocket.
 * opts: { host?, port?, password?, timeoutMs?, connectFn? }.
 *   password: the obs-websocket password, when the server has one —
 *     passed in by the caller (Settings); no password is stored here.
 *   connectFn(host, port): injectable socket factory (tests pass a
 *     fake); defaults to net.connect.
 * Returns { available, recording: bool|null, streaming: bool|null,
 * reason? }. available:false ALWAYS means "could not find out" —
 * never a claim about recording — and the caller must fall back to
 * the OBS-presence block.
 */
async function getObsRecordingState(opts) {
  const o = opts || {};
  const host = o.host || OBS_HOST;
  const port = o.port || OBS_PORT;
  const timeoutMs = o.timeoutMs || OBS_TIMEOUT_MS;
  const connectFn = o.connectFn || ((h, p) => net.connect({ host: h, port: p }));
  return new Promise((resolve) => {
    let settled = false;
    let socket = null;
    let timer = null;
    let httpDone = false;
    let buf = Buffer.alloc(0);
    let frag = null; // accumulating fragmented text message
    function finish(result) {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      try { if (socket) socket.destroy(); } catch (e) { /* already gone */ }
      resolve(result);
    }
    function fail(reason) { finish({ available: false, recording: null, streaming: null, reason }); }
    timer = setTimeout(() => fail(`OBS websocket did not answer within ${Math.round(timeoutMs / 1000)}s.`), timeoutMs);
    const session = createObsSession({
      password: o.password || null,
      send: (text) => { try { if (socket) socket.write(encodeWsFrame(text)); } catch (e) { /* socket gone */ } },
      onDone: (result) => finish(result),
    });
    function handleFrame(frame) {
      if (frame.opcode === 9) { // ping -> pong (masked empty pong)
        try { if (socket) socket.write(Buffer.from([0x8a, 0x80, 0, 0, 0, 0])); } catch (e) { /* gone */ }
        return;
      }
      if (frame.opcode === 8) { // close
        fail('OBS closed the websocket connection before answering.');
        return;
      }
      if (frame.opcode === 0 || frame.opcode === 1) { // continuation / text
        if (frame.opcode === 1 && !frame.fin) { frag = frame.payload; return; }
        if (frame.opcode === 0) {
          frag = frag ? Buffer.concat([frag, frame.payload]) : frame.payload;
          if (!frame.fin) return;
          const text = frag.toString('utf8');
          frag = null;
          session.handleMessage(text);
          return;
        }
        session.handleMessage(frame.payload.toString('utf8'));
      }
      // pong (10) and anything else: ignored.
    }
    try {
      socket = connectFn(host, port);
    } catch (e) {
      fail(`Could not reach the OBS websocket on ${host}:${port} — ${e.message}`);
      return;
    }
    socket.once('error', (err) => {
      if (err && err.code === 'ECONNREFUSED') {
        fail(`OBS websocket is not reachable on ${host}:${port} — it is off or OBS is not running it. Enable it in OBS → Tools → obs-websocket Settings.`);
      } else {
        fail(`Could not reach the OBS websocket on ${host}:${port} — ${err ? err.message : 'connection failed'}`);
      }
    });
    socket.once('connect', () => {
      const key = crypto.randomBytes(16).toString('base64');
      socket.write(
        `GET / HTTP/1.1\r\nHost: ${host}:${port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: obswebsocket.json\r\n\r\n`,
      );
    });
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!httpDone) {
        const idx = buf.indexOf('\r\n\r\n');
        if (idx === -1) return;
        const head = buf.slice(0, idx).toString('utf8');
        buf = buf.slice(idx + 4);
        if (!/^HTTP\/\d+(?:\.\d+)? 101/i.test(head)) {
          fail('OBS websocket did not accept the connection (no 101 upgrade answer).');
          return;
        }
        httpDone = true;
      }
      const parsed = parseWsFrames(buf);
      buf = parsed.rest;
      for (const frame of parsed.frames) {
        handleFrame(frame);
        if (settled) return;
      }
    });
    socket.once('close', () => {
      if (!settled) fail('The OBS websocket connection closed before answering.');
    });
  });
}

/**
 * The block decision for one OBS state (pure) — the text the
 * hibernation check logs, or null when OBS is no reason to wait.
 * obsPresent: obs64.exe is running. obsState: getObsRecordingState()
 * result, or null when it was not checked.
 */
function obsBlockReason(obsState, obsPresent) {
  if (!obsPresent) return null;
  if (!obsState) {
    return 'OBS is running — its recording state was not checked, so hibernation waited rather than risk interrupting a recording.';
  }
  if (obsState.available && obsState.recording === false) return null; // idle OBS — no block
  if (obsState.available && obsState.recording === true) {
    return 'OBS is recording — hibernation waited so the recording is not interrupted.';
  }
  return `OBS is running and its recording state could not be checked (${obsState.reason || 'websocket not reachable'}) — hibernation waited rather than risk interrupting a recording.`;
}

module.exports = {
  recordNightStop, status, checkRenders, evaluate, firedToday, markFired,
  nightDateFor, NIGHT_IDLE_MS, HIBERNATE_IDLE_MS, RENDER_EXES,
  parseWakeArmed, getWakeArmedDevices, wakePairingSummary,
  nightStopAt, quietWindowEnd, afterNightStop, isQuietHours, quietHours,
  heavyWorkRunAt, HEAVY_WORK_DELAY_MIN,
  obsAuthString, encodeWsFrame, parseWsFrames, createObsSession,
  getObsRecordingState, obsBlockReason, OBS_HOST, OBS_PORT, OBS_TIMEOUT_MS,
};
