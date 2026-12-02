'use strict';
/**
 * modelintake.js — Model Intake Scanner (AI Threat Shield #1).
 *
 * Scans every AI model file BEFORE it is loaded, and answers "is this
 * model safe to load?" with a likelihood + the signs behind it — never
 * a fake/real binary (the RealCheck rule).
 *
 * Checks, in order:
 *  1. FORMAT — safetensors = tensors only by construction (Trail of
 *     Bits audit, 2023), so a valid safetensors file cannot run code on
 *     load. .gguf / .onnx are weights-only formats too. Pickle-based
 *     formats (.ckpt / .pt / .bin / .pkl) get a full opcode scan.
 *  2. PICKLE OPCODE SCAN — the Picklescan idea, in pure Node: walk the
 *     pickle bytecode, track GLOBAL / STACK_GLOBAL references, and flag
 *     REDUCE / NEWOBJ calls that resolve to dangerous callables
 *     (os.system, subprocess, eval, exec, network code...). A pickle
 *     that only loads tensors passes; one that runs code fails, and the
 *     user sees exactly which opcode and which call.
 *     .pt files from torch.save are ZIP archives — the pickle member
 *     (archive/data.pkl or data.pkl) is inflated and scanned. If the
 *     archive cannot be unpacked, the verdict is "unknown", never safe.
 *     Raw .ckpt/.bin files can be gigabytes, so they are scanned in two
 *     passes: a strict opcode parse of the first 32 MB, plus a streaming
 *     raw-text scan of the whole file (a pickle stores GLOBAL names as
 *     readable text, so a dangerous call is visible at any offset).
 *  3. HASH — SHA-256 against the bundled known-bad model list, plus an
 *     optional cloud lookup through the same feed mechanism BamShield
 *     Engine uses (cloudrep) when a provider is configured.
 *  4. PROVENANCE / TYPOSQUAT — the file name against well-known model
 *     names (one letter off = a flag), lookalike characters, temp or
 *     random-hex download paths.
 *  5. LOADER — a config.json next to the model with
 *     trust_remote_code=true is a loud warning (CVE-2026-4372 family:
 *     config injection can run code even with trust_remote_code=false
 *     on a vulnerable Transformers version).
 *
 * Honest limits, stated in the UI:
 *  - The bundled known-bad model list starts EMPTY (dated 2026-11-24).
 *    No real backdoored-model hashes were available to bundle, and
 *    BamBoost will not invent any. The pickle scan is the main
 *    protection until a feed is configured; the list grows from the
 *    configured feed, and the UI shows its size and date.
 *  - "Unknown" means unknown, not safe. A clean pickle scan means
 *    "this file does not run code on load as far as the scanner can
 *    tell" — it cannot prove the weights themselves are unpoisoned.
 *  - Only the hash list can catch a poisoned weights file; the format
 *    scan cannot.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');

const BUNDLED_DATE = '2026-11-24';
/** Bundled known-bad model SHA-256s. Starts empty — see the header. */
const KNOWN_BAD_MODELS = [];
/** Well-known model names, for the typosquat check (lowercase, no ext). */
const KNOWN_MODEL_NAMES = [
  'realisticvision', 'realistic vision', 'dreamshaper', 'juggernaut',
  'stable-diffusion-xl-base-1.0', 'stable-diffusion-v1-5', 'sdxl',
  'deliberate', 'rev-animated', 'anything-v5', 'counterfeit-v30',
  'majicmix', 'epiCRealism', 'absoluteReality', 'cyberrealistic',
  'flux.1-dev', 'flux.1-schnell', 'sd3-medium', 'pony-diffusion-v6',
  'animagine-xl', 'aam-xl', 'openjourney', 'lyriel', 'ghostmix',
  'qwen2.5', 'llama-3.1-8b', 'mistral-7b', 'phi-3-mini',
];
/** Callables that must never be reachable from a pickle on load. */
const DANGEROUS_CALLABLES = new Set([
  'os.system', 'os.popen', 'os.execv', 'os.execl', 'os.execve', 'os.execvp',
  'os.spawnl', 'os.spawnlp', 'os.spawnv', 'os.spawnve', 'os.startfile',
  'posix.system', 'posix.popen', 'nt.system',
  'subprocess.Popen', 'subprocess.call', 'subprocess.run', 'subprocess.check_output',
  'builtins.eval', 'builtins.exec', 'builtins.compile', 'builtins.__import__',
  'builtins.open', 'builtins.input',
  'socket.socket', 'socket.create_connection', 'socket.getaddrinfo',
  'urllib.request.urlopen', 'urllib.request.urlretrieve', 'urllib.urlopen',
  'requests.get', 'requests.post', 'http.client.HTTPConnection',
  'os.remove', 'os.unlink', 'os.rmdir', 'os.rename', 'os.chmod',
  'shutil.rmtree', 'shutil.copy', 'shutil.move',
  'pathlib.Path.write_text', 'pathlib.Path.write_bytes',
  'pickle.loads', 'pickle.load', 'marshal.loads', 'marshal.load',
  'code.InteractiveConsole', 'code.InteractiveInterpreter',
  'pty.spawn', 'pty.fork', 'commands.getoutput',
  'multiprocessing.Process', 'threading.Thread',
  'ctypes.CDLL', 'ctypes.cdll', 'ctypes.windll',
  'torch.load', 'numpy.load',
]);

function levenshtein(a, b) {
  const m = a.length, n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  let prev = new Array(n + 1);
  let cur = new Array(n + 1);
  for (let j = 0; j <= n; j++) prev[j] = j;
  for (let i = 1; i <= m; i++) {
    cur[0] = i;
    for (let j = 1; j <= n; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    const tmp = prev; prev = cur; cur = tmp;
  }
  return prev[n];
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath, { highWaterMark: 4 * 1024 * 1024 });
    stream.on('data', (d) => hash.update(d));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

/* ------------------------------------------------------------------ */
/* Pickle bytecode scan                                                */
/* ------------------------------------------------------------------ */

/**
 * Scan a raw pickle stream (Buffer). Returns { dangerous, suspicious, notes, reduceCount }.
 * Tracks GLOBAL/STACK_GLOBAL references on a small symbolic stack and flags
 * REDUCE / NEWOBJ / NEWOBJ_EX calls that resolve to a dangerous callable.
 * Unknown callables are not flagged — only known dangerous ones, so a
 * normal tensor pickle passes clean.
 *
 * Opcode table follows CPython pickle protocols 0–5. Opcodes with no
 * payload need no handling; an unknown opcode stops the strict parse
 * and the raw text scan below takes over (labelled as such).
 */
function scanPickleBytes(buf) {
  const dangerous = [];
  const suspicious = [];
  const notes = [];
  const stack = [];
  let i = 0;
  const n = buf.length;
  let reduceCount = 0;

  function readLine() {
    const start = i;
    while (i < n && buf[i] !== 0x0a) i++;
    const s = buf.toString('latin1', start, i);
    if (i < n) i++; // skip \n
    return s;
  }

  function popToMark() {
    while (stack.length && stack[stack.length - 1] !== 'MARK') stack.pop();
    if (stack.length) stack.pop(); // the MARK itself
  }

  function finish(fellBack) {
    // Raw scan: pickle stores GLOBAL names as readable text
    // ("os\nsystem\n"), so dangerous callables are visible even when
    // the strict parser stopped early. Labelled as a fallback.
    const text = buf.toString('latin1');
    for (const d of DANGEROUS_CALLABLES) {
      const parts = d.split('.');
      // M36: the needle must be the FULL dotted module path plus the
      // name — a pickle stores "urllib.request\nurlopen\n", so the old
      // needle ("urllib\nurlopen\n", first part only) never occurred in
      // a real file and three-part calls were missed entirely.
      const modPath = parts.slice(0, -1).join('.');
      const name = parts[parts.length - 1];
      if (name && text.includes(modPath + '\n' + name + '\n')) {
        if (!dangerous.some((x) => x.callable === d)) {
          dangerous.push({ opcode: 'RAW', callable: d, at: -1, note: 'Found by raw text scan' + (fellBack ? ' after the strict parser stopped.' : '.') });
        }
      }
    }
    if (reduceCount > 200) suspicious.push({ opcode: 'REDUCE', note: reduceCount + ' REDUCE calls — an unusually code-heavy pickle.' });
    return { dangerous, suspicious, notes, reduceCount };
  }

  while (i < n) {
    const op = buf[i];
    i++;
    switch (op) {
      case 0x63: { // 'c' GLOBAL — module\nname\n
        const mod = readLine();
        const name = readLine();
        const sym = mod + '.' + name;
        stack.push(sym);
        if (DANGEROUS_CALLABLES.has(sym)) {
          dangerous.push({ opcode: 'GLOBAL', callable: sym, at: i });
        } else if (mod === 'os' || mod === 'subprocess' || mod === 'builtins' || mod === 'posix' || mod === 'socket') {
          suspicious.push({ opcode: 'GLOBAL', callable: sym, at: i, note: 'References ' + mod + ' — a module that can run code or reach the network.' });
        }
        break;
      }
      case 0x93: { // STACK_GLOBAL — pops name, module
        const name = stack.pop();
        const mod = stack.pop();
        const sym = (typeof mod === 'string' && typeof name === 'string') ? mod + '.' + name : null;
        stack.push(sym || '?');
        if (sym && DANGEROUS_CALLABLES.has(sym)) {
          dangerous.push({ opcode: 'STACK_GLOBAL', callable: sym, at: i });
        }
        break;
      }
      case 0x52: { // 'R' REDUCE — pops args, callable; calls it
        reduceCount++;
        stack.pop(); // args
        const callable = stack.pop();
        stack.push('?');
        if (typeof callable === 'string' && DANGEROUS_CALLABLES.has(callable)) {
          dangerous.push({ opcode: 'REDUCE', callable, at: i });
        }
        break;
      }
      case 0x81: { // NEWOBJ — pops args, then class
        stack.pop(); // args
        const cls = stack.pop();
        stack.push('?');
        if (typeof cls === 'string' && DANGEROUS_CALLABLES.has(cls)) {
          dangerous.push({ opcode: 'NEWOBJ', callable: cls, at: i });
        }
        break;
      }
      case 0x92: { // NEWOBJ_EX — pops kwargs, args, class
        stack.pop(); stack.pop();
        const cls = stack.pop();
        stack.push('?');
        if (typeof cls === 'string' && DANGEROUS_CALLABLES.has(cls)) {
          dangerous.push({ opcode: 'NEWOBJ_EX', callable: cls, at: i });
        }
        break;
      }
      case 0x62: stack.pop(); stack.pop(); stack.push('?'); break; // 'b' BUILD
      case 0x6f: { // 'o' OBJ — pops args until MARK, then class
        popToMark();
        const cls = stack.pop();
        stack.push('?');
        if (typeof cls === 'string' && DANGEROUS_CALLABLES.has(cls)) {
          dangerous.push({ opcode: 'OBJ', callable: cls, at: i });
        }
        break;
      }
      case 0x69: { // 'i' INST — module\nname\n then MARK
        const mod = readLine();
        const name = readLine();
        const sym = mod + '.' + name;
        if (DANGEROUS_CALLABLES.has(sym)) dangerous.push({ opcode: 'INST', callable: sym, at: i });
        break;
      }
      case 0x50: { // 'P' PERSID — persistent id, the loader decides what it is
        readLine();
        stack.push('?');
        suspicious.push({ opcode: 'PERSID', at: i, note: 'Uses a persistent id — the loader decides what object that is.' });
        break;
      }
      case 0x28: stack.push('MARK'); break; // '(' MARK
      case 0x2e: return finish(false); // '.' STOP
      case 0x30: stack.pop(); break; // '0' POP
      case 0x31: popToMark(); break; // '1' POP_MARK
      case 0x32: stack.push(stack[stack.length - 1]); break; // '2' DUP
      case 0x80: i += 1; break; // PROTO + 1-byte version
      case 0x95: i += 8; break; // FRAME + 8-byte length (contents are more opcodes)
      case 0x8c: { // SHORT_BINUNICODE + 1-byte length
        const len = buf[i]; i += 1;
        stack.push(buf.toString('utf8', i, i + len)); i += len;
        break;
      }
      case 0x58: { // BINUNICODE + 4-byte length
        const len = buf.readUInt32LE(i); i += 4;
        stack.push(buf.toString('utf8', i, i + len)); i += len;
        break;
      }
      case 0x8d: { // BINUNICODE8 + 8-byte length
        const len = Number(buf.readBigUInt64LE(i)); i += 8;
        stack.push(buf.toString('utf8', i, i + Math.min(len, 4096))); i += len;
        break;
      }
      case 0x56: stack.push(readLine()); break; // 'V' UNICODE — line
      case 0x54: { // 'T' BINSTRING + 4-byte length
        const len = buf.readInt32LE(i); i += 4;
        const l = Math.max(0, len);
        stack.push(buf.toString('latin1', i, i + l)); i += l;
        break;
      }
      case 0x55: { // 'U' SHORT_BINSTRING + 1-byte length
        const len = buf[i]; i += 1;
        stack.push(buf.toString('latin1', i, i + len)); i += len;
        break;
      }
      case 0x42: { // 'B' BINBYTES + 4-byte length
        const len = buf.readUInt32LE(i); i += 4;
        i += len; stack.push('?');
        break;
      }
      case 0x43: { // 'C' SHORT_BINBYTES + 1-byte length
        const len = buf[i]; i += 1;
        i += len; stack.push('?');
        break;
      }
      case 0x8e: { // BINBYTES8 + 8-byte length
        const len = Number(buf.readBigUInt64LE(i)); i += 8;
        i += len; stack.push('?');
        break;
      }
      case 0x4a: i += 4; stack.push('?'); break; // BININT
      case 0x4b: i += 1; stack.push('?'); break; // BININT1
      case 0x4d: i += 2; stack.push('?'); break; // BININT2
      case 0x4e: stack.push(null); break; // NONE
      case 0x49: readLine(); stack.push('?'); break; // INT (line)
      case 0x4c: readLine(); stack.push('?'); break; // LONG (line)
      case 0x8a: { // LONG1 + 1-byte length
        const len = buf[i]; i += 1 + len; stack.push('?');
        break;
      }
      case 0x8b: { // LONG4 + 4-byte length
        const len = buf.readInt32LE(i); i += 4 + Math.max(0, len); stack.push('?');
        break;
      }
      case 0x47: i += 8; stack.push('?'); break; // BINFLOAT
      case 0x46: readLine(); stack.push('?'); break; // FLOAT (line)
      case 0x53: stack.push(readLine()); break; // 'S' STRING — line
      case 0x67: readLine(); stack.push('?'); break; // 'g' GET — line
      case 0x70: readLine(); stack.push('?'); break; // 'p' PUT — line
      case 0x71: i += 4; break; // 'q' BINPUT + 4-byte index
      case 0x68: i += 1; stack.push('?'); break; // 'h' BINGET + 1-byte index
      case 0x6a: i += 4; stack.push('?'); break; // 'j' LONG_BINGET + 4-byte index
      case 0x72: readLine(); break; // 'r' LONG_BINPUT — line
      case 0x7d: stack.push('?'); break; // '}' EMPTY_DICT
      case 0x5d: stack.push('?'); break; // ']' EMPTY_LIST
      case 0x29: stack.push('?'); break; // ')' EMPTY_TUPLE
      case 0x64: stack.push('?'); break; // 'd' DICT
      case 0x6c: stack.push('?'); break; // 'l' LIST
      case 0x65: popToMark(); stack.push('?'); break; // 'e' APPENDS
      case 0x61: stack.pop(); stack.pop(); stack.push('?'); break; // 'a' APPEND
      case 0x75: popToMark(); stack.push('?'); break; // 'u' SETITEMS
      case 0x73: stack.pop(); stack.pop(); stack.push('?'); break; // 's' SETITEM
      case 0x74: popToMark(); stack.push('?'); break; // 't' TUPLE
      case 0x85: stack.pop(); stack.push('?'); break; // TUPLE1
      case 0x86: stack.pop(); stack.pop(); stack.push('?'); break; // TUPLE2
      case 0x87: stack.pop(); stack.pop(); stack.pop(); stack.push('?'); break; // TUPLE3
      case 0x82: i += 1; stack.push('?'); break; // EXT1 + 1-byte index
      case 0x83: i += 2; stack.push('?'); break; // EXT2 + 2-byte index
      case 0x84: i += 4; stack.push('?'); break; // EXT4 + 4-byte index
      case 0x88: stack.push(true); break; // NEWTRUE
      case 0x89: stack.push(false); break; // NEWFALSE
      case 0x8f: stack.push('?'); break; // EMPTY_SET
      case 0x90: popToMark(); stack.push('?'); break; // ADDITEMS
      case 0x91: stack.pop(); stack.push('?'); break; // FROZENSET
      case 0x94: break; // MEMOIZE — no payload
      // M36: protocol-5 opcodes that used to hit the default branch and
      // stop the strict parse early, leaving only the fallback scan.
      case 0x96: { // BYTEARRAY8 + 8-byte length + that many bytes
        if (i + 8 > n) { notes.push('Truncated BYTEARRAY8 at byte ' + (i - 1) + ' — falling back to a raw text scan.'); return finish(true); }
        const len = Number(buf.readBigUInt64LE(i)); i += 8;
        i += len; stack.push('?');
        break;
      }
      case 0x97: stack.push('?'); break; // NEXT_BUFFER — no payload
      case 0x98: stack.pop(); stack.push('?'); break; // READONLY_BUFFER — no payload
      default: {
        // Unknown opcode — could be a newer protocol byte. Do not guess
        // the payload; stop the strict parse and fall back to a raw
        // text scan (labelled as such below).
        notes.push('Stopped strict parsing at byte ' + (i - 1) + ' (opcode 0x' + op.toString(16) + ') — falling back to a raw text scan.');
        return finish(true);
      }
    }
    if (i > n) break;
  }
  return finish(false);
}

/**
 * Streaming raw scan of a whole file (any size) for dangerous pickle
 * GLOBAL references, in 8 MB chunks with a 1 KB overlap so a pattern
 * split across a chunk boundary is still found. Used for raw .ckpt/.bin
 * files too big to load into memory. Returns dangerous callables found.
 */
function rawScanFile(filePath) {
  const CHUNK = 8 * 1024 * 1024;
  const OVERLAP = 1024;
  const fd = fs.openSync(filePath, 'r');
  const found = new Set();
  const patterns = [...DANGEROUS_CALLABLES].map((d) => {
    const parts = d.split('.');
    // M36: full dotted module path — see finish() above.
    return { callable: d, needle: parts.slice(0, -1).join('.') + '\n' + parts[parts.length - 1] + '\n' };
  });
  try {
    const size = fs.fstatSync(fd).size;
    let pos = 0;
    let carry = '';
    while (pos < size) {
      const len = Math.min(CHUNK, size - pos);
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, pos);
      const text = carry + buf.toString('latin1');
      for (const p of patterns) {
        if (text.includes(p.needle)) found.add(p.callable);
      }
      carry = text.slice(-OVERLAP);
      pos += len;
    }
  } finally {
    fs.closeSync(fd);
  }
  return [...found].map((callable) => ({ opcode: 'RAW', callable, at: -1, note: 'Found by streaming raw text scan of the whole file.' }));
}

/* ------------------------------------------------------------------ */
/* Format checks                                                       */
/* ------------------------------------------------------------------ */

/**
 * Read exactly `length` bytes from `fd` at `position` (loops on short
 * reads). Returns the bytes actually read — fewer only at EOF.
 */
function readFully(fd, length, position) {
  const buf = Buffer.alloc(length);
  let off = 0;
  while (off < length) {
    const n = fs.readSync(fd, buf, off, length - off, position + off);
    if (n === 0) break; // EOF
    off += n;
  }
  return buf.slice(0, off);
}

/** Read the first `n` bytes of a file (bounded — never the whole file). */
function readHead(filePath, n) {
  const fd = fs.openSync(filePath, 'r');
  try { return readFully(fd, n, 0); } finally { fs.closeSync(fd); }
}

/**
 * Read just the safetensors header: the 8-byte length prefix, then
 * exactly that many header bytes. Never reads the whole file — a
 * 6.5 GB model would OOM an 8 GB laptop. Headers over 100 MB are
 * refused the same way checkSafetensors refuses them.
 */
function readSafetensorsHead(filePath) {
  const fd = fs.openSync(filePath, 'r');
  try {
    const lenBuf = readFully(fd, 8, 0);
    if (lenBuf.length < 8) return lenBuf;
    const headerLen = Number(lenBuf.readBigUInt64LE(0));
    if (!(headerLen > 0) || headerLen > 100 * 1024 * 1024) return lenBuf;
    const buf = Buffer.alloc(8 + headerLen);
    lenBuf.copy(buf, 0, 0, 8);
    const rest = readFully(fd, headerLen, 8);
    rest.copy(buf, 8, 0, rest.length);
    return buf.slice(0, 8 + rest.length);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Minimal ZIP walk over a file descriptor: find a pickle member in a
 * torch.save archive WITHOUT reading the whole file. Only the pickle
 * member itself is ever read — capped at 64 MB compressed and
 * STRICT_MAX_BYTES inflated (a legit data.pkl is far smaller).
 * Returns the same shape as extractPickleFromZip:
 * { ok, pickle, member } or { ok: false, error }.
 */
function extractPickleFromZipFile(filePath, fileSize) {
  const fd = fs.openSync(filePath, 'r');
  try {
    let offset = 0;
    let entries = 0;
    let candidate = null;
    while (offset + 30 <= fileSize && entries < 10000) {
      entries++;
      const head = readFully(fd, 30, offset);
      if (head.length < 30 || head.readUInt32LE(0) !== 0x04034b50) break;
      const flags = head.readUInt16LE(6);
      const method = head.readUInt16LE(8);
      const compSize = head.readUInt32LE(18);
      const nameLen = head.readUInt16LE(26);
      const extraLen = head.readUInt16LE(28);
      const dataStart = offset + 30 + nameLen + extraLen;
      if (dataStart > fileSize) return { ok: false, error: 'Archive headers are inconsistent (a member starts past the end of the file).' };
      if (compSize === 0 && (flags & 0x08)) {
        return { ok: false, error: 'Archive uses data descriptors; BamBoost cannot unpack it reliably.' };
      }
      const name = readFully(fd, nameLen, offset + 30).toString('utf8');
      if (name.endsWith('.pkl') || name.endsWith('.pickle')) {
        candidate = { name, method, compSize, dataStart };
        break;
      }
      offset = dataStart + compSize;
      if (offset > fileSize) break;
    }
    if (!candidate) return { ok: false, error: 'No pickle member found inside the archive.' };
    if (candidate.compSize > 64 * 1024 * 1024) {
      return { ok: false, error: 'Pickle member is larger than the 64 MB compressed cap — BamBoost cannot scan it without loading it into memory.' };
    }
    const comp = readFully(fd, candidate.compSize, candidate.dataStart);
    if (comp.length < candidate.compSize) return { ok: false, error: 'Archive is truncated — the pickle member is cut short.' };
    try {
      if (candidate.method === 0) return { ok: true, pickle: comp, member: candidate.name };
      if (candidate.method === 8) {
        let pickle;
        try {
          pickle = zlib.inflateRawSync(comp, { maxOutputLength: STRICT_MAX_BYTES });
        } catch (e) {
          if (/maxOutputLength|output length|too large/i.test(e.message || '')) {
            return { ok: false, error: 'Pickle member inflates to more than the 32 MB scan cap — BamBoost cannot scan it fully in memory.' };
          }
          throw e;
        }
        return { ok: true, pickle, member: candidate.name };
      }
      return { ok: false, error: 'Archive member uses compression method ' + candidate.method + ', which BamBoost cannot inflate.' };
    } catch (e) {
      return { ok: false, error: 'Could not inflate the pickle member: ' + e.message };
    }
  } finally {
    fs.closeSync(fd);
  }
}

/** Minimal ZIP walk: find a pickle member in a torch.save archive. */
function extractPickleFromZip(buf) {
  // Walk local file headers (PK\x03\x04).
  let offset = 0;
  const candidates = [];
  while (offset + 30 <= buf.length) {
    if (buf.readUInt32LE(offset) !== 0x04034b50) break;
    const flags = buf.readUInt16LE(offset + 6);
    const method = buf.readUInt16LE(offset + 8);
    const compSize = buf.readUInt32LE(offset + 18);
    const nameLen = buf.readUInt16LE(offset + 26);
    const extraLen = buf.readUInt16LE(offset + 28);
    const name = buf.toString('utf8', offset + 30, offset + 30 + nameLen);
    const dataStart = offset + 30 + nameLen + extraLen;
    if (name.endsWith('.pkl') || name.endsWith('.pickle')) {
      candidates.push({ name, method, compSize, dataStart });
    }
    if (compSize === 0 && (flags & 0x08)) {
      // Data descriptor present and size unknown — cannot walk reliably.
      return { ok: false, error: 'Archive uses data descriptors; BamBoost cannot unpack it reliably.' };
    }
    offset = dataStart + compSize;
  }
  if (!candidates.length) return { ok: false, error: 'No pickle member found inside the archive.' };
  const c = candidates[0];
  const comp = buf.slice(c.dataStart, c.dataStart + c.compSize);
  try {
    if (c.method === 0) return { ok: true, pickle: comp, member: c.name };
    if (c.method === 8) return { ok: true, pickle: zlib.inflateRawSync(comp), member: c.name };
    return { ok: false, error: 'Archive member uses compression method ' + c.method + ', which BamBoost cannot inflate.' };
  } catch (e) {
    return { ok: false, error: 'Could not inflate the pickle member: ' + e.message };
  }
}

function checkSafetensors(buf) {
  if (buf.length < 8) return { format: 'safetensors', ok: false, reason: 'File is too small to be a safetensors file.' };
  const headerLen = Number(buf.readBigUInt64LE(0));
  if (headerLen <= 0 || headerLen > 100 * 1024 * 1024 || 8 + headerLen > buf.length) {
    return { format: 'safetensors', ok: false, reason: 'The safetensors header length is invalid — this file does not look like a real safetensors file.' };
  }
  try {
    const header = JSON.parse(buf.toString('utf8', 8, 8 + headerLen));
    const tensors = Object.keys(header).filter((k) => k !== '__metadata__');
    return { format: 'safetensors', ok: true, reason: 'Valid safetensors header — ' + tensors.length + ' tensor(s), tensors only, no code on load (Trail of Bits audit, 2023).', tensors: tensors.length };
  } catch (e) {
    return { format: 'safetensors', ok: false, reason: 'The safetensors header does not parse as JSON — this file claims to be safetensors but is not.' };
  }
}

/* ------------------------------------------------------------------ */
/* Provenance / typosquat                                             */
/* ------------------------------------------------------------------ */

function provenanceSigns(filePath) {
  const signs = [];
  const base = path.basename(filePath).replace(/\.[^.]+$/, '').toLowerCase();
  const clean = base.replace(/[-_.]/g, '').replace(/v\d+.*$/, '').replace(/\d+$/, '');
  let best = null, bestDist = 99;
  for (const known of KNOWN_MODEL_NAMES) {
    const k = known.toLowerCase().replace(/[-_.]/g, '').replace(/v\d+.*$/, '');
    const d = levenshtein(clean, k);
    if (d < bestDist) { bestDist = d; best = known; }
  }
  if (best && bestDist > 0 && bestDist <= 2) {
    signs.push('The name "' + base + '" is ' + bestDist + ' letter' + (bestDist === 1 ? '' : 's') + ' off the well-known model "' + best + '" — a classic typosquat pattern.');
  }
  const swapped = base.replace(/0/g, 'o').replace(/1/g, 'l');
  if (swapped !== base && KNOWN_MODEL_NAMES.some((k) => k.toLowerCase().replace(/[-_.]/g, '') === swapped.replace(/[-_.]/g, ''))) {
    signs.push('The name uses 0/1 in place of o/l — a lookalike-character trick.');
  }
  const lower = filePath.toLowerCase();
  if (lower.includes('\\temp\\') || lower.includes('/tmp/') || lower.includes('appdata\\local\\temp')) {
    signs.push('The file sits in a temp folder — models downloaded to temp are often renamed or repacked copies.');
  }
  if (/[0-9a-f]{16,}/.test(base)) {
    signs.push('The file name is a long random-looking hex string — no publisher name to check.');
  }
  return signs;
}

/* ------------------------------------------------------------------ */
/* Loader check — trust_remote_code                                    */
/* ------------------------------------------------------------------ */

function loaderCheck(filePath) {
  const signs = [];
  const dir = path.dirname(filePath);
  const configPath = path.join(dir, 'config.json');
  try {
    if (fs.existsSync(configPath)) {
      const cfg = JSON.parse(fs.readFileSync(configPath, 'utf8'));
      if (cfg && cfg.trust_remote_code === true) {
        signs.push('A config.json next to this model sets trust_remote_code=true — loading it runs remote code from the model repo. (CVE-2026-4372 family: config injection can run code even with trust_remote_code=false on a vulnerable Transformers version.)');
      }
      if (cfg && cfg.auto_map) {
        signs.push('A config.json next to this model sets auto_map — the loader will import code named in the config.');
      }
    }
  } catch (e) { /* config unreadable — not a sign by itself */ }
  return signs;
}

/* ------------------------------------------------------------------ */
/* Main entry                                                          */
/* ------------------------------------------------------------------ */

const MODEL_EXTS = new Set(['.safetensors', '.ckpt', '.pt', '.bin', '.gguf', '.onnx', '.pkl']);
const PICKLE_EXTS = new Set(['.ckpt', '.pt', '.bin', '.pkl']);
const STRICT_MAX_BYTES = 32 * 1024 * 1024; // strict parse cap for raw pickles

async function scanModel(filePath, opts) {
  const options = opts || {};
  const ext = path.extname(filePath).toLowerCase();
  const signs = [];
  let format = ext.replace('.', '') || 'unknown';
  let pickleResult = null;
  let formatOk = true;
  let formatNote = '';

  if (!fs.existsSync(filePath)) return { ok: false, error: 'File does not exist.' };
  const stat = fs.statSync(filePath);
  const hash = await sha256File(filePath);

  // 1. Hash vs bundled known-bad list (+ optional cloud lookup).
  let hashVerdict = 'unknown';
  let hashDetail = 'Hash is not in the bundled known-bad model list (' + KNOWN_BAD_MODELS.length + ' entries, bundled ' + BUNDLED_DATE + ').';
  if (KNOWN_BAD_MODELS.includes(hash)) {
    hashVerdict = 'malicious';
    hashDetail = 'SHA-256 matches a known-bad model in the bundled list. Do not load this file.';
  } else if (options.cloudrep && typeof options.cloudrep.checkHash === 'function' && options.cloudCfg) {
    try {
      const cr = await options.cloudrep.checkHash(hash, options.cloudCfg);
      if (cr && cr.verdict === 'malicious') {
        hashVerdict = 'malicious';
        hashDetail = 'Cloud reputation (' + (cr.source || 'feed') + ') flags this hash: ' + (cr.detail || 'known-bad') + '.';
      } else if (cr && cr.verdict === 'clean') {
        hashDetail = 'Cloud reputation (' + (cr.source || 'feed') + ') has seen this hash and no engine flagged it.';
      } else {
        hashDetail += ' Cloud reputation has no verdict for this hash.';
      }
    } catch (e) { hashDetail += ' Cloud lookup failed.'; }
  }

  // 2. Format check.
  if (ext === '.safetensors') {
    const buf = readSafetensorsHead(filePath);
    const r = checkSafetensors(buf);
    format = 'safetensors';
    formatOk = r.ok;
    formatNote = r.reason;
    if (!r.ok) signs.push(r.reason);
  } else if (ext === '.gguf') {
    const head = readHead(filePath, 4);
    format = 'gguf';
    if (head.toString('latin1') === 'GGUF') {
      formatNote = 'Valid GGUF header — a weights-only format, no code runs on load.';
    } else {
      formatOk = false;
      formatNote = 'The file claims to be GGUF but the header does not start with "GGUF".';
      signs.push(formatNote);
    }
  } else if (ext === '.onnx') {
    format = 'onnx';
    formatNote = 'ONNX is a protobuf weights format — no pickle code runs on load. Only the hash list can catch a poisoned weights file.';
  } else if (PICKLE_EXTS.has(ext)) {
    format = 'pickle';
    let pickleBuf = null;
    let zipMember = null;
    const head = Buffer.alloc(4);
    const fd = fs.openSync(filePath, 'r');
    fs.readSync(fd, head, 0, 4, 0);
    fs.closeSync(fd);
    if (head.readUInt32LE(0) === 0x04034b50) {
      // ZIP archive (torch.save). Walk the local headers on disk and
      // inflate only the pickle member — never the whole file.
      const extracted = extractPickleFromZipFile(filePath, stat.size);
      if (!extracted.ok) {
        return {
          ok: true, file: filePath, name: path.basename(filePath), size: stat.size, sha256: hash,
          format: 'pickle (zip archive)', formatOk: false,
          verdict: 'unknown', level: 'unknown',
          signs: ['Could not unpack the archive to scan it: ' + extracted.error + ' — unknown means unknown, not safe.'],
          hashVerdict, hashDetail,
          note: 'BamBoost could not verify what this file runs on load. Do not load it until it can be scanned on a machine with the model tools installed.',
        };
      }
      pickleBuf = extracted.pickle;
      zipMember = extracted.member;
      formatNote = 'ZIP archive (torch.save) — scanned the pickle member "' + zipMember + '".';
    } else {
      // Raw pickle: strict-parse the first 32 MB, then stream-scan the
      // whole file for dangerous GLOBAL references (any offset).
      const toRead = Math.min(stat.size, STRICT_MAX_BYTES);
      const buf = Buffer.alloc(toRead);
      const fd2 = fs.openSync(filePath, 'r');
      fs.readSync(fd2, buf, 0, toRead, 0);
      fs.closeSync(fd2);
      pickleBuf = buf;
      formatNote = 'Raw pickle file' + (stat.size > STRICT_MAX_BYTES ? ' — strict parse of the first 32 MB plus a streaming scan of the whole file.' : '.');
    }
    pickleResult = scanPickleBytes(pickleBuf);
    if (!zipMember && stat.size > STRICT_MAX_BYTES) {
      // Streaming whole-file raw scan for the part the strict parse
      // never saw.
      const rawHits = rawScanFile(filePath);
      for (const h of rawHits) {
        if (!pickleResult.dangerous.some((x) => x.callable === h.callable)) pickleResult.dangerous.push(h);
      }
    }
    for (const d of pickleResult.dangerous) {
      signs.push('Pickle runs code on load: ' + d.opcode + ' calls ' + d.callable + (d.note ? ' — ' + d.note : '') + '.');
    }
    for (const s of pickleResult.suspicious) {
      signs.push('Pickle looks unusual: ' + (s.note || (s.opcode + ' ' + (s.callable || ''))));
    }
    for (const nt of pickleResult.notes) signs.push(nt);
    if (!pickleResult.dangerous.length && !pickleResult.suspicious.length) {
      formatNote += ' The pickle scan found no code-execution calls — it only loads tensors as far as the scanner can tell.';
    }
  } else {
    formatNote = 'Unknown model format — BamBoost does not know how this file loads.';
    signs.push(formatNote);
  }

  // 3. Provenance / typosquat.
  signs.push(...provenanceSigns(filePath));

  // 4. Loader check.
  signs.push(...loaderCheck(filePath));

  // Verdict — likelihood + signs, never a fake/real binary.
  let level = 'clear';
  let verdict = 'Nothing suspicious found';
  if (hashVerdict === 'malicious' || (pickleResult && pickleResult.dangerous.length)) {
    level = 'dangerous';
    verdict = 'Looks dangerous — do not load';
  } else if (signs.length || !formatOk) {
    level = 'suspicious';
    verdict = 'Looks suspicious — check before loading';
  }
  if (level === 'clear' && !formatOk) { level = 'suspicious'; verdict = 'Looks suspicious — check before loading'; }

  return {
    ok: true,
    file: filePath,
    name: path.basename(filePath),
    size: stat.size,
    sha256: hash,
    format,
    formatOk,
    formatNote,
    pickle: pickleResult ? { dangerous: pickleResult.dangerous.length, suspicious: pickleResult.suspicious.length, reduceCalls: pickleResult.reduceCount } : null,
    hashVerdict,
    hashDetail,
    signs,
    verdict,
    level,
    note: 'A clean scan means "this file does not run code on load as far as the scanner can tell". It cannot prove the weights themselves are unpoisoned — only the hash list can catch that, and the bundled list is empty until a feed is configured.',
  };
}

/** Scan a list of model records (from models.js) and attach verdicts. */
async function scanModels(models, opts) {
  const out = [];
  for (const m of models || []) {
    try { out.push(await scanModel(m.path, opts)); }
    catch (e) { out.push({ ok: false, file: m.path, name: m.name, error: e.message }); }
  }
  return out;
}

module.exports = {
  scanModel, scanModels, scanPickleBytes, rawScanFile, checkSafetensors, extractPickleFromZip, extractPickleFromZipFile,
  provenanceSigns, loaderCheck, levenshtein,
  MODEL_EXTS, PICKLE_EXTS, KNOWN_BAD_MODELS, BUNDLED_DATE, KNOWN_MODEL_NAMES,
};
