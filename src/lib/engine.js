'use strict';
/**
 * engine.js — BamShield Engine: BamBoost's OWN antivirus engine.
 *
 * A real second-opinion scanner. It leans on Windows Defender as the
 * real-time primary engine where it works; BamShield Engine is the
 * on-demand scanner + behavioral second opinion. The Security page
 * shows both, with what each one does.
 *
 * Detection (all local, no uploads):
 *   1. Hash signatures — a bundled starter list of known-bad SHA-256
 *      hashes. The EICAR test file hash is computed from the literal
 *      test string at runtime (via reputation.js), so the engine can
 *      be verified honestly: scan a folder containing an EICAR file
 *      and it MUST flag it.
 *   2. Heuristics on PE files (parsed in pure Node, no dependencies):
 *      - Packing: section entropy > 7.2, or known packer section
 *        names (UPX0/UPX1, .aspack, .themida, .petite, .mpress).
 *      - Suspicious imports: process injection (VirtualAllocEx,
 *        WriteProcessMemory, CreateRemoteThread), downloading
 *        (URLDownloadToFile), keylogging (GetAsyncKeyState),
 *        hooking (SetWindowsHookEx).
 *      - Entry point in a non-code section.
 *      - Overall file entropy > 7.5 (packed/encrypted payload).
 *   3. Context checks: double-extension tricks (invoice.pdf.exe),
 *      unsigned executables in sensitive locations (Temp, AppData,
 *      Downloads, ProgramData).
 *
 * Every finding shows the evidence: which check fired and why.
 * Nothing is quarantined automatically — the user confirms, the file
 * moves to the vault (never deleted), restore is one click.
 *
 * Honest limits, stated in the UI: a local engine cannot match
 * enterprise AV signature coverage. Its value is second-opinion
 * scanning, behavioral detection and zero bloat — not a claim to
 * catch everything.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { runPs } = require('./powershell');
const reputation = require('./reputation');

const BUNDLED_DATE = '2026-11-24';

// --- Bundled signature database (starter list) -----------------------
function bundledSignatures() {
  return [
    {
      sha256: crypto.createHash('sha256').update(reputation.EICAR_STRING, 'ascii').digest('hex'),
      name: 'EICAR test file',
      reason: 'The industry-standard harmless test file. If the engine flags this, detection is working.',
    },
  ];
}

// --- Entropy ----------------------------------------------------------
function shannonEntropy(buf) {
  if (!buf.length) return 0;
  const counts = new Array(256).fill(0);
  for (let i = 0; i < buf.length; i++) counts[buf[i]] += 1;
  let h = 0;
  for (const c of counts) {
    if (!c) continue;
    const p = c / buf.length;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 100) / 100;
}

// --- PE parsing (pure Node) -------------------------------------------
// Any malformed header returns null instead of throwing: a single crafted
// file must never abort a whole scan (see I2).
function parsePE(buf) {
  try {
    return parsePEInner(buf);
  } catch (e) {
    return null;
  }
}

function parsePEInner(buf) {
  if (buf.length < 64 || buf[0] !== 0x4D || buf[1] !== 0x5A) return null; // not MZ
  const e_lfanew = buf.readUInt32LE(0x3C);
  if (e_lfanew + 24 > buf.length) return null;
  if (buf.toString('ascii', e_lfanew, e_lfanew + 4) !== 'PE\0\0') return null;
  const coff = e_lfanew + 4;
  const numSections = buf.readUInt16LE(coff + 2);
  const sizeOpt = buf.readUInt16LE(coff + 16);
  const opt = coff + 20;
  const magic = buf.readUInt16LE(opt);
  const is64 = magic === 0x20B;
  const entryRva = buf.readUInt32LE(opt + 16);
  const numDirs = buf.readUInt32LE(opt + (is64 ? 108 : 92));
  const dirBase = opt + (is64 ? 112 : 96);
  let importRva = 0, importSize = 0;
  if (numDirs > 1 && dirBase + 16 <= buf.length) {
    importRva = buf.readUInt32LE(dirBase + 8);
    importSize = buf.readUInt32LE(dirBase + 12);
  }
  const secBase = opt + sizeOpt;
  const sections = [];
  for (let i = 0; i < numSections; i++) {
    const off = secBase + i * 40;
    if (off + 40 > buf.length) break;
    const name = buf.toString('ascii', off, off + 8).replace(/\0+$/, '');
    const vsize = buf.readUInt32LE(off + 8);
    const vaddr = buf.readUInt32LE(off + 12);
    const rawSize = buf.readUInt32LE(off + 16);
    const rawPtr = buf.readUInt32LE(off + 20);
    sections.push({ name, vsize, vaddr, rawSize, rawPtr });
  }
  const rvaToOff = (rva) => {
    for (const s of sections) {
      if (rva >= s.vaddr && rva < s.vaddr + Math.max(s.vsize, s.rawSize)) {
        return s.rawPtr + (rva - s.vaddr);
      }
    }
    return rva < buf.length ? rva : null;
  };
  const readStr = (off) => {
    if (off == null || off >= buf.length) return '';
    let end = off;
    while (end < buf.length && buf[end] !== 0) end += 1;
    return buf.toString('ascii', off, end);
  };
  const imports = [];
  if (importRva && importSize) {
    let descOff = rvaToOff(importRva);
    for (let i = 0; i < 200 && descOff != null && descOff + 20 <= buf.length; i++) {
      const oft = buf.readUInt32LE(descOff);
      const nameRva = buf.readUInt32LE(descOff + 12);
      if (!oft && !nameRva) break;
      const dll = readStr(rvaToOff(nameRva));
      const funcs = [];
      let thunkOff = rvaToOff(oft);
      const step = is64 ? 8 : 4;
      for (let j = 0; j < 500 && thunkOff != null && thunkOff + step <= buf.length; j++) {
        const val = is64 ? buf.readBigUInt64LE(thunkOff) : BigInt(buf.readUInt32LE(thunkOff));
        if (val === 0n) break;
        const ordinalBit = is64 ? (val >> 63n) & 1n : (val >> 31n) & 1n;
        if (ordinalBit === 0n) {
          const nameOff = rvaToOff(Number(val & 0x7fffffffn));
          if (nameOff != null) funcs.push(readStr(nameOff + 2));
        }
        thunkOff += step;
      }
      if (dll) imports.push({ dll, funcs });
      descOff += 20;
    }
  }
  // Per-section entropy (raw data only, capped).
  for (const s of sections) {
    const start = s.rawPtr, len = Math.min(s.rawSize, 8 * 1024 * 1024);
    s.entropy = start + len <= buf.length && len > 0 ? shannonEntropy(buf.slice(start, start + len)) : null;
  }
  return { is64, entryRva, sections, imports, rvaToOff };
}

// --- Heuristic checks ---------------------------------------------------
const PACKER_SECTIONS = ['UPX0', 'UPX1', 'UPX2', '.aspack', '.themida', '.petite', '.mpress', '.vmp', '.obsidium', '.enigma'];
const SUSPICIOUS_IMPORTS = [
  { fn: 'VirtualAllocEx', why: 'allocates memory inside another process — a classic injection step' },
  { fn: 'WriteProcessMemory', why: 'writes into another process\'s memory — a classic injection step' },
  { fn: 'CreateRemoteThread', why: 'starts code running inside another process' },
  { fn: 'SetWindowsHookEx', why: 'hooks input/events system-wide — keyloggers use this' },
  { fn: 'GetAsyncKeyState', why: 'reads keystrokes directly — keyloggers use this' },
  { fn: 'URLDownloadToFile', why: 'downloads a file from the internet and saves it' },
  { fn: 'WinExec', why: 'launches another program — often used to run a dropped payload' },
  { fn: 'NtUnmapViewOfSection', why: 'unmaps a process\'s memory — used in process hollowing' },
];
const SENSITIVE_DIRS = [/\\temp\\/i, /\\tmp\\/i, /\\appdata\\/i, /\\programdata\\/i, /\\downloads\\/i, /\\public\\/i];
const DOUBLE_EXT = /\.(pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|gif|txt|zip|rar)\.(exe|scr|bat|com|vbs|js|ps1|msi)$/i;

function analyzeFile(filePath, buf, signatures, fullHash, fullSize) {
  const findings = [];
  const name = path.basename(filePath);
  // `fullHash` is the SHA-256 of the whole file (streamed by the caller).
  // When absent (small in-memory buffers in tests), fall back to hashing
  // the buffer itself — which is the whole file in that case.
  const hash = fullHash || crypto.createHash('sha256').update(buf).digest('hex');
  // 1. Signature match.
  const sig = signatures.find((s) => s.sha256 === hash);
  if (sig) findings.push({ check: 'signature', severity: 'danger', detail: `Known-bad hash: ${sig.name}. ${sig.reason}` });
  // 2. Double extension.
  if (DOUBLE_EXT.test(name)) findings.push({ check: 'double-extension', severity: 'danger', detail: `"${name}" pretends to be a document or image but is really an executable — a classic disguise.` });
  // 3. PE heuristics.
  const pe = parsePE(buf);
  if (pe) {
    const packer = pe.sections.find((s) => PACKER_SECTIONS.some((p) => s.name.toLowerCase().startsWith(p.toLowerCase())));
    if (packer) findings.push({ check: 'packer', severity: 'warning', detail: `Section "${packer.name}" matches a known packer. Packed files hide their real code — legitimate software is sometimes packed too, so this is a warning, not a verdict.` });
    const hot = pe.sections.filter((s) => s.entropy != null && s.entropy > 7.2);
    if (hot.length) findings.push({ check: 'high-entropy-section', severity: 'warning', detail: `Section(s) ${hot.map((s) => `"${s.name}" (${s.entropy})`).join(', ')} have very high entropy — encrypted or compressed code. Normal code is usually below 7.` });
    const entrySection = pe.sections.find((s) => pe.entryRva >= s.vaddr && pe.entryRva < s.vaddr + Math.max(s.vsize, s.rawSize));
    if (entrySection && !/^\.(text|code)/i.test(entrySection.name) && !/^\.text/.test(entrySection.name)) {
      findings.push({ check: 'odd-entry-point', severity: 'warning', detail: `The program starts in section "${entrySection.name}" instead of the normal code section — packed or hand-built executables do this.` });
    }
    const allFuncs = pe.imports.flatMap((i) => i.funcs.map((f) => ({ dll: i.dll, fn: f })));
    for (const s of SUSPICIOUS_IMPORTS) {
      // Windows imports carry an A (ANSI) or W (wide) suffix — match the base name.
      const hit = allFuncs.find((f) => f.fn.replace(/[AW]$/, '').toLowerCase() === s.fn.toLowerCase());
      if (hit) findings.push({ check: 'suspicious-import', severity: 'warning', detail: `Imports ${hit.fn} from ${hit.dll} — ${s.why}. One suspicious import is not proof of malware; several together are a strong signal.` });
    }
  } else if (/\.(exe|dll|scr|com)$/i.test(name)) {
    findings.push({ check: 'not-a-real-executable', severity: 'warning', detail: 'This file ends in .exe but is not a valid Windows executable — it may be corrupt, or a disguised script.' });
  }
  // 4. Whole-file entropy (packed/encrypted payload).
  if (buf.length > 4096) {
    const e = shannonEntropy(buf.slice(0, Math.min(buf.length, 4 * 1024 * 1024)));
    if (e > 7.5) findings.push({ check: 'high-entropy-file', severity: 'info', detail: `Whole-file entropy is ${e} — very high. Encrypted archives and installers can look like this too, so this alone means little.` });
  }
  return { file: filePath, name, size: fullSize != null ? fullSize : buf.length, sha256: hash, findings, isPE: !!pe };
}

async function checkSignature(filePath) {
  if (process.platform !== 'win32') return { available: false, reason: 'Authenticode signatures are a Windows concept.' };
  const ps = `(Get-AuthenticodeSignature -LiteralPath '${filePath.replace(/'/g, "''")}').Status`;
  // Through the shared shell (src/lib/powershell.js), not a fresh
  // powershell.exe per file: a quick scan checks every executable in a
  // sensitive folder, and a cold spawn per file dominated scan time.
  // runPs resolves null when the shell is unavailable or the command
  // times out — same "could not check" answer as a failed spawn.
  const stdout = await runPs(ps, { timeoutMs: 20000 });
  if (stdout == null) return { available: false, reason: 'Signature check failed to run.' };
  return { available: true, status: (stdout || '').trim() || 'Unknown' };
}

async function analyzeWithContext(filePath, signatures, checkSig) {
  let buf;
  let fileSize = 0;
  let fullHash = null;
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile() || st.size === 0) return null;
    fileSize = st.size;
    // Hash the WHOLE file by streaming it (a >32 MB file must still match
    // a signature — hashing only a prefix can never match). Only the
    // buffer used for PE/entropy heuristics is capped at 32 MB.
    try {
      fullHash = await reputation.sha256File(filePath);
    } catch (e) {
      return null;
    }
    const fd = fs.openSync(filePath, 'r');
    try {
      const toRead = Math.min(st.size, 32 * 1024 * 1024);
      buf = Buffer.alloc(toRead);
      fs.readSync(fd, buf, 0, toRead, 0);
    } finally {
      fs.closeSync(fd);
    }
  } catch (e) { return null; }
  const res = analyzeFile(filePath, buf, signatures, fullHash, fileSize);
  // Context: unsigned executable in a sensitive location.
  const lower = filePath.toLowerCase();
  if (/\.(exe|scr|bat|com|msi)$/i.test(filePath) && SENSITIVE_DIRS.some((re) => re.test(lower))) {
    if (checkSig) {
      const sig = await checkSignature(filePath);
      if (sig.available && sig.status !== 'Valid') {
        res.findings.push({ check: 'unsigned-sensitive-location', severity: 'warning', detail: `Unsigned executable sitting in a sensitive folder (${filePath}). Legitimate installers are usually signed; malware dropped by a browser or an email lands exactly here, unsigned.` });
      }
    } else {
      res.findings.push({ check: 'sensitive-location', severity: 'info', detail: `Executable sitting in a sensitive folder (${filePath}). BamBoost did not check its signature in this scan pass.` });
    }
  }
  return res;
}

// --- Scan modes -----------------------------------------------------------
const SCAN_EXTS = new Set(['.exe', '.dll', '.scr', '.bat', '.com', '.vbs', '.js', '.ps1', '.msi']);

function walkFiles(root, maxFiles, exts) {
  const out = [];
  const stack = [root];
  while (stack.length && out.length < maxFiles) {
    const cur = stack.pop();
    let entries;
    try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
      const full = path.join(cur, e.name);
      try {
        if (e.isSymbolicLink()) continue;
        if (e.isDirectory()) { stack.push(full); continue; }
        if (e.isFile() && exts.has(path.extname(e.name).toLowerCase())) out.push(full);
      } catch (err) { /* skip */ }
    }
  }
  return out;
}

async function quickScan(signatures, processPaths, startupPaths) {
  const targets = new Set();
  for (const p of processPaths || []) if (p) targets.add(p);
  for (const p of startupPaths || []) if (p) targets.add(p);
  const home = require('os').homedir();
  const tempDirs = process.platform === 'win32'
    ? [path.join(home, 'Downloads'), process.env.TEMP || path.join(home, 'AppData', 'Local', 'Temp'), path.join(home, 'AppData', 'Local', 'Temp')]
    : [path.join(home, 'Downloads'), '/tmp'];
  for (const d of tempDirs) {
    try { for (const f of walkFiles(d, 300, SCAN_EXTS)) targets.add(f); } catch (e) {}
  }
  const results = [];
  // `scanned` counts files actually analysed. A file that could not be
  // read or hashed (analyzeWithContext returns null) is counted in
  // `skipped`, never in `scanned` — the old code reported every target
  // as scanned even when it was never looked at.
  let analyzed = 0, skipped = 0;
  for (const f of targets) {
    const r = await analyzeWithContext(f, signatures, true);
    if (!r) { skipped += 1; continue; }
    analyzed += 1;
    if (r.findings.length) results.push(r);
  }
  return { mode: 'quick', scanned: analyzed, skipped, findings: results };
}

async function fullScan(signatures, onProgress) {
  const home = require('os').homedir();
  const roots = [home];
  if (process.platform === 'win32') {
    roots.push('C:\\ProgramData');
  }
  const targets = new Set();
  for (const r of roots) {
    for (const f of walkFiles(r, 5000, SCAN_EXTS)) targets.add(f);
    if (onProgress) onProgress({ scanned: targets.size });
  }
  const results = [];
  let i = 0, analyzed = 0, skipped = 0;
  for (const f of targets) {
    i += 1;
    if (onProgress && i % 100 === 0) onProgress({ scanned: i, total: targets.size });
    const r = await analyzeWithContext(f, signatures, false);
    if (!r) { skipped += 1; continue; }
    analyzed += 1;
    if (r.findings.length) results.push(r);
  }
  return { mode: 'full', scanned: analyzed, skipped, findings: results };
}

// --- Signature feed updates -------------------------------------------------
async function updateSignatures(feedUrl) {
  if (!feedUrl) {
    return { ok: false, error: 'No update feed configured yet. The bundled list is dated ' + BUNDLED_DATE + '. Configure a feed URL in Settings to refresh it — BamBoost will never claim the database is current when it is not.' };
  }
  return new Promise((resolve) => {
    const https = require('https');
    let settled = false;
    const done = (v) => { if (!settled) { settled = true; resolve(v); } };
    const req = https.get(feedUrl, { timeout: 30000 }, (res) => {
      if (res.statusCode !== 200) { done({ ok: false, error: `Feed returned HTTP ${res.statusCode}.` }); res.resume(); return; }
      let body = '';
      res.on('data', (d) => {
        body += d;
        // Over 5 MB the request is destroyed — and the waiting promise
        // must resolve (M10): the old code destroyed the request and
        // nothing ever resolved, so the update could hang forever.
        if (body.length > 5 * 1024 * 1024) { req.destroy(); done({ ok: false, error: 'Signature feed response too large (over 5 MB) — refused.' }); }
      });
      res.on('end', () => {
        try {
          const j = JSON.parse(body);
          const hashes = (j.hashes || [])
            .filter((h) => /^[0-9a-f]{64}$/i.test(h.sha256 || ''))
            // Lowercase on ingest: analyzeFile compares against lowercase
            // hex, so an uppercase hash from a feed would never match.
            .map((h) => ({ ...h, sha256: (h.sha256 || '').toLowerCase() }));
          done({ ok: true, count: hashes.length, date: j.date || new Date().toISOString().slice(0, 10), hashes });
        } catch (e) {
          done({ ok: false, error: 'Feed did not return valid JSON.' });
        }
      });
    });
    req.on('error', (e) => done({ ok: false, error: 'Could not reach the feed: ' + e.message }));
    req.on('timeout', () => { req.destroy(); done({ ok: false, error: 'Feed timed out.' }); });
  });
}

module.exports = {
  BUNDLED_DATE, bundledSignatures, shannonEntropy, parsePE, analyzeFile,
  analyzeWithContext, checkSignature, quickScan, fullScan, updateSignatures,
};
