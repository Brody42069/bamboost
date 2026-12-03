'use strict';
/**
 * watcher.js — BamShield real-time file watching + ransomware folder guard.
 *
 * Two honest watchers, both built on plain fs.watch (no kernel driver):
 *
 * 1. DOWNLOADS WATCHER
 *    When a new .exe / .msi / .bat / .scr / .ps1 / .com file lands in the
 *    user's Downloads folder, BamBoost checks it:
 *      - Authenticode signature (Windows only, PowerShell
 *        Get-AuthenticodeSignature): Valid / Unknown / NotSigned.
 *      - Name mimicry: does the filename match a known Windows system
 *        process (svchost, csrss, lsass, ...) while coming from Downloads?
 *    Model files (.safetensors / .ckpt / .pt / .bin / .gguf / .onnx /
 *    .pkl) go through the Model Intake Scanner instead (batch 3) —
 *    format check, pickle-opcode scan, hash vs the bundled list.
 *    The watcher waits longer for models (they are big) and only scans
 *    when the size is stable, so a half-downloaded model is never judged.
 *    Findings are reported to the UI. Quarantine MOVES the file into
 *    <userData>/quarantine and records it — never auto-deletes.
 *    The vault holds the file renamed to .QUARANTINE (its executable
 *    extension is gone, so Windows cannot run it), its bytes encrypted
 *    with AES-256-GCM, and its metadata (original path, hash, date) in a
 *    separate .json sidecar — the way real AV vaults (Defender, Avast
 *    Virus Chest, Malwarebytes) isolate a file. Restore decrypts it
 *    back, per item, and never overwrites a file that already sits at
 *    the original path. Both actions are recorded in Time Machine.
 *
 * 2. FOLDER GUARD (burst monitor)
 *    Watches Documents, Pictures and Desktop for bursts of file changes.
 *    A ransomware-style event looks like hundreds of writes in seconds.
 *    fs.watch cannot tell WHICH process made a change, so BamBoost is
 *    honest about that: on a burst it alerts with the change count and
 *    shows the heaviest disk-active processes so the user can decide.
 *    It never claims to know the culprit process when it doesn't.
 *
 * Controlled Folder Access (the real OS protection) is checked in
 * updates.js — this module only does the burst monitoring.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');
const { lookup } = require('./process-info');
const reputation = require('./reputation');

const RISKY_EXTS = new Set(['.exe', '.msi', '.bat', '.scr', '.ps1', '.com', '.vbs', '.js']);
// Model files land in Downloads too — the Model Intake Scanner checks
// them on arrival (batch 3). Local checks only (no cloud lookup in the
// watcher — the Model Library scan does the cloud check when configured).
const MODEL_EXTS = new Set(['.safetensors', '.ckpt', '.pt', '.bin', '.gguf', '.onnx', '.pkl']);
const SYSTEM_NAMES = new Set([
  'svchost', 'csrss', 'lsass', 'smss', 'winlogon', 'wininit', 'services',
  'dwm', 'explorer', 'spoolsv', 'searchindexer', 'sihost', 'conhost',
  'taskhostw', 'runtimebroker', 'audiodg', 'fontdrvhost',
]);

function execFileP(file, args) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: 20000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function checkSignature(filePath) {
  if (process.platform !== 'win32') {
    return { available: false, reason: 'Authenticode signatures are a Windows concept.' };
  }
  const ps = `(Get-AuthenticodeSignature -LiteralPath '${filePath.replace(/'/g, "''")}').Status`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps]);
  if (err) return { available: false, reason: 'Signature check failed to run.' };
  const status = (stdout || '').trim();
  return {
    available: true,
    status: status || 'Unknown',
    signed: status === 'Valid',
    explanation: status === 'Valid'
      ? 'The file carries a valid digital signature from its publisher.'
      : status === 'NotSigned'
        ? 'The file has no digital signature at all.'
        : `Signature status: ${status}. Treat with caution.`,
  };
}

function mimicCheck(fileName) {
  // M18: strip EVERY extension, not just the last one — "svchost.exe.exe"
  // used to yield "svchost.exe", which is not a system name and slipped
  // past. The first segment is the name that matters.
  const base = (fileName || '').split('.')[0].toLowerCase();
  if (SYSTEM_NAMES.has(base)) {
    return {
      mimic: true,
      detail: `"${fileName}" uses the name of a Windows system process (${base}) but it came from Downloads, not from a Windows system folder. Legitimate Windows files never arrive this way.`,
    };
  }
  return { mimic: false };
}

/* ---------------- Quarantine vault ----------------
 * How real AV vaults work (Defender / Avast Virus Chest / Malwarebytes,
 * checked 2026-11-25): the file is moved out of reach, renamed so it
 * cannot run (Avast and others add .vir; Brody decided .QUARANTINE),
 * its bytes are encrypted, and the metadata (original path, hash, date)
 * lives in a separate record — the vault file alone says nothing about
 * where it came from. Restore is a deliberate per-item act.
 *
 * BamBoost's vault, honestly:
 *  - Name: <original-base>.QUARANTINE — the executable extension is
 *    gone, so Windows cannot run it by double-click or association.
 *  - Bytes: AES-256-GCM, fresh random IV per file, auth tag verified on
 *    restore. A vault file whose bytes were tampered with fails to
 *    decrypt and is never restored.
 *  - Key: one random 32-byte vault key. In the Electron app it is sealed
 *    with Windows DPAPI via Electron's safeStorage (the same mechanism
 *    that protects the app's stored secrets); where DPAPI is unavailable
 *    (plain node / non-Windows) it lives in a `.vault-key` file next to
 *    the vault. That fallback stops accidental execution and casual
 *    recovery, but a local attacker who can read the key file could
 *    decrypt the vault — it is isolation, not a guarantee against a
 *    determined local attacker.
 *  - Metadata: a `<name>.json` sidecar next to the vault file — original
 *    path, original name, size, SHA-256, finding id, quarantine time.
 *  - Restore never overwrites: if a file already sits at the original
 *    path, restore refuses and says so.
 */
const QUARANTINE_EXT = '.QUARANTINE';
const SEEN_TTL_MS = 24 * 60 * 60 * 1000; // re-scan a path if last seen > a day ago
const VAULT_KEY_DPAPI = '.vault-key.dpapi';
const VAULT_KEY_FILE = '.vault-key';

function loadVaultKey(quarantineDir) {
  // DPAPI first (Electron main process only).
  try {
    const electron = require('electron');
    const safeStorage = electron && electron.safeStorage;
    if (safeStorage && typeof safeStorage.isEncryptionAvailable === 'function' && safeStorage.isEncryptionAvailable()) {
      const sealedPath = path.join(quarantineDir, VAULT_KEY_DPAPI);
      if (fs.existsSync(sealedPath)) {
        const plain = safeStorage.decryptString(fs.readFileSync(sealedPath));
        if (plain) {
          const key = Buffer.from(plain, 'base64');
          if (key.length === 32) return { key, via: 'dpapi' };
        }
        throw new Error('The quarantine vault key could not be unlocked (DPAPI). Vault files cannot be decrypted until it can be.');
      }
      const key = crypto.randomBytes(32);
      fs.writeFileSync(sealedPath, safeStorage.encryptString(key.toString('base64')));
      return { key, via: 'dpapi' };
    }
  } catch (e) {
    if (e && /could not be unlocked/.test(e.message)) throw e;
    // Not Electron, or DPAPI unavailable — fall through to the key file.
  }
  const keyPath = path.join(quarantineDir, VAULT_KEY_FILE);
  if (fs.existsSync(keyPath)) {
    const key = fs.readFileSync(keyPath);
    if (key.length === 32) return { key, via: 'local-key-file' };
    throw new Error('The quarantine vault key file is corrupt (wrong length). Vault files cannot be decrypted.');
  }
  const key = crypto.randomBytes(32);
  fs.writeFileSync(keyPath, key, { mode: 0o600 });
  return { key, via: 'local-key-file' };
}

function sha256FileSync(filePath) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(1024 * 1024);
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) hash.update(buf.subarray(0, n));
  } finally { fs.closeSync(fd); }
  return hash.digest('hex');
}

/** Encrypt a file into the vault: [12-byte IV][ciphertext][16-byte tag]. Chunked, so big files never load into RAM. */
function encryptFileSync(src, dest, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const inFd = fs.openSync(src, 'r');
  const outFd = fs.openSync(dest, 'w');
  try {
    fs.writeSync(outFd, iv);
    const buf = Buffer.allocUnsafe(1024 * 1024);
    let n;
    while ((n = fs.readSync(inFd, buf, 0, buf.length, null)) > 0) {
      const out = cipher.update(buf.subarray(0, n));
      if (out.length) fs.writeSync(outFd, out);
    }
    const final = cipher.final();
    if (final.length) fs.writeSync(outFd, final);
    fs.writeSync(outFd, cipher.getAuthTag());
  } finally { fs.closeSync(inFd); fs.closeSync(outFd); }
}

/** Decrypt a vault file. Throws (and writes nothing complete) if the bytes were tampered with. */
function decryptFileSync(src, dest, key) {
  const st = fs.statSync(src);
  if (st.size < 12 + 16) throw new Error('Vault file is too small to be a valid encrypted entry.');
  const fd = fs.openSync(src, 'r');
  try {
    const iv = Buffer.alloc(12);
    fs.readSync(fd, iv, 0, 12, 0);
    const tag = Buffer.alloc(16);
    fs.readSync(fd, tag, 0, 16, st.size - 16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const outFd = fs.openSync(dest, 'w');
    try {
      const buf = Buffer.allocUnsafe(1024 * 1024);
      let pos = 12;
      const end = st.size - 16;
      while (pos < end) {
        const want = Math.min(buf.length, end - pos);
        const n = fs.readSync(fd, buf, 0, want, pos);
        if (n <= 0) break;
        pos += n;
        const out = decipher.update(buf.subarray(0, n));
        if (out.length) fs.writeSync(outFd, out);
      }
      const final = decipher.final(); // throws if the bytes were tampered with
      if (final.length) fs.writeSync(outFd, final);
    } finally { fs.closeSync(outFd); }
  } finally { fs.closeSync(fd); }
}

/** A vault name that does not collide with an entry already in the vault. */
function uniqueVaultName(quarantineDir, base) {
  let name = base + QUARANTINE_EXT;
  let n = 2;
  while (fs.existsSync(path.join(quarantineDir, name)) || fs.existsSync(path.join(quarantineDir, name + '.json'))) {
    name = `${base} (${n})${QUARANTINE_EXT}`;
    n += 1;
  }
  return name;
}

class DownloadsWatcher {
  constructor(userDataDir, onFinding) {
    this.dir = path.join(require('os').homedir(), 'Downloads');
    this.quarantineDir = path.join(userDataDir, 'quarantine');
    this.onFinding = onFinding; // (finding) => void
    this.watcher = null;
    // I4: `seen` is a Map of path -> { key: "size:mtimeMs", at }.
    // Keying by size+mtime (and expiring after a day) means a file
    // re-downloaded to the same path is scanned again instead of being
    // ignored forever because its path was seen once.
    this.seen = new Map();
    this._pending = new Set(); // paths with a check currently in flight
    this._retryTimers = new Map(); // paths with a still-growing retry scheduled
    this._vaultKey = null; // cached { key, via } from loadVaultKey()
    this.findings = []; // kept in memory + persisted by main via store events
  }

  start() {
    if (this.watcher) return { ok: true };
    try {
      fs.mkdirSync(this.quarantineDir, { recursive: true });
      if (!fs.existsSync(this.dir)) return { ok: false, reason: 'Downloads folder not found.' };
      this.watcher = fs.watch(this.dir, { persistent: false }, (event, filename) => {
        if (!filename || event !== 'rename') return;
        const full = path.join(this.dir, filename);
        const ext = path.extname(filename).toLowerCase();
        if (!RISKY_EXTS.has(ext) && !MODEL_EXTS.has(ext)) return;
        // I4: skip only this exact version of the file. A re-download
        // has a new mtime (and usually a new size), so it is scanned.
        let key = null;
        try {
          const st = fs.statSync(full);
          if (!st.isFile()) return;
          key = st.size + ':' + st.mtimeMs;
        } catch (e) { return; } // gone already
        const prev = this.seen.get(full);
        if (prev && prev.key === key && Date.now() - prev.at < SEEN_TTL_MS) return;
        this.seen.set(full, { key, at: Date.now() });
        if (this.seen.size > 1000) this.seen.delete(this.seen.keys().next().value); // drop oldest
        if (this._pending.has(full)) return; // a check for this path is already running
        this._pending.add(full);
        // Give the download a moment to finish writing. Models are big —
        // wait longer and check the size is stable before scanning.
        const wait = MODEL_EXTS.has(ext) ? 8000 : 1500;
        setTimeout(() => this._checkFile(full, filename), wait);
      });
      return { ok: true, dir: this.dir };
    } catch (e) {
      return { ok: false, reason: e.message };
    }
  }

  stop() {
    if (this.watcher) { this.watcher.close(); this.watcher = null; }
    for (const t of this._retryTimers.values()) clearTimeout(t);
    this._retryTimers.clear();
  }

  /**
   * Wait until a file's size AND mtime are unchanged across three
   * samples (two consecutive unchanged comparisons). Returns
   * { stable: true, stat } or { stable: false, stat } (last sample).
   * A download that is still arriving is never scanned on partial
   * bytes — the old code hashed executables after a fixed 1.5 s whatever
   * had arrived, so a slow download's hash never matched a known-bad hash.
   * N22: two samples were not enough — a download that pauses longer
   * than the sample gap between chunks looked stable and was hashed
   * half-finished. A third confirming sample is now required.
   */
  async _waitStable(full, intervalMs, maxAttempts) {
    let prev;
    try { prev = fs.statSync(full); } catch (e) { return { stable: false, stat: null }; }
    let unchangedInARow = 0;
    for (let i = 0; i < maxAttempts; i++) {
      await new Promise((r) => setTimeout(r, intervalMs));
      let cur;
      try { cur = fs.statSync(full); } catch (e) { return { stable: false, stat: null }; }
      if (cur.size === prev.size && cur.mtimeMs === prev.mtimeMs) {
        unchangedInARow += 1;
        if (unchangedInARow >= 2) return { stable: true, stat: cur };
      } else {
        unchangedInARow = 0;
      }
      prev = cur;
    }
    return { stable: false, stat: prev };
  }

  /** Re-check a still-growing file on a timer instead of giving up on it. One timer per path. */
  _scheduleRecheck(full, filename) {
    if (this._retryTimers.has(full)) return;
    const t = setTimeout(() => {
      this._retryTimers.delete(full);
      this._checkFile(full, filename);
    }, 30000);
    if (typeof t.unref === 'function') t.unref();
    this._retryTimers.set(full, t);
  }

  _vaultKeyObj() {
    if (!this._vaultKey) this._vaultKey = loadVaultKey(this.quarantineDir);
    return this._vaultKey;
  }

  async _checkFile(full, filename) {
    // keepPending stays true only when a still-growing retry was scheduled;
    // every other exit clears the path from _pending.
    let keepPending = false;
    try {
    let stat;
    try { stat = fs.statSync(full); } catch (e) { return; } // gone already
    if (!stat.isFile()) return;
    const ext = path.extname(filename).toLowerCase();
    // Model files go through the Model Intake Scanner instead of the
    // executable checks (a .ckpt has no Authenticode signature).
    // Off means off: the Control Centre toggle gates the scan.
    if (MODEL_EXTS.has(ext)) {
      if (this.modelIntakeEnabled === false) return;
      // I4: keep re-checking while the file is still growing instead of
      // giving up after one look. If it is still growing after ~30 s,
      // retry on a timer — the old code returned with "the next rename
      // event will catch it", but no further rename event fires for a
      // download that finishes quietly, so the model was never scanned.
      const waited = await this._waitStable(full, 3000, 10);
      if (!waited.stable) { this._scheduleRecheck(full, filename); keepPending = true; return; }
      stat = waited.stat;
      let intake = null;
      try { intake = await require('./modelintake').scanModel(full); } catch (e) { intake = { ok: false, error: e.message }; }
      const issues = [];
      if (intake && intake.ok) {
        for (const s of intake.signs || []) issues.push({ kind: 'intake', detail: s });
        if (intake.hashVerdict === 'malicious') issues.push({ kind: 'intake-hash', detail: intake.hashDetail });
      } else if (intake) {
        issues.push({ kind: 'intake', detail: 'Model intake scan failed: ' + (intake.error || 'unknown error') });
      }
      const finding = {
        id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
        ts: new Date().toISOString(),
        file: filename, path: full, size: stat.size,
        kind: 'model',
        intake: intake && intake.ok ? { level: intake.level, verdict: intake.verdict, format: intake.format, formatNote: intake.formatNote, signs: intake.signs, hashVerdict: intake.hashVerdict, hashDetail: intake.hashDetail } : null,
        issues,
        status: 'new',
        severity: intake && intake.ok && intake.level === 'dangerous' ? 'danger' : issues.length ? 'warning' : 'info',
      };
      this.findings.unshift(finding);
      if (this.findings.length > 50) this.findings.pop();
      if (this.onFinding) this.onFinding(finding);
      return;
    }
    // I4: executables get the same stability check models always had.
    // The old code hashed whatever had arrived after a fixed 1.5 s, so a
    // slow download was hashed partial and a known-bad hash never matched.
    // If it is still growing after ~20 s, retry on a timer instead of
    // scanning partial bytes.
    const waitedExe = await this._waitStable(full, 2000, 10);
    if (!waitedExe.stable) { this._scheduleRecheck(full, filename); keepPending = true; return; }
    stat = waitedExe.stat;
    const sig = await checkSignature(full);
    const mim = mimicCheck(filename);
    // Reputation check: SHA-256 hash against the local known-bad list.
    // The main process records the verdict (and marks clean files as
    // known-good) — the watcher itself owns no store. Gated on the
    // Control Centre toggle (dead-switch wiring, 2026-12-02): off
    // means no hash verdict — signature + mimic checks still run.
    let rep = null;
    if (this.reputationEnabled !== false) {
      try { rep = await reputation.check(full, null); } catch (e) { rep = { ok: false, error: e.message }; }
    }
    const issues = [];
    if (mim.mimic) issues.push({ kind: 'mimic', detail: mim.detail });
    if (sig.available && !sig.signed) issues.push({ kind: 'unsigned', detail: sig.explanation });
    if (rep && rep.ok && rep.verdict === 'bad') issues.push({ kind: 'reputation', detail: `Known-bad file: ${rep.name}. ${rep.reason}` });
    const finding = {
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
      ts: new Date().toISOString(),
      file: filename,
      path: full,
      size: stat.size,
      signature: sig,
      mimic: mim.mimic,
      reputation: rep && rep.ok ? { verdict: rep.verdict, hash: rep.hash, reason: rep.reason, name: rep.name || null } : null,
      issues,
      status: 'new', // new | quarantined | restored | dismissed
      severity: mim.mimic ? 'danger' : issues.length ? 'warning' : 'info',
    };
    this.findings.unshift(finding);
    if (this.findings.length > 50) this.findings.pop();
    if (this.onFinding) this.onFinding(finding);
    } finally {
      if (!keepPending) this._pending.delete(full);
    }
  }

  /**
   * Quarantine a finding: encrypt the file into the vault as
   * <base>.QUARANTINE with a separate .json sidecar (original path,
   * size, SHA-256, finding id, time), then remove the original.
   * Same-basename collisions get a unique vault name. The original's
   * executable extension is gone and the bytes are ciphertext, so the
   * vault file cannot run. Follows Brody's decision (2026-11-25):
   * .QUARANTINE ending, moved into a proper vault, metadata separate.
   */
  quarantine(findingId) {
    const f = this.findings.find((x) => x.id === findingId);
    if (!f) return { ok: false, error: 'Finding not found.' };
    let st;
    try { st = fs.lstatSync(f.path); } catch (e) { return { ok: false, error: 'The file is no longer at that location.' }; }
    if (!st.isFile() || st.isSymbolicLink()) return { ok: false, error: 'Only a real file can be quarantined — links are refused, so a link can never smuggle its target into the vault.' };
    try { fs.mkdirSync(this.quarantineDir, { recursive: true }); } catch (e) { return { ok: false, error: e.message }; }
    let keyInfo;
    try { keyInfo = this._vaultKeyObj(); } catch (e) { return { ok: false, error: e.message }; }
    const base = path.basename(f.path, path.extname(f.path)) || 'file';
    const vaultName = uniqueVaultName(this.quarantineDir, base);
    const dest = path.join(this.quarantineDir, vaultName);
    const sidecar = dest + '.json';
    // Hash the original for the sidecar — reuse the scan's hash when the
    // scan already computed one, instead of re-reading a big file.
    let sha256 = (f.reputation && f.reputation.hash) || null;
    try {
      if (!sha256) sha256 = sha256FileSync(f.path);
      encryptFileSync(f.path, dest, keyInfo.key);
      const meta = {
        findingId: f.id, original: f.path, originalName: f.file,
        size: st.size, sha256, encrypted: true, keyVia: keyInfo.via,
        quarantinedAt: new Date().toISOString(),
        issues: (f.issues || []).map((i) => i.kind || i),
      };
      fs.writeFileSync(sidecar, JSON.stringify(meta, null, 2), 'utf8');
    } catch (e) {
      try { fs.unlinkSync(dest); } catch (_) {}
      try { fs.unlinkSync(sidecar); } catch (_) {}
      return { ok: false, error: 'Could not lock the file away: ' + e.message };
    }
    try { fs.unlinkSync(f.path); } catch (e) {
      // The encrypted vault copy is safe; the original could not be
      // removed, so say so instead of claiming success.
      return { ok: false, error: 'The file was copied into the vault but the original could not be removed: ' + e.message, vaultPath: dest };
    }
    f.status = 'quarantined';
    f.quarantinePath = dest;
    f.quarantineName = vaultName;
    return { ok: true, dest, vaultName };
  }

  restore(findingId) {
    const f = this.findings.find((x) => x.id === findingId);
    if (!f || f.status !== 'quarantined' || !f.quarantinePath) {
      return { ok: false, error: 'Nothing to restore for this item.' };
    }
    const res = this._restoreVaultFile(f.quarantinePath, f.path);
    if (res.ok) {
      f.status = 'restored';
      delete f.quarantinePath;
      delete f.quarantineName;
    }
    return res;
  }

  /**
   * Restore straight from the vault using the sidecar — works after an
   * app restart, when the in-memory findings list is gone (I11/I56).
   * The vault path must be inside this watcher's vault, and the sidecar
   * must say where the file came from; legacy plaintext entries with no
   * sidecar cannot be restored this way, honestly.
   */
  restoreByVaultPath(vaultPath) {
    const resolved = path.resolve(vaultPath);
    if (!resolved.startsWith(path.resolve(this.quarantineDir) + path.sep)) {
      return { ok: false, error: 'That file is not inside the quarantine vault.' };
    }
    let meta = null;
    try { meta = JSON.parse(fs.readFileSync(resolved + '.json', 'utf8')); } catch (e) { /* legacy entry: no sidecar */ }
    if (!meta || !meta.original) return { ok: false, error: 'No record of where this vault file came from, so it cannot be restored safely.' };
    return this._restoreVaultFile(resolved, meta.original);
  }

  /**
   * Decrypt (or plain-move a legacy plaintext entry) back to its original
   * path. NEVER overwrites: if a file already sits at the original path,
   * restore refuses and says so — a clean re-download is never replaced
   * by the quarantined copy. A tampered vault file fails the auth-tag
   * check and is never restored.
   */
  _restoreVaultFile(vaultPath, originalPath) {
    if (!originalPath) return { ok: false, error: 'No original path recorded for this vault file.' };
    if (fs.existsSync(originalPath)) {
      return { ok: false, error: `A file already exists at ${originalPath}. Restore refused so it is not overwritten — move or rename that file first.` };
    }
    let meta = null;
    try { meta = JSON.parse(fs.readFileSync(vaultPath + '.json', 'utf8')); } catch (e) { /* legacy plaintext entry */ }
    try {
      fs.mkdirSync(path.dirname(originalPath), { recursive: true });
      if (meta && meta.encrypted) {
        const keyInfo = this._vaultKeyObj();
        decryptFileSync(vaultPath, originalPath, keyInfo.key);
      } else {
        fs.renameSync(vaultPath, originalPath);
      }
      if (meta && meta.size != null) {
        const st = fs.statSync(originalPath);
        if (st.size !== meta.size) {
          try { fs.unlinkSync(originalPath); } catch (_) {}
          return { ok: false, error: 'The restored file did not match its recorded size — it was not left in place.' };
        }
      }
    } catch (e) {
      try { fs.unlinkSync(originalPath); } catch (_) {}
      return { ok: false, error: 'Could not restore the file: ' + e.message };
    }
    try { fs.unlinkSync(vaultPath); } catch (_) {}
    try { fs.unlinkSync(vaultPath + '.json'); } catch (_) {}
    return { ok: true, path: originalPath };
  }

  listQuarantine() {
    try {
      return fs.readdirSync(this.quarantineDir)
        .filter((name) => !name.endsWith('.json') && !name.startsWith('.')) // sidecars + key files are not entries
        .map((name) => {
          const full = path.join(this.quarantineDir, name);
          const st = fs.statSync(full);
          let meta = null;
          try { meta = JSON.parse(fs.readFileSync(full + '.json', 'utf8')); } catch (e) { /* legacy entry */ }
          // N20: show the ORIGINAL size from the sidecar, not the vault
          // file's size — the locked-away file is the original + 28
          // bytes of lock header, so a 7,777-byte file showed as 7,805.
          return {
            name, path: full, size: (meta && meta.size != null) ? meta.size : st.size,
            quarantinedAt: (meta && meta.quarantinedAt) || st.mtime.toISOString(),
            originalPath: meta ? meta.original : null,
            originalName: meta ? meta.originalName : null,
            findingId: meta ? meta.findingId : null,
            sha256: meta ? meta.sha256 : null,
            encrypted: !!(meta && meta.encrypted),
          };
        });
    } catch (e) { return []; }
  }
}

/* ---------------- Folder guard (burst monitor) ---------------- */

class FolderGuard {
  constructor(onBurst) {
    this.onBurst = onBurst;
    this.watchers = [];
    // Per-dir rolling event timestamps (M2): the old fixed window
    // restarted its count at the first event, so a burst split across
    // the 10-second boundary never triggered. A rolling window counts
    // the events inside the last 10 seconds, whenever they fell.
    this.counts = new Map(); // dir -> { hits: [ts], renames: [ts] }
    // One alert per minute max — per guarded folder (M2): the old
    // single global cooldown let a burst in one folder silence alerts
    // for the other folders for a minute.
    this.cooldowns = new Map(); // dir -> timestamp
    this.BURST_COUNT = 50;      // changes...
    this.BURST_WINDOW_MS = 10000; // ...within 10 seconds = a burst
    // Change journal: every recent file event, for the behavioral shield.
    // { ts, dir, file, event } — 'rename' covers create/delete/rename on
    // Windows; 'change' covers content writes.
    this.journal = [];
    this.JOURNAL_MAX = 500;
  }

  dirs() {
    const home = require('os').homedir();
    return [
      path.join(home, 'Documents'),
      path.join(home, 'Pictures'),
      path.join(home, 'Desktop'),
    ].filter((d) => { try { return fs.statSync(d).isDirectory(); } catch (e) { return false; } });
  }

  start() {
    this.stop();
    for (const dir of this.dirs()) {
      try {
        const w = fs.watch(dir, { persistent: false, recursive: process.platform === 'win32' }, (event, filename) => this._hit(dir, event, filename));
        this.watchers.push(w);
      } catch (e) { /* folder unreadable — skip it */ }
    }
    return { ok: true, watching: this.dirs() };
  }

  stop() {
    for (const w of this.watchers) { try { w.close(); } catch (e) {} }
    this.watchers = [];
  }

  _hit(dir, event, filename) {
    const now = Date.now();
    // Journal every event (bounded) so the behavioral shield can list
    // exactly which files were touched in a burst.
    if (filename) {
      this.journal.push({ ts: now, dir, file: filename, event: event || 'change' });
      if (this.journal.length > this.JOURNAL_MAX) this.journal = this.journal.slice(-this.JOURNAL_MAX);
    }
    const rec = this.counts.get(dir) || { hits: [], renames: [] };
    rec.hits.push(now);
    // Rolling window: drop events older than the window, so the count
    // is always "events in the last 10 seconds".
    while (rec.hits.length && now - rec.hits[0] > this.BURST_WINDOW_MS) rec.hits.shift();
    if (event === 'rename') {
      rec.renames.push(now);
      while (rec.renames.length && now - rec.renames[0] > this.BURST_WINDOW_MS) rec.renames.shift();
    }
    this.counts.set(dir, rec);
    const count = rec.hits.length;
    const renames = rec.renames.length;
    const cooldownUntil = this.cooldowns.get(dir) || 0;
    if (count >= this.BURST_COUNT && now > cooldownUntil) {
      this.cooldowns.set(dir, now + 60000); // one alert per minute max, per folder
      // The file list is filtered to THIS guarded folder (M2): the old
      // filter mixed in other folders' changes.
      const touched = this.journal.filter((j) => j.dir === dir && now - j.ts < this.BURST_WINDOW_MS + 5000);
      if (this.onBurst) {
        this.onBurst({
          ts: new Date().toISOString(),
          dir,
          changes: count,
          renames,
          windowSec: this.BURST_WINDOW_MS / 1000,
          touchedFiles: touched.slice(-100),
          note: 'A burst of file changes was seen in a protected folder. BamBoost cannot tell from file events alone which process made them — check the heaviest disk-active processes below before acting.',
        });
      }
    }
  }

  /** Files touched in the last N seconds, across all watched folders. */
  recentChanges(seconds) {
    const cutoff = Date.now() - (seconds || 60) * 1000;
    return this.journal.filter((j) => j.ts >= cutoff);
  }
}

module.exports = { DownloadsWatcher, FolderGuard, checkSignature, mimicCheck, RISKY_EXTS, MODEL_EXTS, QUARANTINE_EXT };
