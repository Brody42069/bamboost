'use strict';
/**
 * models.js — Model library manager (local AI models).
 *
 * Scans for local AI model files and answers the question that matters
 * on a nearly-full C: drive: where are my 6.5 GB models, which are
 * duplicates, and how do I move one to D: without breaking Fooocus?
 *
 * Scan roots: the usual model homes (Fooocus models dir, Stable
 * Diffusion models, ComfyUI models, ~/Downloads, plus any folder the
 * user picks). File types: .safetensors / .ckpt / .pt / .bin / .gguf.
 * Duplicates: same size first, then SHA-256 on same-size candidates
 * (same fast pattern as the big-file finder).
 *
 * Move: copy to the destination, verify size + SHA-256 match, THEN
 * delete the original. Never delete first. After a move, the UI shows
 * the exact steps to point Fooocus at the new location — BamBoost
 * never silently breaks a setup. Fooocus reads its model path from its
 * config (path_inpaint / the models folder under the Fooocus install),
 * so the steps are: move the folder in Fooocus, or update the path in
 * the Fooocus config file — the UI prints the exact lines.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const MODEL_EXTS = new Set(['.safetensors', '.ckpt', '.pt', '.bin', '.gguf']);

function defaultRoots() {
  const home = os.homedir();
  const roots = [];
  const candidates = [
    path.join(home, 'Fooocus', 'models'),
    path.join(home, 'Fooocus', 'Fooocus', 'models'),
    path.join(home, 'stable-diffusion-webui', 'models'),
    path.join(home, 'ComfyUI', 'models'),
    path.join(home, 'Downloads'),
  ];
  // Also: Fooocus installed on D: (Brody's setup) — scan D:\Fooocus\models.
  for (const letter of 'DEFGHIJKLMNOPQRSTUVWXYZ') {
    candidates.push(`${letter}:\\Fooocus\\models`);
    candidates.push(`${letter}:\\Fooocus\\Fooocus\\models`);
  }
  for (const c of candidates) {
    try { if (fs.statSync(c).isDirectory()) roots.push(c); } catch (e) {}
  }
  return roots;
}

function walkModels(root, maxFiles) {
  const out = [];
  const stack = [root];
  while (stack.length && out.length < (maxFiles || 2000)) {
    const cur = stack.pop();
    let entries;
    try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
      const full = path.join(cur, e.name);
      try {
        if (e.isSymbolicLink()) continue;
        if (e.isDirectory()) { stack.push(full); continue; }
        if (e.isFile() && MODEL_EXTS.has(path.extname(e.name).toLowerCase())) {
          const st = fs.statSync(full);
          out.push({ path: full, name: e.name, size: st.size, modifiedAt: st.mtime.toISOString(), dir: cur });
        }
      } catch (err) { /* skip */ }
    }
  }
  return out;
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

async function scan(roots) {
  const all = [];
  // M25: resolve the roots ONCE — the old code called defaultRoots()
  // twice (once for the loop, once for the returned roots), re-reading
  // the disk for nothing.
  const resolvedRoots = (roots && roots.length ? roots : defaultRoots());
  for (const r of resolvedRoots) {
    all.push(...walkModels(r, 2000));
  }
  // Duplicates: group by size, hash only same-size candidates.
  const bySize = new Map();
  for (const m of all) {
    if (!bySize.has(m.size)) bySize.set(m.size, []);
    bySize.get(m.size).push(m);
  }
  const dupGroups = [];
  for (const group of bySize.values()) {
    if (group.length < 2) continue;
    const byHash = new Map();
    for (const m of group) {
      try {
        const h = await sha256File(m.path);
        m.sha256 = h;
        if (!byHash.has(h)) byHash.set(h, []);
        byHash.get(h).push(m);
      } catch (e) { /* unreadable — skip */ }
    }
    for (const g of byHash.values()) if (g.length > 1) dupGroups.push(g);
  }
  all.sort((a, b) => b.size - a.size);
  return { models: all, totalBytes: all.reduce((a, m) => a + m.size, 0), duplicates: dupGroups, roots: resolvedRoots };
}

/**
 * Scan + Model Intake verdicts (batch 3). Every model found gets an
 * intake verdict (format, pickle scan, hash vs bundled list, typosquat,
 * trust_remote_code). Hashing a multi-GB model takes a while — the UI
 * says so and shows progress. opts: { cloudrep, cloudCfg } — cloud
 * lookup only when a reputation feed is configured.
 */
async function scanWithIntake(roots, opts) {
  const base = await scan(roots);
  const intake = require('./modelintake');
  const verdicts = await intake.scanModels(base.models, opts || {});
  const byPath = new Map(verdicts.map((v) => [v.file, v]));
  for (const m of base.models) {
    m.intake = byPath.get(m.path) || { ok: false, error: 'No intake verdict was produced for this file.' };
  }
  const flagged = base.models.filter((m) => m.intake && (m.intake.level === 'dangerous' || m.intake.level === 'suspicious')).length;
  return { ...base, intakeScanned: verdicts.length, intakeFlagged: flagged };
}

/** Move a model to another drive: copy, verify hash, then delete original. */
async function move(src, destDir, onProgress) {
  if (!fs.existsSync(src)) return { ok: false, error: 'Source file no longer exists.' };
  const dest = path.join(destDir, path.basename(src));
  if (path.resolve(src) === path.resolve(dest)) return { ok: false, error: 'Source and destination are the same file.' };
  if (fs.existsSync(dest)) return { ok: false, error: 'A file with that name already exists in the destination.' };
  // M25: creating the destination folder can fail too (e.g. the path is
  // a file, not a folder) — that used to throw out of move() entirely.
  try { fs.mkdirSync(destDir, { recursive: true }); } catch (e) { return { ok: false, error: 'Could not create the destination folder: ' + e.message }; }
  // M25: hashing the source can fail too (a directory, an unreadable
  // file) — that used to throw out of move() entirely. A failed read is
  // a clean error, like every other failure in this function.
  let srcHash;
  try { srcHash = await sha256File(src); } catch (e) { return { ok: false, error: 'Could not read the source file: ' + e.message }; }
  // M25: if the copy fails partway, the partial destination file is
  // deleted — the old code left a half-copied model behind.
  try {
    await new Promise((resolve, reject) => {
      const rs = fs.createReadStream(src, { highWaterMark: 4 * 1024 * 1024 });
      const ws = fs.createWriteStream(dest);
      rs.on('error', reject); ws.on('error', reject); ws.on('finish', resolve);
      rs.pipe(ws);
    });
  } catch (e) {
    try { fs.unlinkSync(dest); } catch (e2) { /* already gone */ }
    return { ok: false, error: 'Copy failed partway — the partial file was removed and the original is untouched: ' + e.message };
  }
  const destHash = await sha256File(dest);
  if (destHash !== srcHash) {
    try { fs.unlinkSync(dest); } catch (e) {}
    return { ok: false, error: 'Copy verification failed — the copied file does not match the original. The original was NOT deleted.' };
  }
  const size = fs.statSync(src).size;
  fs.unlinkSync(src);
  return {
    ok: true, dest, size, srcHash,
    fooocusSteps: [
      'Fooocus looks for models in its own models folder. You moved the file out of it, so tell Fooocus where it went:',
      '1. Open Fooocus → Settings (or edit the config file: in your Fooocus folder, open config.txt / the "path_checkpoints" setting).',
      '2. Point the model path at the new location: ' + destDir,
      '3. Restart Fooocus and check the model list — the model should appear again from its new home.',
      'If the model does not appear, move it back (copy it to the old folder) and nothing is lost — the original was only deleted after the copy was verified byte-for-byte.',
    ],
  };
}

module.exports = { scan, scanWithIntake, move, defaultRoots, MODEL_EXTS };
