'use strict';
/**
 * verify-124-hotfix.mjs — verification for the BamBoost 1.2.5 hotfix.
 *
 * Proves, with fresh checks (not the fix author's word for it):
 *  Part 1 — static: loadHardware is defined; no other called-but-
 *    undefined local function exists in the renderer; every si call
 *    in src/lib is wrapped in timedSi (the timeout that stops a
 *    wedged persistent shell hanging the app forever); the footer
 *    fails honestly; version is 1.2.5.
 *  Part 2 — live: with systeminformation mocked to NEVER settle
 *    (the wedged-shell condition on Brody's PC), getSystem(),
 *    getOverview() and getNetwork() still settle within the timeout
 *    instead of hanging forever, the timeout counter fires, and a
 *    second call after the mock recovers returns real data (the
 *    cache does not pin the hung promise). lan.sweep() and
 *    lan.wifiSecurity() also settle with a hung si layer.
 *
 * Run: node scripts/verify-124-hotfix.mjs   (exit 0 = all checks pass)
 * The si timeout is shortened via BAM_SI_TIMEOUT_MS for the live
 * tests so the suite finishes in seconds, not minutes.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const require = createRequire(import.meta.url);

process.env.BAM_SI_TIMEOUT_MS = '200';

let pass = 0;
let fail = 0;
const failures = [];
function check(name, ok, detail) {
  if (ok) { pass += 1; console.log(`  PASS ${name}`); }
  else { fail += 1; failures.push(name); console.log(`  FAIL ${name}${detail ? ' — ' + detail : ''}`); }
}

// ---------------------------------------------------------------- Part 1
console.log('Part 1 — static checks');
const appSrc = fs.readFileSync(path.join(root, 'src/renderer/app.js'), 'utf8');

// 1. loadHardware is defined AND called.
check('loadHardware defined in app.js',
  /(?:async\s+)?function\s+loadHardware\s*\(/.test(appSrc));
check('loadHardware call site still present (security page loader)',
  /loadHardware\(\);/.test(appSrc));
check('loadHardware delegates to runHardware (the real check)',
  /async function loadHardware\(\)[\s\S]{0,600}runHardware\(\)/.test(appSrc));

// 2. No called-but-undefined local function in the renderer.
//    (This is the audit that would have caught loadHardware in 1.2.3.)
//    Strings and comments are stripped first (keeping ${...} code inside
//    template literals) so words inside prose never count as calls.
function stripCode(src) {
  // Recursive single-pass scanner: strings, template literals (keeping
  // only ${...} code), line/block comments and regex literals are all
  // recognised in one pass, and ${...} contents are stripped by the
  // same scanner recursively — so literal prose inside a NESTED
  // template ("day(s) ago", "Quarantine (move, don't delete)") can
  // never leak out as fake calls, an apostrophe in a comment ("don't")
  // can never start a string, and a // inside a regex (/^https?:\/\//)
  // is never read as a comment.
  const n = src.length;
  const isRegexStart = (j) => {
    let k = j - 1;
    while (k >= 0 && (src[k] === ' ' || src[k] === '\t')) k -= 1;
    if (k < 0) return true;
    const prev = src[k];
    if ('(=,:[!&|?{};'.includes(prev)) return true;
    if (/[\w$]/.test(prev)) {
      let w = k;
      while (w >= 0 && /[\w$]/.test(src[w])) w -= 1;
      return ['return', 'typeof', 'case', 'delete', 'void', 'in', 'of', 'new', 'instanceof', 'await', 'yield'].includes(src.slice(w + 1, k + 1));
    }
    return false;
  };
  function scan(i, inExpr) {
    let out = '';
    let depth = 0;
    while (i < n) {
      const c = src[i];
      const next = src[i + 1];
      if (inExpr && c === '{') { depth += 1; out += c; i += 1; continue; }
      if (inExpr && c === '}') {
        if (depth === 0) return [out, i + 1];
        depth -= 1; out += c; i += 1; continue;
      }
      if (c === '/' && next === '/') { while (i < n && src[i] !== '\n') i += 1; continue; }
      if (c === '/' && next === '*') {
        i += 2;
        while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
        i += 2; out += ' '; continue;
      }
      if (c === '/' && isRegexStart(i)) {
        i += 1;
        while (i < n && src[i] !== '/' && src[i] !== '\n') { if (src[i] === '\\') i += 1; i += 1; }
        while (i < n && /[a-z]/i.test(src[i])) i += 1;
        out += "''"; continue;
      }
      if (c === "'" || c === '"') {
        const q = c; i += 1;
        while (i < n && src[i] !== q) { if (src[i] === '\\') i += 1; i += 1; }
        i += 1; out += "''"; continue;
      }
      if (c === '`') {
        i += 1; out += '`';
        while (i < n && src[i] !== '`') {
          if (src[i] === '\\') { i += 2; continue; }
          if (src[i] === '$' && src[i + 1] === '{') {
            const [sub, ni] = scan(i + 2, true);
            out += '${' + sub + '}';
            i = ni; continue;
          }
          i += 1;
        }
        i += 1; out += '`'; continue;
      }
      out += c; i += 1;
    }
    return [out, i];
  }
  return scan(0, false)[0];
}
const code = stripCode(appSrc);
const defs = new Set();
for (const m of code.matchAll(/(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)/g)) {
  defs.add(m[1]);
  for (const p of m[2].split(',')) { const n = p.trim().split(/[\s=]/)[0]; if (n) defs.add(n); }
}
for (const m of code.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\()/g)) defs.add(m[1]);
for (const m of code.matchAll(/\(([^()]*)\)\s*=>/g)) {
  for (const p of m[1].split(',')) { const nm = p.trim().split(/[\s=]/)[0]; if (nm) defs.add(nm); }
}
for (const m of code.matchAll(/(?<![\w$])([A-Za-z_$][\w$]*)\s*=>/g)) defs.add(m[1]);
for (const m of code.matchAll(/window\.([A-Za-z_$][\w$]*)\s*=/g)) defs.add(m[1]);
// Names that are NOT local functions: JS/DOM/browser globals, and
// helpers provided by the preload bridge (window.bam.* is property
// access, not a bare call, so it never reaches this list).
const ALLOW = new Set([
  'parseInt', 'parseFloat', 'isNaN', 'isFinite', 'encodeURIComponent',
  'decodeURIComponent', 'setTimeout', 'clearTimeout', 'setInterval',
  'clearInterval', 'fetch', 'alert', 'confirm', 'prompt', 'require',
  'JSON', 'Math', 'Date', 'Promise', 'Array', 'Object', 'String', 'Number',
  'Boolean', 'RegExp', 'Error', 'Symbol', 'Map', 'Set', 'WeakMap', 'BigInt',
  'console', 'escape', 'unescape', 'eval', 'structuredClone',
  'requestAnimationFrame', 'cancelAnimationFrame',
  'queueMicrotask', 'btoa', 'atob', 'URL',
  'getComputedStyle', 'matchMedia',
]);
const calls = new Set();
for (const m of code.matchAll(/(?<![\w$.#'"`\/-])([A-Za-z_$][\w$]*)\s*\(/g)) {
  const name = m[1];
  if (name === 'function' || name === 'if' || name === 'for' || name === 'while'
    || name === 'switch' || name === 'catch' || name === 'return' || name === 'typeof'
    || name === 'await' || name === 'new' || name === 'else' || name === 'async'
    || name === 'var' || name === 'let' || name === 'const') continue;
  calls.add(name);
}
const missing = [...calls].filter((n) => !defs.has(n) && !ALLOW.has(n));
check('no called-but-undefined local function in app.js', missing.length === 0,
  missing.length ? 'missing: ' + missing.join(', ') : '');

// 3. Every si call in src/lib is wrapped in timedSi.
const libDir = path.join(root, 'src/lib');
const libFiles = fs.readdirSync(libDir).filter((f) => f.endsWith('.js'));
let wrapped = 0;
let unwrapped = [];
for (const f of libFiles) {
  const src = fs.readFileSync(path.join(libDir, f), 'utf8');
  const stripped = src
    .replace(/\/\*[\s\S]*?\*\//g, ' ') // block comments
    .replace(/(^|[^:'"`])\/\/.*$/gm, '$1'); // line comments
  for (const m of stripped.matchAll(/timedSi\(si\.(\w+)\(\)\)/g)) wrapped += 1;
  for (const m of stripped.matchAll(/(?<!timedSi\()si\.(\w+)\(\)/g)) {
    const name = m[1];
    if (name === 'time' || name === 'powerShellStart' || name === 'powerShellRelease') continue;
    unwrapped.push(`${f}: si.${name}()`);
  }
}
check('all si calls in src/lib wrapped in timedSi (45 expected)', wrapped === 45, `wrapped=${wrapped}`);
check('no unwrapped si call left (excl. sync si.time + shell lifecycle)', unwrapped.length === 0,
  unwrapped.length ? unwrapped.join('; ') : '');

// 4. telemetry exports timedSi + _debug; footer fails honestly.
const telSrc = fs.readFileSync(path.join(libDir, 'telemetry.js'), 'utf8');
check('telemetry.js exports timedSi', /^\s*timedSi,?\s*$/m.test(telSrc) && /module\.exports[\s\S]*timedSi/.test(telSrc));
check('telemetry.js exports _debug with siTimeouts counter', /siTimeouts/.test(telSrc) && /_debug/.test(telSrc));
check('footer catch sets "System info unavailable" instead of hanging',
  /\$\('#foot-os'\)\.textContent = 'System info unavailable'/.test(appSrc));
check('package.json version is 1.2.5',
  JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version === '1.2.5');

// ---------------------------------------------------------------- Part 2
console.log('Part 2 — live tests with a never-settling si layer (wedged shell)');
const si = require('systeminformation');
const telemetry = require(path.join(root, 'src/lib/telemetry.js'));
const lan = require(path.join(root, 'src/lib/lan.js'));

let unhandled = 0;
process.on('unhandledRejection', (e) => { unhandled += 1; console.error('  unhandled rejection:', e && e.message ? e.message : e); });

const HARD_MS = 5000;
function hardTimeout(promise, label) {
  return Promise.race([
    promise,
    new Promise((resolve, reject) => setTimeout(() => reject(new Error(`${label} did not settle within ${HARD_MS} ms — still wedged`)), HARD_MS)),
  ]);
}
const never = () => new Promise(() => {});
const orig = {};
for (const m of ['system', 'osInfo', 'cpu', 'currentLoad', 'networkStats', 'networkInterfaces', 'inetLatency', 'fsSize', 'diskLayout', 'mem', 'memLayout', 'battery', 'graphics', 'processes', 'cpuTemperature', 'wifiConnections', 'networkGatewayDefault']) {
  orig[m] = si[m];
  si[m] = never;
}

try {
  // A. getSystem settles despite a hung si layer, and the timeout fired.
  // All three reads fail, so getSystemFresh returns null (a failed read,
  // never cached) instead of hanging — the footer then shows "unknown".
  const before = telemetry._debug.siTimeouts;
  const sys = await hardTimeout(telemetry.getSystem(), 'getSystem (hung si)');
  check('getSystem() settles with hung si layer (footer path)', sys === null, `got ${JSON.stringify(sys)}`);
  check('si timeout counter fired', telemetry._debug.siTimeouts > before, `before=${before} after=${telemetry._debug.siTimeouts}`);

  // B. getOverview + getNetwork settle too.
  const ov = await hardTimeout(telemetry.getOverview(), 'getOverview (hung si)');
  check('getOverview() settles with hung si layer (dashboard tick path)', ov && typeof ov === 'object');
  const net = await hardTimeout(telemetry.getNetwork(), 'getNetwork (hung si)');
  check('getNetwork() settles with hung si layer (adapters path)', net && typeof net === 'object');
  check('getNetwork() reports unknown throughput, not 0', net.upBps === null && net.downBps === null);

  // C. Recovery: restore si, the next call returns real data (cache
  // did not pin the hung promise).
  si.system = async () => ({ manufacturer: 'TestCorp', model: 'TestBox', serial: 'X', uuid: 'Y' });
  si.osInfo = async () => ({ distro: 'Windows 11', release: '24H2', build: '26100', arch: 'x64', hostname: 'TEST-PC', uefi: true });
  si.cpu = async () => ({ manufacturer: 'TestChip', brand: 'Test CPU' });
  const sys2 = await hardTimeout(telemetry.getSystem(), 'getSystem (recovered si)');
  check('getSystem() recovers on the next call after the wedge', sys2 && sys2.os && sys2.os.distro === 'Windows 11',
    JSON.stringify(sys2 && sys2.os));
  check('getSystem() returns the recovered CPU brand', sys2.cpuBrand === 'TestChip Test CPU');

  // D. Healthy si calls are unaffected by the timeout wrapper.
  const t0 = Date.now();
  const sys3 = await hardTimeout(telemetry.getSystem(), 'getSystem (healthy si)');
  check('healthy getSystem() returns fast (<2 s) and correct', Date.now() - t0 < 2000 && sys3.os.distro === 'Windows 11');

  // E. lan.sweep / wifiSecurity settle with a hung si layer.
  si.networkInterfaces = never;
  si.networkGatewayDefault = never;
  si.wifiConnections = never;
  const sweep = await hardTimeout(lan.sweep(), 'lan.sweep (hung si)');
  check('lan.sweep() settles with hung si layer (Scan my network path)', sweep && typeof sweep === 'object');
  check('lan.sweep() reports no interface honestly', sweep.available === false);
  const wsec = await hardTimeout(lan.wifiSecurity(), 'lan.wifiSecurity (hung si)');
  check('lan.wifiSecurity() settles with hung si layer', wsec && typeof wsec === 'object');
  check('lan.wifiSecurity() reports unavailable, not a hang', wsec.available === false);
} finally {
  for (const [m, fn] of Object.entries(orig)) si[m] = fn;
}

check('no unhandled rejections during the live tests', unhandled === 0, `${unhandled} unhandled rejection(s)`);

console.log(`\n${pass} passed, ${fail} failed${failures.length ? ' — ' + failures.join('; ') : ''}`);
process.exit(fail ? 1 : 0);
