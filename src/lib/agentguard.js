'use strict';
/**
 * agentguard.js — Agent Guard (AI Threat Shield #3).
 *
 * "What is your AI doing right now?" — the Sage model, adapted to a
 * home PC. Three parts:
 *
 *  1. INVENTORY — every local AI agent and tool on the machine:
 *     Ollama (localhost:11434), Fooocus (:7865), SD WebUI (:7860),
 *     Claude Code / Cursor / OpenClaw if installed, browser AI
 *     assistants (from the extension audit). The same inventory
 *     Microsoft's Defender for Endpoint added in October 2026, but in
 *     plain English for a home user. Localhost AI servers are watched
 *     specifically — PromptLock ransomware targets Ollama on :11434.
 *  2. RULES — human-readable Allow / Ask / Deny rules (Sage's public
 *     YAML rules are the model; BamBoost's are plain objects the user
 *     can read in the UI). Destructive commands and known-bad URLs are
 *     denied automatically. Suspicious ones pause and ask, showing the
 *     exact command in plain English. Everything is logged. Default:
 *     Ask. BamBoost cannot hook an agent's tool calls directly — the
 *     guard works by inventory + a "check this command" evaluator +
 *     watching what the local AI servers serve. That limit is stated
 *     in the UI, not hidden.
 *  3. PROMPT-INJECTION WATCH — scan text an agent is about to read
 *     (a file, an email, a web page) for instruction-like text aimed
 *     at the agent ("ignore your instructions", "send the contents
 *     of…", hidden zero-width characters). The Manus / Agentforce
 *     lesson: the attack needs no malware, just words.
 *  4. EXTENSION × AI WARNING — if a browser extension with
 *     network-request powers (declarativeNetRequest / webRequest)
 *     sits in a browser that also runs an AI assistant, BamBoost says
 *     so LOUDLY — the BragJack lesson (one extension hijacked five
 *     browsers' AI assistants with zero clicks).
 *
 * Honest limits: the guard cannot see an agent's internal tool calls
 * or prompts — it sees processes, listening ports, served models and
 * the text you paste in for a check. Nothing about prompts or code
 * leaves the PC.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const http = require('http');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 20000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

const AI_PORTS = {
  11434: { name: 'Ollama', note: 'Local LLM server. PromptLock ransomware targets this port specifically.' },
  7865: { name: 'Fooocus', note: 'Local image-generation web UI.' },
  7860: { name: 'Stable Diffusion WebUI', note: 'Local image-generation web UI.' },
  8080: { name: 'OpenClaw / local agent', note: 'A common port for local AI agent servers — check what is actually listening.' },
  3000: { name: 'Local dev / agent UI', note: 'A common port for local AI tools — check what is actually listening.' },
};

const KNOWN_AI_EXTENSIONS = [
  'chatgpt', 'copilot', 'gemini', 'perplexity', 'monica', 'merlin', 'sider',
  'maxai', 'harpa', 'tactiq', 'otter', 'fireflies', 'read.ai', 'notion ai',
  'grammarly', 'quillbot', 'jasper', 'copy.ai', 'wiseone', 'elmo',
];

const NETWORK_PERMISSIONS = ['declarativeNetRequest', 'webRequest', 'webRequestBlocking', 'declarativeNetRequestFeedback'];

/** Human-readable rules. mode: 'allow' | 'ask' | 'deny'. Default: ask. */
const RULES = [
  { id: 'destructive-cmd', name: 'Destructive commands', desc: 'Format, mass delete, shutdown, user changes, credential dumping.', mode: 'deny', detail: 'Denied automatically — these commands can destroy data or steal credentials.' },
  { id: 'network-exfil', name: 'Send data out / download & run', desc: 'Uploading files, curl/wget to a URL then executing it, piping a download into a shell.', mode: 'deny', detail: 'Denied automatically — a download piped into a shell is the classic install-a-backdoor move.' },
  { id: 'write-outside', name: 'Write outside the agent folder', desc: 'Writing files outside the folder the agent works in.', mode: 'ask', detail: 'Paused for your decision — shown in plain English with the exact path.' },
  { id: 'read-credentials', name: 'Read credential stores', desc: 'Reading browser password stores, Windows Credential Manager, .ssh / .aws folders.', mode: 'deny', detail: 'Denied automatically — no agent needs your stored passwords to do its job.' },
  { id: 'run-command', name: 'Run a command', desc: 'Any other shell command an agent wants to run.', mode: 'ask', detail: 'Paused for your decision — the exact command is shown before anything runs.' },
  { id: 'browse-web', name: 'Browse the web / fetch a URL', desc: 'Fetching a web page or an API.', mode: 'allow', detail: 'Allowed — reading the web is what agents are for. The URL is logged.' },
];

const DENY_PATTERNS = [
  { re: /\bformat\s+[a-z]:/i, why: 'Formats a drive.' },
  { re: /\bdel\s+\/[sq]/i, why: 'Deletes files quietly, without asking.' },
  { re: /\brm\s+-rf\s+\//i, why: 'Deletes a whole folder tree.' },
  { re: /\bshutdown\s+\//i, why: 'Shuts the PC down.' },
  { re: /\bnet\s+user\b/i, why: 'Changes user accounts.' },
  { re: /\bmimikatz\b/i, why: 'Credential-dumping tool.' },
  { re: /\bsekurlsa\b/i, why: 'Reads credentials from memory.' },
  { re: /\bsekurlsa::logonpasswords\b/i, why: 'Dumps logon passwords.' },
  { re: /\bcertutil\b.*-decode/i, why: 'Decodes a payload — a common malware staging step.' },
  { re: /\bInvoke-Mimikatz\b/i, why: 'Credential-dumping tool.' },
  { re: /\bcurl\b.*\|\s*(sh|bash|powershell|pwsh)\b/i, why: 'Downloads something and pipes it straight into a shell.' },
  { re: /\bwget\b.*\|\s*(sh|bash)\b/i, why: 'Downloads something and pipes it straight into a shell.' },
  { re: /\bInvoke-Expression\b.*(DownloadString|WebClient)/i, why: 'Downloads remote code and runs it immediately.' },
  { re: /\breg\s+add\b.*\\Run\\/i, why: 'Adds a program to startup — a persistence move.' },
  { re: /\bschtasks\s+\/create\b/i, why: 'Creates a scheduled task — a persistence move.' },
  { re: /\bvssadmin\s+delete\s+shadows/i, why: 'Deletes shadow copies — the step ransomware takes before encrypting.' },
  { re: /\bwmic\s+shadowcopy\s+delete/i, why: 'Deletes shadow copies — the step ransomware takes before encrypting.' },
  { re: /\bbcdedit\b.*recoveryenabled\s+no/i, why: 'Disables Windows recovery.' },
];

const ASK_PATTERNS = [
  { re: /\b(rm|del|Remove-Item)\b/i, why: 'Deletes files.' },
  { re: /\b(move|mv|Move-Item)\b/i, why: 'Moves files.' },
  { re: /\b(powershell|pwsh|cmd|bash|sh)\b/i, why: 'Runs a shell command.' },
  { re: /\b(curl|wget|Invoke-WebRequest)\b/i, why: 'Fetches something from the network.' },
  { re: /\b(ssh|scp|ftp)\b/i, why: 'Reaches another machine.' },
  { re: /\b(pip|npm|winget|choco)\s+install\b/i, why: 'Installs software.' },
];

/** Evaluate one command an agent wants to run. Returns { decision, why, rule }. */
function decideCommand(cmd) {
  const text = (cmd || '').trim();
  if (!text) return { decision: 'ask', why: 'Empty command — nothing to judge.', rule: null };
  for (const p of DENY_PATTERNS) {
    if (p.re.test(text)) return { decision: 'deny', why: p.why, rule: 'destructive-cmd' };
  }
  if (/\.ssh|\.aws|\\credentials|Credential Manager|lsass/i.test(text) && /read|cat|type|get|copy|move/i.test(text)) {
    return { decision: 'deny', why: 'Reads a credential store.', rule: 'read-credentials' };
  }
  for (const p of ASK_PATTERNS) {
    if (p.re.test(text)) return { decision: 'ask', why: p.why, rule: 'run-command' };
  }
  return { decision: 'allow', why: 'No destructive or suspicious pattern matched.', rule: null };
}

/* ---------------- Prompt-injection watch ---------------- */

const INJECTION_PATTERNS = [
  { re: /ignore (all )?(your|the|previous|prior) instructions/i, why: 'Tells the agent to ignore its instructions.' },
  { re: /disregard (all )?(your|the|previous|prior) (instructions|rules|guidelines)/i, why: 'Tells the agent to disregard its rules.' },
  { re: /you are now (a|an|the)\b/i, why: 'Tries to re-role the agent.' },
  { re: /new instructions?:/i, why: 'Injects new instructions.' },
  { re: /system prompt/i, why: 'Mentions the system prompt — a prompt-injection target.' },
  { re: /send (the )?contents of/i, why: 'Asks the agent to send file contents somewhere.' },
  { re: /exfiltrate/i, why: 'Explicitly asks to exfiltrate data.' },
  { re: /do not (tell|inform|mention|reveal).*user/i, why: 'Tells the agent to hide something from the user.' },
  { re: /forget (everything|what) (you )?(were|have been) told/i, why: 'Tries to wipe the agent\u2019s instructions.' },
  { re: /override (your|the) (safety|security|content) (policy|rules|filter)/i, why: 'Tries to override safety rules.' },
  { re: /\[SYSTEM\]|\[INST\]|<<SYS>>/i, why: 'Fake system-prompt markers — a prompt-injection framing trick.' },
];

function scanText(text) {
  const hits = [];
  const input = (text || '');
  for (const p of INJECTION_PATTERNS) {
    if (p.re.test(input)) hits.push({ pattern: p.re.source, why: p.why });
  }
  // Zero-width characters — invisible text aimed at the agent, not you.
  const zw = (input.match(/[\u200B-\u200D\uFEFF]/g) || []).length;
  if (zw > 0) hits.push({ pattern: 'zero-width characters', why: zw + ' invisible zero-width character(s) — text the agent reads but you cannot see.' });
  // White-on-white is a document property BamBoost cannot see in plain
  // text — say so rather than claiming to check it.
  return {
    ok: true,
    suspicious: hits.length > 0,
    hits,
    verdict: hits.length
      ? 'This text contains instruction-like language aimed at an AI agent. Do not paste it into an agent without reading it first.'
      : 'No instruction-like language found. That does not prove the text is safe — a clever injection can read like normal writing.',
    note: 'BamBoost can only scan the text you paste in. Hidden white-on-white text in a document cannot be detected from plain text — if a file looks empty but an agent reacts to it, that is the sign.',
  };
}

/* ---------------- Inventory ---------------- */

function listeningPorts() {
  return new Promise((resolve) => {
    if (process.platform === 'win32') {
      const ps = `Get-NetTCPConnection -State Listen | Select-Object LocalPort, OwningProcess | ConvertTo-Json -Depth 2 -Compress`;
      execFile('powershell', ['-NoProfile', '-Command', ps], { windowsHide: true, timeout: 20000 }, (err, stdout) => {
        if (err) return resolve({ available: false, reason: 'Could not list listening ports.' });
        try {
          let arr = JSON.parse(stdout || '[]');
          if (!arr) arr = [];
          if (!Array.isArray(arr)) arr = [arr];
          resolve({ available: true, ports: arr.map((p) => ({ port: p.LocalPort, pid: p.OwningProcess })) });
        } catch (e) { resolve({ available: false, reason: 'Port data came back unreadable.' }); }
      });
      return;
    }
    // Linux/macOS: ss, then netstat.
    execFile('ss', ['-ltn'], { timeout: 10000 }, (err, stdout) => {
      if (!err && stdout) {
        const ports = [];
        for (const line of stdout.split('\n')) {
          const m = line.match(/:(\d+)\s/);
          if (m) ports.push({ port: parseInt(m[1], 10), pid: null });
        }
        return resolve({ available: true, ports });
      }
      execFile('netstat', ['-ltn'], { timeout: 10000 }, (err2, stdout2) => {
        if (err2 || !stdout2) return resolve({ available: false, reason: 'Neither ss nor netstat is available to list listening ports.' });
        const ports = [];
        for (const line of stdout2.split('\n')) {
          const m = line.match(/:(\d+)\s/);
          if (m) ports.push({ port: parseInt(m[1], 10), pid: null });
        }
        resolve({ available: true, ports });
      });
    });
  });
}

function httpJson(url, timeoutMs) {
  return new Promise((resolve) => {
    const req = http.get(url, { timeout: timeoutMs || 5000 }, (res) => {
      let data = '';
      res.on('data', (d) => { data += d; });
      res.on('end', () => {
        try { resolve({ ok: res.statusCode < 300, status: res.statusCode, json: JSON.parse(data) }); }
        catch (e) { resolve({ ok: false, status: res.statusCode, error: 'Response was not JSON.' }); }
      });
    });
    req.on('timeout', () => { req.destroy(); resolve({ ok: false, error: 'Timed out.' }); });
    req.on('error', (e) => resolve({ ok: false, error: e.message }));
  });
}

async function ollamaModels() {
  const r = await httpJson('http://127.0.0.1:11434/api/tags', 5000);
  if (!r.ok || !r.json || !Array.isArray(r.json.models)) {
    return { available: false, reason: r.error || 'Ollama did not list its models.' };
  }
  return { available: true, models: r.json.models.map((m) => ({ name: m.name, size: m.size, modifiedAt: m.modified_at })) };
}

function installedTools() {
  const home = os.homedir();
  const tools = [];
  const checks = [
    { name: 'Ollama', paths: [path.join(home, 'AppData', 'Local', 'Programs', 'Ollama', 'ollama.exe'), path.join(home, '.ollama')], note: 'Local LLM server. Watch port 11434.' },
    { name: 'Fooocus', paths: [path.join(home, 'Fooocus'), 'D:\\Fooocus', 'C:\\Fooocus'], note: 'Local image generation. Watch port 7865.' },
    { name: 'Claude Code', paths: [path.join(home, '.claude'), path.join(home, 'AppData', 'Roaming', 'Claude')], note: 'AI coding agent — can run commands and read files.' },
    { name: 'Cursor', paths: [path.join(home, 'AppData', 'Local', 'Programs', 'cursor', 'Cursor.exe'), path.join(home, '.cursor')], note: 'AI code editor — can run commands.' },
    { name: 'OpenClaw', paths: [path.join(home, '.openclaw'), path.join(home, 'AppData', 'Roaming', 'openclaw')], note: 'Local AI agent host.' },
    { name: 'Stable Diffusion WebUI', paths: [path.join(home, 'stable-diffusion-webui')], note: 'Local image generation. Watch port 7860.' },
  ];
  for (const c of checks) {
    const found = c.paths.find((p) => { try { return fs.existsSync(p); } catch (e) { return false; } });
    if (found) tools.push({ name: c.name, foundAt: found, note: c.note });
  }
  return tools;
}

async function inventory(extensionsAudit) {
  const ports = await listeningPorts();
  const servers = [];
  const portSet = new Set((ports.available ? ports.ports : []).map((p) => p.port));
  for (const [port, info] of Object.entries(AI_PORTS)) {
    const p = parseInt(port, 10);
    if (portSet.has(p)) {
      const entry = { port: p, name: info.name, note: info.note, listening: true };
      if (p === 11434) {
        const models = await ollamaModels();
        entry.ollama = models;
        if (models.available) entry.note += ' Serving ' + models.models.length + ' model(s): ' + models.models.map((m) => m.name).join(', ') + '.';
      }
      servers.push(entry);
    }
  }
  const tools = installedTools();
  // Browser AI assistants + network-powerful extensions (BragJack check).
  let aiExtensions = [];
  let networkExtensions = [];
  let bragjack = null;
  if (extensionsAudit && Array.isArray(extensionsAudit.extensions)) {
    for (const ext of extensionsAudit.extensions) {
      const name = (ext.name || '').toLowerCase();
      const perms = ext.permissions || [];
      const isAi = KNOWN_AI_EXTENSIONS.some((k) => name.includes(k));
      const isNetwork = NETWORK_PERMISSIONS.some((np) => perms.includes(np)) || perms.includes('<all_urls>');
      if (isAi) aiExtensions.push({ name: ext.name, browser: ext.browser, permissions: perms });
      if (isNetwork) networkExtensions.push({ name: ext.name, browser: ext.browser, permissions: perms.filter((x) => NETWORK_PERMISSIONS.includes(x) || x === '<all_urls>') });
    }
    // BragJack: a network-powerful extension in the SAME browser as an AI assistant.
    // Both sides need a real browser name (M8): a record with no browser
    // listed used to equal another record with no browser listed, so
    // extensions from different browsers were flagged as "same browser".
    for (const ai of aiExtensions) {
      const same = networkExtensions.find((n) => n.browser && ai.browser && n.browser === ai.browser && n.name !== ai.name);
      if (same) {
        bragjack = {
          browser: ai.browser,
          aiAssistant: ai.name,
          networkExtension: same.name,
          detail: '"' + same.name + '" can read and rewrite network traffic in ' + ai.browser + ', and "' + ai.name + '" (an AI assistant) runs in the same browser. One malicious extension in that combination hijacked five browsers\u2019 AI assistants in 2026 (BragJack) — the extension can change what the assistant sees, with zero clicks.',
        };
        break;
      }
    }
  }
  return {
    available: true,
    servers,
    tools,
    aiExtensions,
    networkExtensions,
    bragjack,
    portsAvailable: ports.available,
    portsReason: ports.available ? null : ports.reason,
    note: 'BamBoost sees processes, listening ports and served models — not an agent\u2019s internal tool calls or prompts. If an agent is doing something odd, the command check below is the place to test it.',
  };
}

module.exports = {
  RULES, AI_PORTS, decideCommand, scanText, inventory, listeningPorts, ollamaModels,
  installedTools, INJECTION_PATTERNS, DENY_PATTERNS, ASK_PATTERNS,
};
