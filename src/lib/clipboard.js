'use strict';
/**
 * clipboard.js — Clipboard Guardian.
 *
 * Watches for clipboard hijacking — the classic target is a crypto
 * wallet address silently swapped while you copy-paste.
 *
 * Honest limits, stated in the UI: Windows does not tell other apps
 * WHICH app read the clipboard, so BamBoost cannot name the thief with
 * certainty. What it CAN do, for real:
 *   - Watch the clipboard contents (Electron's clipboard API, polled).
 *   - Recognise when the clipboard holds something that looks like a
 *     crypto wallet address (BTC / ETH / LTC / SOL / XRP patterns) and
 *     warn you to verify it character-by-character before sending.
 *   - One-click "Clear clipboard".
 *
 * No wallet address is ever stored anywhere by this module — the
 * warning fires in the moment and nothing is kept. (Brody's decision,
 * 2026-11-25: NO wallet-address history saved at all.) A copied
 * password must never be mislabelled an address and written to disk,
 * so the patterns below only match when the whole clipboard IS an
 * address, and Solana addresses must decode to exactly 32 bytes.
 *
 * Attribution: when it can't name the app for certain, it says so
 * instead of guessing.
 */

const { clipboard } = require('electron');

// Every pattern is anchored to the whole clipboard: a wallet address is
// what you copied, not a substring of a longer string (a password that
// merely contains base58-looking characters must not match).
const PATTERNS = [
  { kind: 'Bitcoin', re: /^(bc1[qp][a-z0-9]{38,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/ },
  { kind: 'Ethereum', re: /^0x[a-fA-F0-9]{40}$/ },
  // Litecoin legacy addresses start with L and are base58 with NO space
  // (the old pattern's character class contained a literal space, so
  // "L <26 chars>" could match).
  { kind: 'Litecoin', re: /^(L[a-km-zA-HJ-NP-Z1-9]{26,33}|ltc1[qp][a-z0-9]{38,59})$/ },
  { kind: 'Solana', re: /^[1-9A-HJ-NP-Za-km-z]{32,44}$/ },
  { kind: 'XRP', re: /^r[0-9a-zA-Z]{24,34}$/ },
];

const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** Decode a base58 string to bytes, or null if it is not valid base58. */
function base58Decode(s) {
  const bytes = [];
  for (const ch of s) {
    const idx = B58_ALPHABET.indexOf(ch);
    if (idx < 0) return null;
    let carry = idx;
    for (let i = bytes.length - 1; i >= 0; i--) {
      const v = bytes[i] * 58 + carry;
      bytes[i] = v & 0xff;
      carry = v >> 8;
    }
    while (carry > 0) { bytes.unshift(carry & 0xff); carry >>= 8; }
  }
  let leading = 0;
  while (leading < s.length && s[leading] === '1') leading++;
  const out = Buffer.alloc(leading + bytes.length);
  Buffer.from(bytes).copy(out, leading);
  return out;
}

/**
 * A real Solana address is a 32-byte Ed25519 public key in base58
 * (32-44 characters). Any 32-44 character base58-like string is NOT
 * enough — that matched arbitrary copied passwords.
 */
function isSolanaAddress(s) {
  if (typeof s !== 'string' || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s)) return false;
  const decoded = base58Decode(s);
  return decoded !== null && decoded.length === 32;
}

function detectAddress(text) {
  if (!text || typeof text !== 'string') return null;
  const trimmed = text.trim();
  // Only flag it if the clipboard is (nearly) just the address.
  if (trimmed.length > 100) return null;
  for (const p of PATTERNS) {
    const m = p.re.exec(trimmed);
    if (!m) continue;
    if (p.kind === 'Solana' && !isSolanaAddress(m[0])) continue;
    return { kind: p.kind, address: m[0] };
  }
  return null;
}

function readText() {
  try { return clipboard.readText() || ''; } catch (e) { return ''; }
}

function clear() {
  try { clipboard.clear(); return { ok: true }; } catch (e) { return { ok: false, error: e.message }; }
}

module.exports = { detectAddress, readText, clear, isSolanaAddress, base58Decode };
