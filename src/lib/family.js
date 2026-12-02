'use strict';
/**
 * family.js — Family Shield.
 *
 * A view for multiple PCs: this PC (live, real data) plus other PCs the
 * user links. A linked PC starts as a MANUAL profile: name, owner,
 * notes, and a last-known status the user types in. It is labelled
 * "not connected" with the timestamp of the last update — BamBoost
 * NEVER fakes a remote PC's live data. Real remote status is a future
 * step; the manual profile is the honest first version.
 *
 * Plain-English status: each PC shows its score (if known), protection
 * status, and what needs attention in words a non-technical person can
 * understand.
 */

function plainStatus(pc) {
  if (pc.id === 'this-pc') return 'This PC — live data from BamBoost.';
  // M48: a real score of 0/100 is a score, not "no status" — the old
  // `!pc.lastKnown.score` check treated 0 as missing. Only a null
  // (or absent) score means no status yet.
  if (!pc.lastKnown || pc.lastKnown.score == null) return 'Not connected — no status yet. Add a last-known status below, or connect this PC later.';
  const parts = [];
  if (pc.lastKnown.score != null) parts.push(`Score ${pc.lastKnown.score}/100`);
  if (pc.lastKnown.protection) parts.push(pc.lastKnown.protection);
  if (pc.lastKnown.attention) parts.push(`Needs attention: ${pc.lastKnown.attention}`);
  const when = pc.lastKnown.at ? ` (last updated ${new Date(pc.lastKnown.at).toLocaleString()})` : '';
  return (parts.join(' · ') || 'No status recorded yet.') + when;
}

function defaultFamily() {
  return [
    { id: 'this-pc', name: 'This PC', owner: 'You', kind: 'local', notes: 'Live data from BamBoost on this computer.' },
    { id: 'grandma-pc', name: "Grandma's PC", owner: 'Grandma', kind: 'manual', notes: 'Manual profile for now — real remote status later. Never shown as live until it is actually connected.', lastKnown: null },
  ];
}

module.exports = { plainStatus, defaultFamily };
