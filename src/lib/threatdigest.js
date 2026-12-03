'use strict';
/**
 * threatdigest.js — Threat Intel Digest.
 *
 * A weekly plain-English summary of the threats that actually matter to
 * a home PC, built from BamBoost's own detections plus public data.
 *
 * Sources (first version):
 *   - BamBoost's own store: shield incidents, quarantined files,
 *     behavioral-shield stops, canary trips — the real history on
 *     THIS machine.
 *   - A small curated list of current, public, well-known threats
 *     (shipped with the app, updated with releases) — each labelled
 *     with its date and source, so nothing is presented as fresh news
 *     when it isn't.
 *
 * What it never does: invent "new threats this week" or claim a
 * generic feed. If there is no new intel, it says so — "nothing new
 * this week" is a valid digest.
 */

// Curated, dated, public intel. Update with each release; never invent.
const CURATED = [
  {
    date: '2026-11-20',
    title: 'Fake browser-update pop-ups are still the top infection route',
    detail: 'Pages that tell you to "update Chrome" with a downloaded file are not Chrome updates. Real Chrome updates happen inside the browser (Help → About). Never download a browser update from a web page.',
    source: 'Public security advisories, November 2026',
  },
  {
    date: '2026-11-18',
    title: 'Fake system processes remain a classic trick',
    detail: 'Malware still names itself svchost.exe or csrss.exe and hides in the wrong folder. BamShield checks the real path of every such process — that check is what catches it.',
    source: 'BamBoost ThreatDNA check',
  },
  {
    date: '2026-11-15',
    title: 'Clipboard-swapping malware targets crypto users',
    detail: 'Some malware watches your clipboard and swaps a wallet address you copied for the attacker\'s. Clipboard Guardian watches for exactly this. Always verify an address character-by-character before sending.',
    source: 'Public security advisories, November 2026',
  },
];

/**
 * Build the digest. `quarantinedCount` is the number of files in the
 * quarantine vault right now — the vault directory is the real source,
 * and there is no `quarantine` list in the store (the old code called a
 * `store.get()` that never existed, so every digest crashed). The
 * caller (main.js) counts the vault dir and passes it in; without it,
 * the count falls back to the engine threat log's quarantine actions
 * minus restores, which only covers engine quarantines.
 */
function digest(store, quarantinedCount) {
  // Count FIRST, then cut the list for display (M5): counting after
  // .slice(-20) made 200 incidents read as "20 shield incidents".
  const allIncidents = store.data.shieldIncidents || [];
  const incidents = allIncidents.slice(-20);
  const canaryTrips = (store.data.canaryTrips || []);
  let quarantined;
  if (typeof quarantinedCount === 'number') {
    quarantined = quarantinedCount;
  } else {
    const log = store.data.engineThreatLog || [];
    quarantined = Math.max(0,
      log.filter((e) => e.action === 'quarantined').length
      - log.filter((e) => e.action === 'restored').length);
  }
  const myActivity = {
    incidents: allIncidents.length,
    quarantined,
    canaryTrips: canaryTrips.length,
    lastIncident: incidents.length ? incidents[incidents.length - 1].ts : null,
  };
  const verdict = myActivity.incidents === 0 && myActivity.quarantined === 0 && myActivity.canaryTrips === 0
    ? 'Nothing has attacked this PC in the recorded history. That is the honest report — not a promise that nothing ever will.'
    : `${myActivity.incidents} shield incident(s), ${myActivity.quarantined} file(s) quarantined, ${myActivity.canaryTrips} canary trip(s) in the recorded history. Details are on the Security page.`;
  return { generatedAt: new Date().toISOString(), curated: CURATED, myActivity, verdict };
}

module.exports = { digest, CURATED };
