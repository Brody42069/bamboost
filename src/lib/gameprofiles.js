'use strict';
/**
 * gameprofiles.js — Per-game boost profiles (Control Centre:
 * perGameProfiles).
 *
 * A profile remembers, for one identified game, which of BamBoost's
 * REAL boost knobs to apply while that game is in the foreground —
 * nothing is invented:
 *   - powerPlanGuid: switch the Windows power plan (the same
 *     `powercfg /setactive` mechanism as per-app power profiles).
 *   - batteryPlanGuid: the plan to use instead when the PC is on
 *     battery (F3 idea 4). Only ever applied when the profile carries
 *     one AND the PC is actually on battery — never switched
 *     speculatively, and never without the profile saying so.
 *   - boost: run Gaming Boost (suspend / deprioritise background
 *     processes, game exe excluded) while the game is in front.
 *
 * One-click save (F3 idea 1): `saveFromBoost()` builds a profile from
 * the current boost settings — Boost on + the currently active power
 * plan — for the game behind a library "Boost for this game" click.
 *
 * Suggestions (F3 idea 2): `suggestProfiles()` counts manual boosts
 * in the game records and suggests saving a profile after 2+ manual
 * boosts of the same game. A suggestion is only ever a suggestion —
 * it never creates a profile, and a dismissed game is never
 * suggested again.
 *
 * Game identity comes ONLY from games.identifyGame — a process BamBoost
 * cannot identify never gets a profile, and a profile is keyed by the
 * game's display name, so it can never leak onto another game.
 *
 * This module is settings-free and takes explicit args, so it is
 * testable: the toggle checks live at the IPC / game-detection-loop
 * layer in main.js (perGameProfiles, plus the master gates —
 * powerPlanSwitching for the plan knob, gamingBoost for the boost knob).
 * The lib never shells out itself; the caller injects the real
 * plan/boost functions as `deps`.
 */

const { KNOWN_GAMES } = require('./games');

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// A profile is suggested after this many manual boosts of the same
// game (F3 idea 2). Two is the low end of "2–3" — the suggestion is
// cheap to dismiss and never auto-creates anything.
const SUGGEST_MIN_BOOSTS = 2;
// A shown suggestion is not shown again for this long (days), unless
// the game is boosted again past the threshold — the count check runs
// on the records, so a fresh boost after the cooldown re-qualifies it.
const SUGGEST_COOLDOWN_DAYS = 7;

function suggestionState(store) {
  if (!store.data.gameProfileSuggestions || typeof store.data.gameProfileSuggestions !== 'object') {
    store.data.gameProfileSuggestions = { dismissed: {}, lastShown: {} };
  }
  const st = store.data.gameProfileSuggestions;
  if (!st.dismissed || typeof st.dismissed !== 'object') st.dismissed = {};
  if (!st.lastShown || typeof st.lastShown !== 'object') st.lastShown = {};
  return st;
}

/** Reverse lookup: display name -> exe, from the known-games table. */
function exeForGame(game) {
  if (!game) return null;
  const name = String(game).toLowerCase();
  const exe = Object.keys(KNOWN_GAMES).find((e) => (KNOWN_GAMES[e] || '').toLowerCase() === name);
  return exe ? exe.toLowerCase() : null;
}

function list(store) {
  return store.data.gameProfiles || [];
}

function get(store, game) {
  if (!game) return null;
  const name = String(game).toLowerCase();
  return list(store).find((p) => (p.game || '').toLowerCase() === name) || null;
}

/**
 * Validate a profile before it is saved. A profile that sets neither
 * knob does nothing, so it is rejected plainly instead of saved as a
 * dead row.
 */
function validate(profile) {
  if (!profile || typeof profile !== 'object') return { ok: false, error: 'No profile given.' };
  if (!profile.game || typeof profile.game !== 'string' || !profile.game.trim()) {
    return { ok: false, error: 'A profile needs a game name — only a game BamBoost identified can have one.' };
  }
  if (!profile.exe || typeof profile.exe !== 'string' || !/\.exe$/i.test(profile.exe.trim())) {
    return { ok: false, error: 'A profile needs the game exe (e.g. cs2.exe) so BamBoost knows what to watch for.' };
  }
  if (profile.powerPlanGuid != null && profile.powerPlanGuid !== '' && !GUID_RE.test(profile.powerPlanGuid)) {
    return { ok: false, error: `That is not a valid power-plan GUID: ${String(profile.powerPlanGuid)}. Pick a plan from the list instead of typing one.` };
  }
  if (profile.batteryPlanGuid != null && profile.batteryPlanGuid !== '' && !GUID_RE.test(profile.batteryPlanGuid)) {
    return { ok: false, error: `That is not a valid battery-plan GUID: ${String(profile.batteryPlanGuid)}. Pick a plan from the list instead of typing one.` };
  }
  if (profile.boost !== undefined && typeof profile.boost !== 'boolean') {
    return { ok: false, error: 'boost must be true or false.' };
  }
  // A battery-only profile still does something — on battery. On mains
  // power it does nothing, and apply() says so instead of pretending.
  if (!profile.boost && !profile.powerPlanGuid && !profile.batteryPlanGuid) {
    return { ok: false, error: 'A profile has to do something — turn on Boost Mode, pick a power plan, or both.' };
  }
  return { ok: true };
}

/** Save (insert or replace, keyed by game name) a validated profile. */
function save(store, profile) {
  const v = validate(profile);
  if (!v.ok) return v;
  const now = new Date().toISOString();
  const clean = {
    game: profile.game.trim(),
    exe: profile.exe.trim().toLowerCase(),
    powerPlanGuid: profile.powerPlanGuid || null,
    powerPlanName: profile.powerPlanName || null,
    batteryPlanGuid: profile.batteryPlanGuid || null,
    batteryPlanName: profile.batteryPlanName || null,
    boost: !!profile.boost,
    createdAt: null,
    updatedAt: now,
    lastAppliedAt: null,
    applies: 0,
  };
  const profiles = list(store);
  const existing = profiles.find((p) => (p.game || '').toLowerCase() === clean.game.toLowerCase());
  if (existing) {
    clean.createdAt = existing.createdAt || now;
    clean.lastAppliedAt = existing.lastAppliedAt || null;
    clean.applies = existing.applies || 0;
    // The save form does not (yet) carry a battery plan — an update
    // that says nothing about it keeps the saved one, so editing a
    // profile in the old form cannot silently wipe its battery plan.
    // Pass batteryPlanGuid: null explicitly to clear it.
    if (profile.batteryPlanGuid === undefined && profile.batteryPlanName === undefined) {
      clean.batteryPlanGuid = existing.batteryPlanGuid || null;
      clean.batteryPlanName = existing.batteryPlanName || null;
    }
    Object.assign(existing, clean);
  } else {
    clean.createdAt = now;
    profiles.push(clean);
  }
  store.data.gameProfiles = profiles;
  store.save();
  return { ok: true, profile: clean };
}

/** Delete a profile by game name. Removing it never touches a live boost. */
function remove(store, game) {
  if (!game) return { ok: false, error: 'No game given.' };
  const before = list(store).length;
  store.data.gameProfiles = list(store).filter((p) => (p.game || '').toLowerCase() !== String(game).toLowerCase());
  if (store.data.gameProfiles.length === before) return { ok: false, error: `No profile saved for ${game}.` };
  store.save();
  return { ok: true };
}

/**
 * One-click profile save (F3 idea 1): build a profile from the
 * current boost settings for the game behind a library "Boost for
 * this game" click.
 *
 * input: { game, exe?, currentPlanGuid?, currentPlanName? }
 *   - exe: the game exe when the caller knows it; otherwise resolved
 *     from the known-games table by display name.
 *   - currentPlanGuid/currentPlanName: the power plan active right
 *     now (the caller reads it via powerprofiles.activePlan()) —
 *     the profile remembers "use this plan for this game". When the
 *     caller could not read a plan, the profile is boost-only, which
 *     still validates.
 * The profile always has boost on — that is what the button just did.
 * If the game already has a profile this refuses instead of silently
 * overwriting it; edit the saved profile in the Gaming page form.
 * Returns save()'s result, plus { created: true } on success.
 */
function saveFromBoost(store, input) {
  if (!input || !input.game || typeof input.game !== 'string' || !input.game.trim()) {
    return { ok: false, error: 'A profile needs a game name — only a game BamBoost identified can have one.' };
  }
  const game = input.game.trim();
  if (get(store, game)) {
    return { ok: false, error: `${game} already has a profile — edit it in the Gaming page instead of saving over it.` };
  }
  const exe = (input.exe && String(input.exe).trim()) || exeForGame(game);
  if (!exe || !/\.exe$/i.test(exe)) {
    return { ok: false, error: `BamBoost could not find the exe for ${game}, so it cannot watch for it. Save the profile from the Gaming page form, where you can type the exe.` };
  }
  const res = save(store, {
    game,
    exe,
    powerPlanGuid: input.currentPlanGuid || null,
    powerPlanName: input.currentPlanName || null,
    boost: true,
  });
  if (!res.ok) return res;
  return { ...res, created: true };
}

/**
 * Profile suggestions (F3 idea 2): after 2+ manual boosts of the same
 * game (counted from the real game records — store.data.gameRecords),
 * suggest saving it as a profile.
 *
 * records: the game records (defaults to store.data.gameRecords).
 * opts: { minBoosts = 2, cooldownDays = 7 }.
 * Returns [{ game, boosts, lastBoostAt, exe }] — a suggestion only.
 * It never creates a profile. A game is skipped when it already has
 * a profile, when the user dismissed the suggestion, or when the same
 * suggestion was shown within the cooldown. The caller shows the
 * suggestion and calls markSuggested() when it does; dismissSuggestion()
 * when the user says no.
 */
function suggestProfiles(store, records, opts) {
  const recs = Array.isArray(records) ? records : (store.data.gameRecords || []);
  const minBoosts = (opts && opts.minBoosts) || SUGGEST_MIN_BOOSTS;
  const cooldownDays = (opts && opts.cooldownDays) || SUGGEST_COOLDOWN_DAYS;
  const st = suggestionState(store);
  const byGame = new Map();
  for (const r of recs) {
    if (!r || !r.game) continue;
    const key = String(r.game).toLowerCase();
    const entry = byGame.get(key) || { game: String(r.game), boosts: 0, lastBoostAt: null };
    entry.boosts += 1;
    if (r.at && (!entry.lastBoostAt || r.at > entry.lastBoostAt)) entry.lastBoostAt = r.at;
    byGame.set(key, entry);
  }
  const out = [];
  const nowMs = Date.now();
  for (const entry of byGame.values()) {
    if (entry.boosts < minBoosts) continue;
    if (get(store, entry.game)) continue; // already has a profile
    if (st.dismissed[entry.game.toLowerCase()]) continue;
    const lastShown = st.lastShown[entry.game.toLowerCase()];
    if (lastShown && nowMs - new Date(lastShown).getTime() < cooldownDays * 24 * 3600 * 1000) continue;
    out.push({ game: entry.game, boosts: entry.boosts, lastBoostAt: entry.lastBoostAt, exe: exeForGame(entry.game) });
  }
  out.sort((a, b) => b.boosts - a.boosts);
  return out;
}

/** Record that a suggestion was shown, starting the cooldown. */
function markSuggested(store, game) {
  if (!game) return;
  suggestionState(store).lastShown[String(game).toLowerCase()] = new Date().toISOString();
  store.save();
}

/** The user said no to a suggestion — never suggest that game again. */
function dismissSuggestion(store, game) {
  if (!game) return;
  suggestionState(store).dismissed[String(game).toLowerCase()] = new Date().toISOString();
  store.save();
}

/**
 * Apply a profile when its game reaches the foreground.
 *
 * deps: {
 *   activePlan: async () => { guid, name } | null   (current plan, for restore),
 *   setPlan: async (guid) => { ok, error? },        (powerprofiles.setActive),
 *   startBoost: async (processList, foregroundNames) => { targets, count },
 *   processList: [...],        // only needed when profile.boost is on
 *   manualBoostActive: bool,   // store.data.boost.active — a hand-started
 *                              // Boost Mode is never disturbed by a profile
 *   battery: { onBattery: bool | null },
 *                              // F3 idea 4 — true = on battery, false =
 *                              // on mains, null/undefined = could not be
 *                              // read. When the profile carries a battery
 *                              // plan AND the PC is on battery, that plan
 *                              // is used instead of the main plan. The
 *                              // battery plan is NEVER applied on mains
 *                              // power, and never applied when the battery
 *                              // state could not be read — in both cases
 *                              // the main plan is used and the reason is
 *                              // reported in `skipped`.
 * }
 * Returns { applied: { plan, boost }, skipped: [reasons] } — each knob
 * reports exactly what it did, or why it did not.
 */
async function apply(store, profile, deps) {
  const applied = { plan: null, boost: null };
  const skipped = [];
  if (!profile) return { applied, skipped: ['No profile for this game.'] };
  if (!deps) return { applied, skipped: ['No boost functions were provided — nothing was applied.'] };

  // Which plan, if any: the battery plan wins only on battery.
  const onBattery = deps.battery && typeof deps.battery.onBattery === 'boolean' ? deps.battery.onBattery : null;
  let planGuid = profile.powerPlanGuid || null;
  let planName = profile.powerPlanName || null;
  let planIsBattery = false;
  if (profile.batteryPlanGuid && onBattery === true) {
    planGuid = profile.batteryPlanGuid;
    planName = profile.batteryPlanName || null;
    planIsBattery = true;
  } else if (profile.batteryPlanGuid && onBattery === null) {
    skipped.push('Battery state could not be read — the battery plan was not used; the usual plan applies instead.');
  }
  if (planGuid) {
    try {
      const current = deps.activePlan ? await deps.activePlan() : null;
      if (current && current.guid && current.guid.toLowerCase() === planGuid.toLowerCase()) {
        applied.plan = { guid: planGuid, name: planName, battery: planIsBattery, note: 'That plan was already active.' };
      } else {
        if (current && current.guid) store.data.gameProfilePreviousPlan = current.guid;
        const res = await deps.setPlan(planGuid);
        if (res && res.ok) {
          applied.plan = { guid: planGuid, name: planName, battery: planIsBattery };
        } else {
          skipped.push(`Power plan could not be switched: ${(res && res.error) || 'unknown error'}.`);
        }
      }
    } catch (e) {
      skipped.push(`Power plan could not be switched: ${e.message}`);
    }
  } else if (profile.batteryPlanGuid && onBattery === false) {
    // Battery-only profile, on mains power: the plan knob genuinely
    // does nothing right now. Boost (if on) still applies below.
    skipped.push('On mains power — the battery plan only applies on battery, so no plan was switched.');
  }

  if (profile.boost) {
    if (deps.manualBoostActive) {
      skipped.push('Boost Mode is already on (started by hand) — the game profile left it alone.');
    } else if (store.data.gameBoost && store.data.gameBoost.active) {
      skipped.push('A game-profile boost is already running.');
    } else {
      try {
        const res = await deps.startBoost(deps.processList || [], [profile.exe]);
        store.data.gameBoost = {
          active: true, game: profile.game,
          pausedPids: res.targets || [], startedAt: new Date().toISOString(),
        };
        applied.boost = { count: res.count || 0, suspended: (res.targets || []).filter((t) => t.method === 'suspended').length, lowered: (res.targets || []).filter((t) => t.method === 'priority-lowered').length };
      } catch (e) {
        skipped.push(`Boost Mode could not start: ${e.message}`);
      }
    }
  }

  if (applied.plan || applied.boost) {
    // Update the STORED profile, not the object passed in — the caller
    // may pass a gate-filtered copy (e.g. with a knob blanked by its
    // master toggle), and the counts belong to the saved profile.
    const stored = get(store, profile.game);
    if (stored) {
      stored.applies = (stored.applies || 0) + 1;
      stored.lastAppliedAt = new Date().toISOString();
    }
  }
  store.save();
  return { applied, skipped };
}

/**
 * Restore what a profile changed when its game leaves the foreground:
 * the previous power plan goes back, and a profile-started boost is
 * stopped (its processes resumed). A hand-started Boost Mode is never
 * stopped here. Safe to call when nothing is applied — it is a no-op.
 *
 * deps: { setPlan: async (guid) => ({ ok }), stopBoost: async (pausedPids) => [...] }
 */
async function restore(store, deps) {
  const restored = { plan: null, boost: null };
  const gameBoost = store.data.gameBoost;
  if (gameBoost && gameBoost.active) {
    try {
      const res = deps && deps.stopBoost ? await deps.stopBoost(gameBoost.pausedPids || []) : [];
      restored.boost = { game: gameBoost.game, restored: (res || []).filter((r) => r.restored).length, of: (res || []).length };
    } catch (e) {
      restored.boost = { game: gameBoost.game, restored: 0, of: (gameBoost.pausedPids || []).length, error: e.message };
    }
    store.data.gameBoost = { active: false, game: null, pausedPids: [], startedAt: null };
  }
  if (store.data.gameProfilePreviousPlan) {
    const guid = store.data.gameProfilePreviousPlan;
    store.data.gameProfilePreviousPlan = null;
    try {
      const res = deps && deps.setPlan ? await deps.setPlan(guid) : null;
      restored.plan = { guid, ok: !!(res && res.ok) };
    } catch (e) {
      restored.plan = { guid, ok: false, error: e.message };
    }
  }
  store.save();
  return restored;
}

module.exports = {
  list, get, validate, save, remove, apply, restore,
  saveFromBoost, suggestProfiles, markSuggested, dismissSuggestion,
  exeForGame, SUGGEST_MIN_BOOSTS, SUGGEST_COOLDOWN_DAYS,
};
