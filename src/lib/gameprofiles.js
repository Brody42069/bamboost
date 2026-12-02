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
 *   - boost: run Gaming Boost (suspend / deprioritise background
 *     processes, game exe excluded) while the game is in front.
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

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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
  if (profile.boost !== undefined && typeof profile.boost !== 'boolean') {
    return { ok: false, error: 'boost must be true or false.' };
  }
  if (!profile.boost && !profile.powerPlanGuid) {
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
 * Apply a profile when its game reaches the foreground.
 *
 * deps: {
 *   activePlan: async () => { guid, name } | null   (current plan, for restore),
 *   setPlan: async (guid) => { ok, error? },        (powerprofiles.setActive),
 *   startBoost: async (processList, foregroundNames) => { targets, count },
 *   processList: [...],        // only needed when profile.boost is on
 *   manualBoostActive: bool,   // store.data.boost.active — a hand-started
 *                              // Boost Mode is never disturbed by a profile
 * }
 * Returns { applied: { plan, boost }, skipped: [reasons] } — each knob
 * reports exactly what it did, or why it did not.
 */
async function apply(store, profile, deps) {
  const applied = { plan: null, boost: null };
  const skipped = [];
  if (!profile) return { applied, skipped: ['No profile for this game.'] };
  if (!deps) return { applied, skipped: ['No boost functions were provided — nothing was applied.'] };

  if (profile.powerPlanGuid) {
    try {
      const current = deps.activePlan ? await deps.activePlan() : null;
      if (current && current.guid && current.guid.toLowerCase() === profile.powerPlanGuid.toLowerCase()) {
        applied.plan = { guid: profile.powerPlanGuid, name: profile.powerPlanName, note: 'That plan was already active.' };
      } else {
        if (current && current.guid) store.data.gameProfilePreviousPlan = current.guid;
        const res = await deps.setPlan(profile.powerPlanGuid);
        if (res && res.ok) {
          applied.plan = { guid: profile.powerPlanGuid, name: profile.powerPlanName };
        } else {
          skipped.push(`Power plan could not be switched: ${(res && res.error) || 'unknown error'}.`);
        }
      }
    } catch (e) {
      skipped.push(`Power plan could not be switched: ${e.message}`);
    }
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

module.exports = { list, get, validate, save, remove, apply, restore };
