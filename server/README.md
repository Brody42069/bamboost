# BamBoost account server

The server behind BamBoost sign-in. The app works without it (local-only
accounts, stored on the PC), but the sign-in gate only becomes truly
enforceable once this server is live: with a public repo, local-only
auth can be bypassed by editing the source, so the plan / entitlement
must come from here, never from a local file.

## What it does

- `POST /auth/register` — create an account (name, date of birth, email, password)
- `POST /auth/login` — sign in, get a session token
- `POST /auth/verify` — check a session token is still valid
- `GET /account/me` — public profile for the signed-in user (Bearer token)
- `GET /account/plan` — the plan / entitlement, from the server

Passwords are hashed server-side with scrypt (per-user random salt,
N=16384, r=8, p=1, 64-byte key) and compared with `timingSafeEqual`.
Sessions are random 32-byte tokens, valid 30 days. Login is rate
limited in memory (5 failed attempts per email+IP per minute).

Storage is SQLite via Node's built-in `node:sqlite` — no native
modules, no separate database server to run.

## Run it locally

```bash
cd server
npm install
npm start
# listening on port 3000
```

Point the app at it in **Settings → Account → BamBoost account
server**, e.g. `http://localhost:3000` for a local test, or your
deployed URL. Leave the field empty and the app stays local-only.

## Deploy

### Railway (simplest)

1. Create a new Railway project from this repo (or push `server/` as its own repo).
2. Set the root directory to `server/` if deploying from the monorepo.
3. Set variables: `PORT` is provided by Railway automatically; set
   `DB_PATH` to a path on a **persistent volume** (e.g.
   `/data/bamboost-auth.db`) — without a volume, the SQLite file is
   lost on every redeploy.
4. Deploy. Copy the public URL into the app's Settings → Account server field.

### Render

1. New Web Service from this repo, root directory `server/`.
2. Build command `npm install`, start command `npm start`.
3. Add a persistent disk and set `DB_PATH` to a path on it (same
   warning as Railway: no disk, no surviving database).
4. Copy the service URL into the app.

### VPS (any Linux box with Node 22+)

```bash
git clone <repo> bamboost && cd bamboost/server
npm install --omit=dev
DB_PATH=/var/lib/bamboost/bamboost-auth.db PORT=3000 node index.js
```

Run it under `systemd` or `pm2` so it restarts. Put it behind
Caddy or nginx with HTTPS — **never expose the auth server over plain
HTTP on the public internet**: passwords and session tokens travel in
the requests, and HTTP lets anyone on the path read them.

## Environment variables

| Variable | Default | What it does |
|---|---|---|
| `PORT` | `3000` | Port to listen on. |
| `DB_PATH` | `server/bamboost-auth.db` | Where the SQLite database file lives. Must be on persistent storage in production. |

## Backups — do this

The whole database is one SQLite file. **Copy it daily.** A cron
job is enough:

```bash
# daily, e.g. 03:00 — keep 7 days
0 3 * * * cp /var/lib/bamboost/bamboost-auth.db /var/backups/bamboost/auth-$(date +\%F).db && ls -t /var/backups/bamboost/auth-*.db | tail -n +8 | xargs -r rm
```

Restoring is copying the file back while the server is stopped.
Test a restore at least once — a backup you have never restored is
a hope, not a backup.

## Honest gaps (not hidden)

- **No password-reset email yet.** There is no email provider. The
  app's fallback is the recovery key shown once at sign-up (local
  auth). Reset-by-email lands when an email provider is chosen.
- **No Google/GitHub sign-in yet.** No OAuth apps exist. Linked
  accounts stay empty until then.
- **No payments / plan upgrades.** Every account starts on `free`.
  Plan changes are an admin decision, not an endpoint.
- **Rate limiting is in-memory.** It resets on restart and does not
  share across instances. Good enough for one small server; if the
  server ever scales past one process, move it to shared storage.

## Tests

```bash
node ../scripts/test-auth.js
```

The server section spins up a temp instance on a test port with a
temp database file and exercises register / login / verify / me /
plan, plus wrong-password and bad-token rejection. Nothing in the
test touches the real database.
