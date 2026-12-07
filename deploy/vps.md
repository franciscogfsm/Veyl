# Deploying Veyl on a small VPS

Target: Ubuntu 24.04, 2 vCPU, 1 GB RAM (+ swap), Docker. Tested sizing: an Azure B1ms-class VM.
This server runs the engine, the dashboard and Caddy on one address. (The dashboard can run on
Vercel instead; see step 3.)

Steady-state footprint: the engine is capped at 256 MB (`GOMEMLIMIT=200MiB`), the dashboard at 256 MB (it uses about 80 MB), Caddy at 128 MB,
and SQLite uses at most ~20 MB of page cache (4 MB per connection × 5). Detection state is
about 33 KB per active project in the synthetic scale benchmark, so 256 MB comfortably covers
a few thousand projects. Above that, raise `mem_limit` and `GOMEMLIMIT` together.

Outbound: the engine calls the Vercel API and, once a day, the crawler range files published by
Google, Bing, Apple, DuckDuckGo, OpenAI, Perplexity and Common Crawl.

## 1. Network and DNS

- Optional: create a DNS `A` record, e.g. `veyl.example.com`, pointing at the VM's public IP. Without
  one, the installer uses `<ip-with-dashes>.sslip.io`, a free hostname that resolves to the VM.
- In Azure, the VM's **Network Security Group** must allow inbound TCP 80 and 443 (and UDP 443 for HTTP/3).
  Keep SSH (22) limited to your IP. The engine port (8080) is never published.

## 2. Install and configure

```bash
curl -fsSL https://raw.githubusercontent.com/franciscogfsm/Veyl/main/scripts/install.sh | sh                          # free sslip.io hostname
curl -fsSL https://raw.githubusercontent.com/franciscogfsm/Veyl/main/scripts/install.sh | sh -s -- veyl.example.com   # your own domain
```

The script clones the repository to `~/veyl` (`VEYL_DIR` overrides it), adds a 2 GB swap file if the
VM has under 2 GB of RAM and no swap, installs Docker if it is missing, writes `.env` with a fresh
`VEYL_MASTER_KEYS`, builds the engine and dashboard images one at a time, starts everything and waits
until `https://<domain>/healthz` and `/login` answer. It ends by printing your login link.
An existing `.env` is never overwritten, and running the command again updates Veyl. From a checkout,
`./scripts/install.sh [domain]` does the same without cloning. To do it by hand instead:

```bash
cp .env.example .env
docker compose run --rm engine keygen     # paste the output into .env as VEYL_MASTER_KEYS
nano .env                                 # VEYL_API_DOMAIN, VEYL_APP_ORIGIN=https://<VEYL_API_DOMAIN>
docker compose build engine && docker compose build web && docker compose up -d
curl https://veyl.example.com/healthz     # {"status":"ok"}
```

**Back up `VEYL_MASTER_KEYS` somewhere safe.** Provider credentials in the database are
encrypted with it. Without it, a database backup cannot be used to reconnect projects.

## 3. Optional: dashboard on Vercel instead

The dashboard already runs on the server at `https://<domain>`. To host it on Vercel as well,
import the `web/` directory as a Vercel project and set:

```
NEXT_PUBLIC_VEYL_API_URL=https://api.example.com
NEXT_PUBLIC_SITE_URL=https://<your-project>.vercel.app
```

Then add the Vercel URL to `VEYL_APP_ORIGIN` on the server (comma-separated, keep `https://<domain>`)
and run `docker compose up -d`.

## 4. Create your account

Open `https://<domain>/login`. On a fresh install it asks you to create the owner account. With `VEYL_ALLOW_SIGNUP=first` (the
default), sign-up closes as soon as that first account exists. Set `true` for public sign-ups.

## 5. Data, backups and restore

Everything lives in the `veyl_data` Docker volume:

| Path | Contents |
|---|---|
| `/data/veyl.db` (+ `-wal`, `-shm`) | SQLite database, WAL mode |
| `/data/backups/veyl-<UTC>.db` | consistent snapshots (`VACUUM INTO`), newest `VEYL_BACKUP_KEEP` kept |

The engine writes a snapshot every `VEYL_BACKUP_EVERY` (default 24h). It applies retention
hourly: incidents are deleted after 30 days, IPs in closed incidents are pseudonymized after
7 days, audit entries are kept for 365 days, and expired sessions are removed.

```bash
# snapshot now (safe while running), then copy it off the VM
docker compose exec engine /veyl backup
docker compose cp engine:/data/backups ./veyl-backups

# restore: stop, replace the database, start
docker compose stop engine
docker run --rm -v veyl_veyl_data:/data -v "$PWD/veyl-backups:/b" alpine \
  sh -c 'rm -f /data/veyl.db-wal /data/veyl.db-shm && cp /b/<snapshot>.db /data/veyl.db && chown 65532:65532 /data/veyl.db'
docker compose start engine
```

(The volume name is `<directory>_veyl_data`; check with `docker volume ls`.)

Off-site copies are your responsibility: a nightly `docker compose cp` plus `rsync`/`azcopy`
from cron is enough.

## 6. Updates

```bash
git pull && docker compose up -d --build   # migrations run automatically on start
```

Schema migrations are versioned and applied in a transaction at startup. Take a snapshot
before upgrading across releases.

## 7. Operations

- Logs: `docker compose logs -f engine` (JSON; rotated at 3 × 10 MB).
- Health: `docker compose ps` (the engine health check pings the database).
- Metrics: `GET /metrics` (aggregate gauges only), not exposed by Caddy by default.
- Swap: keep the 2 GB swap. Steady state does not need it, but it absorbs `docker build` peaks.
  To avoid building on the VM, pull a prebuilt image instead: remove `build:` and run `docker compose pull`.
