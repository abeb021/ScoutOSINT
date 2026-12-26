# ScoutOSINT deployment templates

These files are cross-platform templates and contain no secrets. Replace
placeholder paths (`/home/YOU`, `%h/projects/scout-osint`, `C:\Users\YOU`, etc.)
before installing.

## Scheduler summary

| Platform | Preferred | Fallback |
| --- | --- | --- |
| Linux | systemd user service (`deploy/systemd/scout.service`) | cron (`deploy/cron/scout-watchlist.cron`) |
| Windows | Task Scheduler at logon (`deploy/windows/register-scout-task.ps1`) | run `serve-scout.ps1` manually |

All platforms use the same built-in watchlist scheduler. Set
`SCOUT_WATCHLIST_INTERVAL_SECONDS` to a positive number of seconds to enable the
in-process due-watchlist loop while the service is running; unset or `0`
disables it. The built-in scheduler is preferred over external cron because it
runs under the service's data lock and uses the same opt-in notifier
configuration.

Scout holds an exclusive advisory `flock` for a data directory while a service
or maintenance command is active, anchored to the shared data directory at
`<data_dir>/.scout-lock` (mode `0600`, opened relative to a no-follow directory
descriptor with `O_CLOEXEC`/`O_NOFOLLOW`). Because the lock lives on the data
directory filesystem rather than `/tmp`, it remains shared across `TMPDIR`
changes, systemd `PrivateTmp`, bind mounts (for example host `./scout-data` vs
container `/data`), and path aliases. Before the data directory exists, a
pre-creation lock is held in a stable highest existing same-filesystem
writable/searchable ancestor (ignoring descendant ownership so a root-owned
writable directory such as `/tmp` stays the anchor) and
handed off gap-free to the in-directory lock once created, so newly created
intermediate parent directories cannot split ownership. Keep only one live service per
data directory: a second `serve`/`init`/`prune` or standalone
`backup`/`restore`/`encrypt`/`decrypt`/`verify` refuses cleanly rather than
racing writes or recovery. Stop the service before running standalone maintenance
commands when using systemd, Task Scheduler, or cron. Live backups snapshot case
databases through the SQLite backup API and exclude/reject SQLite sidecars;
restore validates staged databases and rolls back disk/service state on reload
failure.

## Environment variables

Local runtime:

- `SCOUT_DATA_DIR` — local data directory (default `~/.local/share/scout`).
- `SCOUT_MCP_CONFIG` — optional explicit MCP server config path.
- `SCOUT_ALLOWED_HOSTS` — comma-separated Host header allowlist (local default
  `localhost,127.0.0.1,[::1]`; wildcard `*` is rejected/ignored, Host validation
  stays enabled).
- `SCOUT_WATCHLIST_INTERVAL_SECONDS` — opt-in built-in watchlist scheduler tick
  interval in seconds (also `0`/unset = disabled).
- `SCOUT_API_TOKEN` — optional API token override; otherwise a local token file
  is created under the data directory.
- `SCOUT_ALLOW_REMOTE_UI` / `--allow-remote-ui` — explicit opt-in required for
  non-loopback binding; off by default because the served page embeds the local
  owner token. Keep loopback only unless behind SSH tunneling, Tailscale ACLs,
  or an authenticated reverse proxy. The Docker image binds `0.0.0.0` inside the
  container and requires `SCOUT_ALLOW_REMOTE_UI=1` (set by `docker-compose.yml`,
  which publishes only `127.0.0.1:8765`).

Opt-in contentless watchlist notifications (all optional; Telegram takes
priority over SMTP when completely configured):

- Telegram: `SCOUT_NOTIFY_TELEGRAM_BOT_TOKEN`,
  `SCOUT_NOTIFY_TELEGRAM_CHAT_ID`.
- SMTP: `SCOUT_NOTIFY_SMTP_HOST`, `SCOUT_NOTIFY_SMTP_FROM`,
  `SCOUT_NOTIFY_SMTP_TO`, and optional `SCOUT_NOTIFY_SMTP_USER`,
  `SCOUT_NOTIFY_SMTP_PASSWORD`, `SCOUT_NOTIFY_SMTP_PORT` (default `25`).
  Port `465` uses implicit TLS (`SMTP_SSL`); all other ports (including `25`
  and `587`) require a successful STARTTLS handshake before credentials or
  message content are sent. Failed STARTTLS aborts the notification safely.

Notification text is always limited to `<target> changed — open Scout to review`;
no questions, findings, evidence, reports, or watchlist content are sent. Never
commit credentials or `.env` files.

## File permissions and secrets

The systemd unit reads `~/.config/scout/env` via `EnvironmentFile=`. Restrict the
directory and file before putting any token or password in it:

```bash
mkdir -p ~/.config/scout
chmod 700 ~/.config/scout
install -m 600 /dev/null ~/.config/scout/env
# edit ~/.config/scout/env with owner-only permissions
```

Keep the containing directory `0700` and the env file `0600`; the service unit
also sets `UMask=0077` so runtime data, logs, and token files stay owner-only.
Never commit env files or credentials. On Windows, restrict `.env` with `icacls`
as shown in `deploy/windows/README.md`.

## Docker hardening and reproducibility

- `Dockerfile` pins the `python:3.12-slim` base image and the `uv` build image to
  registry digests, installs dependencies from `uv.lock` via
  `uv sync --frozen --no-dev`, separates the dependency layer from the source
  copy, runs as non-root UID `10001`, and defines a `HEALTHCHECK` against
  `/api/health`. The container command binds `0.0.0.0` inside the container, so
  non-loopback serving requires explicit opt-in via `SCOUT_ALLOW_REMOTE_UI=1` or
  `--allow-remote-ui` (the UI embeds the local owner token). `docker-compose.yml`
  sets `SCOUT_ALLOW_REMOTE_UI=1` while publishing only `127.0.0.1:8765`; keep
  host publishing restricted to loopback or place remote access behind SSH
  tunneling/Tailscale/an authenticated reverse proxy. Custom container commands
  binding beyond loopback must pass `--allow-remote-ui` or set
  `SCOUT_ALLOW_REMOTE_UI=1`.
- `docker-compose.yml` binds only `127.0.0.1:8765`, runs with a read-only root
  filesystem, a 512 MB `noexec,nosuid,nodev` `/tmp` tmpfs (sized for bounded
  64 MB spooled request/backup/restore/export temp files), `cap_drop: ["ALL"]`,
  `no-new-privileges:true`, PID/memory/CPU limits, and bounded `json-file` log
  rotation (`10m` x 3). Keep model/provider secrets in environment variables or
  an untracked env file, never in the compose file.
- The bind-mounted `./scout-data` directory must be writable by UID `10001` in
  the container (for example `sudo chown -R 10001:10001 ./scout-data`) or use a
  named volume instead.
- CI pins every GitHub Action `uses:` reference to a full 40-character commit
  SHA, verifies `uv.lock` with `uv lock --check`, sets up Node.js before pytest
  (so static/JS checks never silently skip), runs a single pytest suite that
  includes static/forbidden-substring tests, and runs the JavaScript
  syntax/module/unit checks. Container smoke passes `SCOUT_ALLOW_REMOTE_UI=1`
  explicitly while publishing only loopback; `/api/health` returns 503 when
  degraded/unready, so health-gated deployment checks should wait for 200.

## Platform guides

- Linux systemd (preferred): `deploy/systemd/README.md`
- Linux cron fallback: `deploy/cron/scout-watchlist.cron`
- Windows Task Scheduler: `deploy/windows/README.md`
