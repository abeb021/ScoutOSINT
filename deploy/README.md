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

## Environment variables

Local runtime:

- `SCOUT_DATA_DIR` — local data directory (default `~/.local/share/scout`).
- `SCOUT_MCP_CONFIG` — optional explicit MCP server config path.
- `SCOUT_ALLOWED_HOSTS` — comma-separated Host header allowlist (local default
  `127.0.0.1,localhost`).
- `SCOUT_WATCHLIST_INTERVAL_SECONDS` — opt-in built-in watchlist scheduler tick
  interval in seconds (also `0`/unset = disabled).
- `SCOUT_API_TOKEN` — optional API token override; otherwise a local token file
  is created under the data directory.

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
  Port `465` uses implicit TLS (`SMTP_SSL`); all other ports (including `25`
  and `587`) require a successful STARTTLS handshake before credentials or
  message content are sent. Failed STARTTLS aborts the notification safely.

Notification text is always limited to `<target> changed — open Scout to review`;
no questions, findings, evidence, reports, or watchlist content are sent. Never
commit credentials or `.env` files.

## Platform guides

- Linux systemd (preferred): `deploy/systemd/README.md`
- Linux cron fallback: `deploy/cron/scout-watchlist.cron`
- Windows Task Scheduler: `deploy/windows/README.md`
