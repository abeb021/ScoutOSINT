# systemd user service (preferred on Linux)

1. Copy or symlink the unit into your user unit directory:

   ```bash
   mkdir -p ~/.config/systemd/user ~/.config/scout
   cp deploy/systemd/scout.service ~/.config/systemd/user/scout.service
   ```

2. Edit `~/.config/systemd/user/scout.service` and replace the placeholder
   checkout/executable paths (`%h/projects/scout-osint`, `%h/.local/bin/scout`,
   `%h/.local/share/scout`) with your actual paths.

3. Create `~/.config/scout/env` with private directory/file modes (`0700`/`0600`)
   for local settings. Keep secrets out of the unit file and out of git:

   ```bash
   mkdir -p ~/.config/scout
   chmod 700 ~/.config/scout
   install -m 600 /dev/null ~/.config/scout/env
   ```

   ```dotenv
   SCOUT_DATA_DIR=/home/YOU/.local/share/scout
   SCOUT_ALLOWED_HOSTS=127.0.0.1,localhost
   # Optional: opt-in built-in watchlist scheduler interval (seconds).
   SCOUT_WATCHLIST_INTERVAL_SECONDS=60
   # Optional: contentless watchlist notifications (Telegram OR SMTP).
   # SCOUT_NOTIFY_TELEGRAM_BOT_TOKEN=
   # SCOUT_NOTIFY_TELEGRAM_CHAT_ID=
   # SCOUT_NOTIFY_SMTP_HOST=
   # SCOUT_NOTIFY_SMTP_FROM=
   # SCOUT_NOTIFY_SMTP_TO=
   # SCOUT_NOTIFY_SMTP_USER=
   # SCOUT_NOTIFY_SMTP_PASSWORD=
   # SCOUT_NOTIFY_SMTP_PORT=587
   ```

4. Enable the user service. To keep it alive without an active login session,
   enable lingering for your user:

   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now scout.service
   loginctl enable-linger "$USER"
   ```

Check status and logs with:

```bash
systemctl --user status scout.service
journalctl --user -u scout.service -f
```

`SCOUT_WATCHLIST_INTERVAL_SECONDS` enables the in-process watchlist scheduler,
which is preferred over a cron job because it shares the service's data lock and
notification configuration. The service owns the data directory lock while
running, so stop it before running standalone maintenance commands (`backup`,
`restore`, `encrypt`, `decrypt`, or `prune` directly against the same data dir).
SMTP port `465` uses implicit TLS; other ports require STARTTLS before
credentials are sent.
