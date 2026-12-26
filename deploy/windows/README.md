# Windows deployment (PowerShell + Task Scheduler)

These scripts are templates with placeholder values; they contain no credentials.

## Files

- `serve-scout.ps1` — loads optional env vars from a local `.env` file and runs
  `scout serve` in the foreground. Existing user/process environment variables
  are preserved when no `.env` sets them.
- `register-scout-task.ps1` — registers a Task Scheduler task (`ScoutOSINT`) that
  starts `serve-scout.ps1` at logon for the current user. Use `-Unregister` to
  remove it.
- `start-scout-dashboard.bat` — starts the registered task and opens
  `http://127.0.0.1:8765/` in the default browser (`--no-browser` to skip).
- `stop-scout-dashboard.bat` — safely ends the registered task via Task
  Scheduler; it never kills unrelated Python processes.

## Setup

1. Install Scout and ensure `scout` is on `PATH` (or pass `-ScoutExe` with the
   full path to `scout.exe` / your virtual environment wrapper).
2. Optionally create `.env` next to `serve-scout.ps1`. Restrict permissions so
   only your Windows account can read or write it, for example:

   ```powershell
   icacls .env /inheritance:r /grant:r "$($env:USERNAME):(R,W)"
   ```

   Restrict the data directory similarly (`icacls "$env:LOCALAPPDATA\ScoutOSINT" /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F"`).
   Example:

   ```dotenv
   SCOUT_DATA_DIR=C:\Users\YOU\AppData\Local\ScoutOSINT\data
   SCOUT_ALLOWED_HOSTS=127.0.0.1,localhost
   # Optional: built-in watchlist scheduler (seconds between due checks).
   SCOUT_WATCHLIST_INTERVAL_SECONDS=60
   # Optional: contentless watchlist notifications (choose Telegram OR SMTP).
   # SCOUT_NOTIFY_TELEGRAM_BOT_TOKEN=
   # SCOUT_NOTIFY_TELEGRAM_CHAT_ID=
   # SCOUT_NOTIFY_SMTP_HOST=
   # SCOUT_NOTIFY_SMTP_FROM=
   # SCOUT_NOTIFY_SMTP_TO=
   # SCOUT_NOTIFY_SMTP_USER=
   # SCOUT_NOTIFY_SMTP_PASSWORD=
   # SCOUT_NOTIFY_SMTP_PORT=587
   ```

   Alternatively set the same variables as user environment variables. Do not
   commit `.env` or credentials to git.

3. Register the task (run from an ordinary PowerShell prompt; no admin needed
   for an at-logon task for the current user):

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\register-scout-task.ps1
   ```

4. Start the dashboard:

   ```bat
   start-scout-dashboard.bat
   ```

   Stop it with `stop-scout-dashboard.bat`.

## Notes

- The default bind address is `127.0.0.1:8765`; keep `SCOUT_ALLOWED_HOSTS`
  restrictive unless you intentionally expose the local API behind a trusted
  proxy.
- Opt-in notifications send only `<target> changed — open Scout to review`, never
  questions, findings, or report content.
- `SCOUT_WATCHLIST_INTERVAL_SECONDS` enables the built-in scheduler; a separate
  Windows scheduled watchlist command is not required.
