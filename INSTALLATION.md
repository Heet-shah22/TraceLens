# Installation Guide (Windows)

## System Requirements

- Windows 10 or 11 (64-bit)
- **Python 3.12 (64-bit)** (with `python` on `PATH`; works automatically even when the `py` launcher cannot find Python)
- **Node.js 24 LTS** and **npm** (needed to build or modify the frontend from source)
- **Microsoft Edge** (default launch target) or Chromium
- ~1.5 GB free disk space (virtual environment, `node_modules`, Playwright Chromium)

## One-Click Setup

From the `TraceLens` project folder:

1. Double-click **`Setup-TraceLens.cmd`** to create `.venv`, install Python dependencies (`requirements-dev.txt`), install frontend packages (`npm ci`), typecheck, and build `ui/out/`.
2. Double-click **`Start-TraceLens.cmd`** to launch the server at `http://127.0.0.1:8765/` and open Microsoft Edge automatically.
3. Double-click **`Stop-TraceLens.cmd`** to stop only TraceLens processes cleanly.
4. Double-click **`Run-Tests.cmd`** to run `unittest`, `pytest`, `npm run check`, and Playwright tests.
5. Double-click **`Backup-TraceLens.cmd`** to create a verified SQLite online backup outside both the repo and OneDrive.

## Manual Setup (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

cd ui
npm ci
npm run check
npm run build
cd ..

.\.venv\Scripts\python.exe -m server.launch
```

## Windows Smart App Control Note (`scikit-learn`)

On Windows 11 systems with Smart App Control / Application Control enabled, `scikit-learn 1.10.0`'s `_libsvm` binary DLL has been observed to be blocked by Windows Application Control policy. TraceLens pins `scikit-learn>=1.6,<1.10` in `requirements.txt` so `scikit-learn 1.9.1` installs cleanly without altering any Windows security settings.

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `TRACELENS_PORT` | `8765` | Preferred localhost port (auto-picks next free port when omitted and 8765 is occupied) |
| `TRACELENS_HOME` | `%USERPROFILE%\.tracelens` | Encrypted SQLite vault & `tracelens.pid` directory (keep outside Git and OneDrive) |
| `TRACELENS_NO_BROWSER` | unset | Set to `1` to disable automatic Microsoft Edge launch |
| `TRACELENS_BACKUP_DIR` | `%LOCALAPPDATA%\TraceLens-Backups` | Target folder for `Backup-TraceLens.cmd` (refuses OneDrive paths) |

## First-Time Workspace Setup

On first launch, TraceLens opens the administrator setup screen. There are **no default credentials** and **no online password recovery**. Choose a username (3–40 chars) and a unique passphrase (12+ chars) and store it in a password manager.
