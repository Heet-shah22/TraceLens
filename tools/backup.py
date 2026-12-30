"""Safe SQLite online backup utility for TraceLens vaults.

Uses SQLite's native backup API so snapshots are consistent even under WAL mode,
stores backups outside the repository and outside OneDrive-synced folders, and
runs PRAGMA integrity_check on the backup copy.
"""
from __future__ import annotations

import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path


def run_backup(source_db: Path | None = None, target_root: Path | None = None) -> Path:
    home = Path(os.environ.get('TRACELENS_HOME', Path.home() / '.tracelens'))
    src = source_db or (home / 'vault.sqlite3')
    if not src.is_file():
        raise FileNotFoundError(f'No TraceLens database found at {src}')

    default_root = Path(os.environ.get('LOCALAPPDATA', str(Path.home()))) / 'TraceLens-Backups'
    root = target_root or Path(os.environ.get('TRACELENS_BACKUP_DIR', str(default_root)))
    if 'onedrive' in str(root).lower():
        raise ValueError('Refusing to write live vault backup inside an OneDrive folder. Set TRACELENS_BACKUP_DIR to a local directory.')

    stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%SZ')
    dest_dir = root / f'tracelens-backup-{stamp}'
    dest_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    dest = dest_dir / 'vault.sqlite3'

    src_conn = sqlite3.connect(src, timeout=30)
    dst_conn = sqlite3.connect(dest)
    try:
        src_conn.backup(dst_conn)
        check = dst_conn.execute('PRAGMA integrity_check').fetchone()
        if not check or check[0] != 'ok':
            raise RuntimeError(f'Backup integrity check failed: {check}')
    finally:
        dst_conn.close()
        src_conn.close()

    return dest


if __name__ == '__main__':
    try:
        backup_path = run_backup()
        print(f'Verified encrypted vault backup saved to: {backup_path}')
        print(f'Size: {backup_path.stat().st_size:,} bytes')
        print('Keep your administrator passphrase in a separate password manager.')
    except Exception as exc:
        print(f'Backup failed: {exc}', file=sys.stderr)
        sys.exit(1)
