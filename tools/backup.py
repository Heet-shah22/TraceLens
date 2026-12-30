"""Safe SQLite online backup, verification, and isolated restore utilities for TraceLens.

Uses SQLite's native backup API so snapshots are consistent even under WAL mode,
stores backups outside the repository and outside OneDrive-synced folders, and
runs PRAGMA integrity_check plus schema/decrypt checks before trusting a snapshot.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

BACKUP_NAME_RE = re.compile(r'^tracelens-backup-[0-9]{8}-[0-9]{6}Z(?:-[0-9]+)?$')
REQUIRED_TABLES = {'users', 'cases', 'sources', 'reviews', 'notes', 'ledger'}


def default_backup_root() -> Path:
    fallback = Path(os.environ.get('LOCALAPPDATA', str(Path.home()))) / 'TraceLens-Backups'
    return Path(os.environ.get('TRACELENS_BACKUP_DIR', str(fallback)))


def _check_safe_root(root: Path) -> None:
    if 'onedrive' in str(root).lower():
        raise ValueError('Refusing to write or read live vault backups inside an OneDrive folder. Set TRACELENS_BACKUP_DIR to a local directory.')


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def run_backup(source_db: Path | None = None, target_root: Path | None = None) -> Path:
    home = Path(os.environ.get('TRACELENS_HOME', Path.home() / '.tracelens'))
    src = source_db or (home / 'vault.sqlite3')
    if not src.is_file():
        raise FileNotFoundError(f'No TraceLens database found at {src}')

    root = target_root or default_backup_root()
    _check_safe_root(root)

    stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%SZ')
    bid = f'tracelens-backup-{stamp}'
    dest_dir = root / bid
    suffix = 1
    while dest_dir.exists():
        dest_dir = root / f'{bid}-{suffix}'
        suffix += 1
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

    (dest_dir / 'vault.sqlite3.sha256').write_text(_sha256_file(dest) + '\n', encoding='utf-8')
    return dest


def list_backups(target_root: Path | None = None) -> list[dict]:
    root = target_root or default_backup_root()
    if not root.is_dir():
        return []
    out = []
    for entry in sorted(root.iterdir(), reverse=True):
        if not entry.is_dir() or not BACKUP_NAME_RE.match(entry.name):
            continue
        db_file = entry / 'vault.sqlite3'
        if not db_file.is_file():
            continue
        st = db_file.stat()
        sha_file = entry / 'vault.sqlite3.sha256'
        recorded = sha_file.read_text(encoding='utf-8').strip() if sha_file.is_file() else ''
        out.append(dict(
            id=entry.name,
            size=st.st_size,
            created=datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z'),
            recorded_sha256=recorded,
        ))
    return out


def _resolve_backup_db(backup_id: str, target_root: Path | None = None) -> tuple[Path, Path]:
    if not BACKUP_NAME_RE.match(backup_id):
        raise ValueError('Invalid backup identifier')
    root = target_root or default_backup_root()
    _check_safe_root(root)
    backup_dir = root / backup_id
    db_file = backup_dir / 'vault.sqlite3'
    if not db_file.is_file():
        raise FileNotFoundError(f'Backup not found: {backup_id}')
    return backup_dir, db_file


def verify_backup(backup_id: str, target_root: Path | None = None) -> dict:
    backup_dir, db_file = _resolve_backup_db(backup_id, target_root)
    actual_sha = _sha256_file(db_file)
    sha_file = backup_dir / 'vault.sqlite3.sha256'
    expected_sha = sha_file.read_text(encoding='utf-8').strip() if sha_file.is_file() else ''
    sha_ok = (actual_sha == expected_sha) if expected_sha else True

    conn = sqlite3.connect(f'file:{db_file.as_posix()}?mode=ro', uri=True, timeout=15)
    try:
        ic = conn.execute('PRAGMA integrity_check').fetchone()
        integrity_ok = bool(ic and ic[0] == 'ok')
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        missing = sorted(REQUIRED_TABLES - tables)
        cases_n = conn.execute('SELECT COUNT(*) FROM cases').fetchone()[0] if 'cases' in tables else 0
        sources_n = conn.execute('SELECT COUNT(*) FROM sources').fetchone()[0] if 'sources' in tables else 0
    finally:
        conn.close()

    return dict(
        id=backup_id,
        ok=bool(integrity_ok and sha_ok and not missing),
        integrity_check_ok=integrity_ok,
        sha256_ok=sha_ok,
        sha256=actual_sha,
        expected_sha256=expected_sha or None,
        missing_tables=missing,
        cases=cases_n,
        sources=sources_n,
    )


def restore_backup_isolated(backup_id: str, target_root: Path | None = None, key: bytes | None = None) -> dict:
    """Copy a backup into a fresh isolated temp directory and verify readability & encrypted digests."""
    from server import vault as v

    check = verify_backup(backup_id, target_root)
    if not check['ok']:
        return dict(**check, restored_isolated=False, verified_sources=0, failed_sources=0, ledger_valid=False)

    _, db_file = _resolve_backup_db(backup_id, target_root)
    with tempfile.TemporaryDirectory(prefix='tracelens-restore-verify-') as td:
        restored = Path(td) / 'vault.sqlite3'
        shutil.copy2(db_file, restored)
        v.init(restored)
        verified_sources, failed_sources = 0, 0
        ledger_valid = False
        if key is not None:
            with v.connect(restored) as db:
                hist = v.history(db, key)
                ledger_valid = bool(hist['valid'])
                for row in db.execute('SELECT id,snapshot FROM cases'):
                    cid = row['id']
                    snap = v.unpack(key, 'case:' + cid, row['snapshot'])
                    for src in snap.get('sources', []):
                        srow = db.execute('SELECT original FROM sources WHERE id=? AND case_id=?', (cid + src['id'], cid)).fetchone()
                        try:
                            raw = v.unseal(key, cid + src['id'], srow[0]) if srow else None
                            if raw is not None and v.digest(raw) == src['sha256']:
                                verified_sources += 1
                            else:
                                failed_sources += 1
                        except Exception:
                            failed_sources += 1
        result = dict(check)
        result.update(
            restored_isolated=True,
            verified_sources=verified_sources,
            failed_sources=failed_sources,
            ledger_valid=ledger_valid,
            ok=bool(check['ok'] and failed_sources == 0 and (ledger_valid if key is not None else True)),
        )
        return result


if __name__ == '__main__':
    try:
        backup_path = run_backup()
        print(f'Verified encrypted vault backup saved to: {backup_path}')
        print(f'Size: {backup_path.stat().st_size:,} bytes')
        print('Keep your administrator passphrase in a separate password manager.')
    except Exception as exc:
        print(f'Backup failed: {exc}', file=sys.stderr)
        sys.exit(1)
