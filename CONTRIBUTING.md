# Contributing to TraceLens

TraceLens is an educational, strictly defensive cybersecurity log analysis and digital forensics platform.

## Ground Rules

- **Defensive scope only**: Do not contribute offensive scanning, credential attacks, exploitation, malware execution, or unauthorized monitoring features.
- **Never commit sensitive data**: No real logs, credentials, private keys, `.env*` files, local SQLite vaults, `.venv/`, `node_modules/`, or unredacted case reports.
- **Preserve baseline reproducibility**: Any detection or ML change must preserve or transparently re-baseline `tests/test_core.py`, `docs/benchmark.json`, and `docs/ml_evaluation.json`. Report negative findings honestly — never tune labels or thresholds just to inflate scores.

## Branch & Commit Workflow

- Keep `main` clean and protected; open feature branches off `develop`.
- Use conventional commits (`feat:`, `fix:`, `perf:`, `test:`, `docs:`).
- Before committing, run:
  ```powershell
  .\.venv\Scripts\python.exe -m pytest tests -q
  cd ui && npm run check && npm run build && npm test
  ```
