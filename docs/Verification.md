# Verification record

The local verification used Windows, 64-bit Python 3.12.10, scikit-learn 1.9.1, a production Next.js static export and Playwright Chromium. All records were synthetic. No original prototype files or test suite were available. These tests apply to this implementation.

| Scope | Observation | How to check |
| --- | --- | --- |
| Parsers and detection | All 34 tests in the combined core and API suite passed. Inputs cover five formats, offsets, Unix time, malformed rows, detection thresholds, severity and small batches. | Run `python -m unittest tests.test_core -v` from the repository root. |
| API and storage | The same suite checked duplicate rejection, transaction rollback, role restrictions, expiry, login throttling, case separation, encrypted data, changed ciphertext and ledger changes. It also checked reviews, original bytes and exports. | Inspect `tests/test_core.py`. Keep the disposable test database separate from live case files. |
| UI and production build | Both TypeScript checking and the Next.js build passed. Chromium loaded the synthetic case, exercised time and severity filters, notes, bookmarks, dispositions, relationship and model drill-downs, integrity verification and three downloads. It also closed and reopened a case, imported two files, switched cases, added and disabled a user, signed out and signed back in. | In `ui`, run `npm ci`, `npm run check`, `npm run build`, `npx playwright install chromium` and `npm test`. Install Python development requirements first. |
| Responsive layout | The overview had no page-level horizontal overflow at 1280, 1024, 768, 390 and 320 pixels. The main workflow ran at 1440 pixels. | See the viewport assertions in `ui/e2e.cjs`. Physical mobile devices were outside this test. |
| Demo reproduction | The five inputs produced 2,319 events, 87 IP addresses and 73 flags. The portal login F02:26 references three earlier authentication failures in F05. | Load the demo and search for `192.0.2.222` in Timeline. |
| Case reports | PDF, JSON and CSV reached Chromium as nonempty downloads. The two-page demonstration PDF was rendered and visually checked. | Use Reports in the demo. Compare the file records in JSON with the Evidence view. |
| Performance and comparison | A 50,000-event batch took a median 2.7659 seconds over three runs for parsing, detection and summary generation. On the separate labeled simulation, 180 of 330 positives were detected by rules. Adding every model alert produced 87 extra false positives and zero additional true positives. | Read [the recorded measurements](benchmark.json). Run `python -m tools.benchmark` to regenerate them on your machine. The command replaces the JSON file. |

## Verification boundary

The application launcher started Uvicorn bound to loopback. The test environment restricted network connections, including a direct browser request to that socket. Playwright sent browser requests through a standard-input bridge to FastAPI TestClient using the real server routes and a temporary database. The first [Ubuntu workflow run](https://github.com/Heet-shah22/TraceLens/actions/runs/52723956545) passed a clean dependency install, pytest, type checking, build and the browser suite. The Windows job separately launches the startup script in a clean checkout and drives Chromium through the HTTP socket. Check the [workflow results](https://github.com/Heet-shah22/TraceLens/actions) for each revision. A runner cannot establish that the operator’s workstation allows loopback access.

For an independent workstation check, follow the [Windows instructions](../README.md), confirm that the browser shows a loopback address, open a demo, save a note, sign out, restart and confirm that the note persists. Verify and download an original and compare its SHA-256 to the value shown in Evidence. Use authorized fixtures only.

The study measures event-level decisions on generated batches, with unsupervised fitting and scoring within each batch. A field accuracy claim needs independent labels, time-separated testing, multiple environments and incident-level review. No external security assessment or legal evidence certification was conducted.
