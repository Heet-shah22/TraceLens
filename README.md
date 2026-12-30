# TraceLens

**Intelligent Cybersecurity Log Analysis and Digital Forensics Platform**

TraceLens helps an investigator reconstruct a suspicious login across several log files, inspect the rule and model evidence, and produce a report another person can check. It runs on one workstation and uses synthetic or explicitly authorized data.

![TraceLens overview showing the synthetic Northstar case](docs/Overview.png)

## Run on Windows

Use Python 3.12 (64-bit). For a source checkout, also install Node.js 24 LTS and npm. The packaged ZIP includes a static interface, so it needs only Python. The first launch installs any missing Python dependencies from PyPI. No API keys, database service or paid account are needed.

1. Extract the full release. To put a new copy in the existing Desktop folder named **git hub project**, run **Install-to-Desktop.cmd** from the extracted folder. It stops if TraceLens already exists. You can also run the project wherever you extracted it.
2. Double-click **Start-TraceLens.cmd** inside TraceLens. Keep the terminal open. The launcher opens http://127.0.0.1:8765/ after startup. If the port is occupied, set TRACELENS_PORT to an unused port.
3. Create the first administrator using a username of 3–40 characters and a unique passphrase of at least 12 characters. Keep the passphrase safe. There is no default login or online recovery.
4. Choose **Load demo case**. The application generates five synthetic files and runs the same parsers used for normal evidence. The included demo uses 2026 and UTC.
5. Sign out and stop the terminal with Ctrl+C when finished.

## Rebuild from source

Run at the repository root. Activate your environment before running the remaining commands.

~~~sh
python -m venv .venv
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
# macOS or Linux instead
# source .venv/bin/activate
python -m pip install -r requirements-dev.txt
cd ui
npm ci
npm run check
npm run build
cd ..
python -m server.launch
~~~

The service uses a single process and stores data outside the repository in the user's .tracelens directory. TRACELENS_HOME changes this directory. Keep it on a trusted local volume. Avoid network or sync drives for live databases. TRACELENS_NO_BROWSER=1 disables the automatic browser launch.

## Three-minute walkthrough

| Elapsed | Demonstration |
| --- | --- |
| 0:00 | Open the synthetic case. Inspect the 2,319 records, 87 IPs and severity breakdown. Click a time interval to filter. |
| 0:30 | In Timeline, clear filters and search for **192.0.2.222**. Choose Oldest. Three SSH failures precede the successful login for lina at 14:58:31 UTC. |
| 1:00 | Open **F02:26**, inspect R2 and follow the three links to F05. Bookmark the success and add a note asking the account owner to confirm it. |
| 1:30 | In Evidence, verify identity.json and auth.log. Inspect the actor, digest and time in the activity ledger. |
| 2:00 | Compare Rules, Model, Both and Model only in Findings. Open Relationships and select an account to filter its events. |
| 2:30 | Open Reports. Check the source references and export PDF. JSON preserves all normalized records, while CSV supports spreadsheet review. |

## Input contract

One case represents a single batch of 1–16 files with at most 16 MiB combined and 50,000 accepted records. Import related files together. Exact duplicates within a batch and files with no usable records abort the transaction. If only some records fail, Evidence shows a rejected count and up to eight record numbers per file. Original bytes remain intact.

Use UTF-8 CSV with headers, JSON object or array, an object containing an events array, JSON Lines, Apache common/combined access records, or OpenSSH sshd messages. Example CSV follows.

~~~csv
timestamp,ip,user,action,status,message
2026-08-18T14:58:31Z,192.0.2.222,lina,login,success,Portal session opened
2026-08-18T15:01:04Z,192.0.2.222,lina,grant_admin,success,Role changed
~~~

- Required values are a timestamp and at least one action, message or status. Use a valid IPv4 or IPv6 address where available. Examples of aliases include time, ts, source_ip, username, event_type, outcome and description. See [the parser](server/ingest.py) for the complete mapping.
- Supported clocks include ISO 8601, Unix seconds or milliseconds, Apache offsets and conventional SSH month/day strings. Explicit offsets win. Use +330 minutes for naive India Standard Time values. Yearless records use one supplied year. Split or correct inputs that cross years or use multiple naive time zones before analysis, preserving the original sources separately.
- F02:26 means file 2 and 1-based record 26. CSV excludes the header, JSON counts array entries, and line formats count physical lines. UTC ties use file order then record order. Identical timestamps alone cannot establish causation.
- The normalized message preview is capped at 500 characters. Only the original download preserves the exact byte stream. Downloads use a .bin suffix as a handling precaution. Hash the bytes before any conversion.
- To generate the sample files separately run **python -m tools.export_demo**. It refuses to overwrite an existing synthetic-demo directory.

## Detection and scoring

| Rule | Trigger | Base risk |
| --- | --- | ---: |
| R1 | Fifth and later failed authentication from the same IP in 300 seconds | 55 |
| R2 | Success for a matching IP and account after at least three failures in 600 seconds | 90 |
| R3 | Access denial, including HTTP 401 or 403 outside login failures | 22 |
| R4 | Recognized account actions such as a reset, creation or MFA disable event | 45 |
| R5 | Recognized privilege or role change without a failed result | 75 |
| R6 | A failed attempt when at least four accounts have failed from the same IP in 300 seconds | 72 |

The highest base score gains 10 for each additional rule and 10 for a model match. A model-only event scores 30. Risk caps at 100. Critical begins at 85, High at 65, Medium at 40 and Low at 1. This ranks work and cannot establish compromise. A benign disposition removes a flag from the active queue while preserving raw comparisons and review history.

The per-case Isolation Forest uses 96 trees with a seed of 42 and up to 256 samples per tree. Nine features measure source, account, pair and event-type frequencies, five-minute activity, failures, account diversity and the sine and cosine of UTC hour. Count features use log1p. A flag requires a score above the higher of 0.57 and the case's 98.5th percentile. The forest stays off below 64 events. Displayed deviations describe unusual inputs and do not attribute tree decisions. The local summary uses TF-IDF similarity, risk and a diversity penalty to select up to three evidence-linked leads. It uses templates for factual text and calls no external language model.

## Verification and limits

~~~sh
python -m unittest tests.test_core -v
# With development dependencies
python -m pytest tests -q
cd ui
npx playwright install chromium
npm test
cd ..
python -m tools.benchmark
~~~

Playwright runs the production static export against FastAPI through a TestClient bridge with a disposable database. It exercises the application without requiring a network socket. GitHub Actions also checks a clean Ubuntu build and runs the Windows launcher with a temporary workspace. The Windows job repeats the browser workflow against Uvicorn over HTTP. The test passwords are disposable fixtures only.

**Measured on Windows, Python 3.12.10, scikit-learn 1.9.1.** The median of three parsing, detection and summary runs for 50,000 events was 2.7659 seconds. This excludes startup, file generation, transmission, database storage and UI rendering. Detailed stage timings and confusion matrices are in [benchmark.json](docs/benchmark.json).

In five labeled synthetic batches, adding all forest flags increased false positives from 100 to 187 while recall stayed at 54.5%. Use the model-only view for exploration. Results are specific to the generator and threshold. Independent held-out evaluation and operational review remain future work.

## Project guide

- [Architecture, research question and roadmap](docs/Design.md)
- [Schema definitions](server/schema.sql) and [data dictionary](docs/Schema.md)
- [Security and privacy boundaries](SECURITY.md)
- [Viva preparation](docs/Viva.md)
- [Test plan](docs/Verification.md)

This is a new educational implementation. No live surveillance, active network scanning, external log upload or automatic account blocking is included.
