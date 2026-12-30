# Performance Benchmarks

## Measurement Environment

- **Hardware**: HP 15s (AMD Ryzen 5 5500U, 6 cores / 12 threads, 15.33 GB RAM)
- **OS**: Windows 11 Home Single Language (64-bit)
- **Runtime**: Python `3.12.10`, scikit-learn `1.9.1`
- **Source files**: [docs/benchmark.json](docs/benchmark.json) (original baseline) and [docs/ml_evaluation.json](docs/ml_evaluation.json) (4-size pure wall-clock + separate `tracemalloc` peak memory pass)

## Stages Included vs Excluded

- **Included**: Parsing 5 mixed formats, UTC normalization, deterministic sorting, rule evaluation (`R1`–`R6`), `iforest_v1` fitting/scoring, and TF-IDF + MMR summary generation.
- **Excluded**: Application startup, HTTP transfer, AES-256-GCM encryption, SQLite I/O, and browser rendering.

## Current Measured 4-Size Results (`docs/ml_evaluation.json`)

| Events | Payload Bytes | Run 1 (s) | Run 2 (s) | Run 3 (s) | Median (s) | Events/s | Peak Python Heap |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 110,488 | 0.3834 | 0.2867 | 0.2818 | **0.2867** | 3,488 | 2.22 MiB |
| 10,000 | 1,113,725 | 1.0295 | 0.9632 | 0.9050 | **0.9632** | 10,382 | 16.70 MiB |
| 25,000 | 2,785,683 | 2.1446 | 2.2053 | 2.2838 | **2.2053** | 11,336 | 41.01 MiB |
| 50,000 | 5,572,371 | 4.3784 | 4.4992 | 4.2911 | **4.3784** | 11,420 | 81.26 MiB |

### Stage Breakdown at 50,000 Events (Median-Representative Run 1)

- Parse & normalize: `1.7893 s`
- Sort, rules & Isolation Forest: `2.5689 s`
- TF-IDF + MMR summary: `0.0202 s`
- Total: `4.3784 s`

## Comparison to Earlier Baseline (`docs/benchmark.json`)

The earlier baseline recorded a median of `2.7659 s` (`18,077 events/s`) for 50,000 events. The current pipeline adds exact normalized duplicate tracking, extended window-state guards, score histogram binning, and per-feature stats — running on the same laptop under live background desktop load (3.5 GB free RAM). Peak Python heap stays modest at **81.26 MiB** for 50,000 events, well within ordinary student hardware limits.

## Reproduce

```powershell
.\.venv\Scripts\python.exe -m tools.evaluate_ml
```
