# Performance Benchmarks

## Measurement Environment

- **Hardware**: Windows 11 64-bit laptop (6-core / 12-thread AMD mobile CPU, 16 GB class RAM)
- **OS**: Windows 11 (64-bit)
- **Runtime**: Python `3.12.10`, scikit-learn `1.9.1`
- **Source files**: [docs/benchmark.json](docs/benchmark.json) (original baseline) and [docs/ml_evaluation.json](docs/ml_evaluation.json) (4-size pure wall-clock + separate `tracemalloc` peak memory pass)

## Stages Included vs Excluded

- **Included**: Parsing 5 mixed formats, UTC normalization, deterministic sorting, rule evaluation (`R1`–`R6`), `iforest_v1` fitting/scoring, and TF-IDF + MMR summary generation.
- **Excluded**: Application startup, HTTP transfer, AES-256-GCM encryption, SQLite I/O, and browser rendering.

## Optimized 4-Size Results (`docs/ml_evaluation.json`)

| Events | Payload Bytes | Run 1 (s) | Run 2 (s) | Run 3 (s) | Median (s) | Events/s | Peak Python Heap |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 110,488 | 0.2929 | 0.2170 | 0.2689 | **0.2689** | 3,719 | 2.19 MiB |
| 10,000 | 1,113,725 | 0.6853 | 0.7693 | 0.8210 | **0.7693** | 12,999 | 16.35 MiB |
| 25,000 | 2,785,683 | 1.4592 | 1.4273 | 1.4779 | **1.4592** | 17,133 | 40.20 MiB |
| 50,000 | 5,572,371 | 3.3792 | 3.6309 | 3.6827 | **3.6309** | 13,771 | 79.88 MiB |

### Stage Breakdown at 50,000 Events (Median Run 2)

- Parse & normalize: `1.6399 s`
- Sort, rules & Isolation Forest: `1.9734 s`
- TF-IDF + MMR summary: `0.0176 s`
- Total: `3.6309 s`

## Same-Machine A/B Investigation (`1e693b8` vs `1fc0fee` vs Optimized `develop`)

Under identical live conditions on the same machine, profiling (`cProfile`) explained why the initial upgrade jumped from `2.7659 s` (earlier idle baseline) / `3.6088–3.9701 s` (current loaded baseline) to `4.3784–5.0016 s`:

1. Unconditional `ip_actions` set building and `ip_failures_total` counting ran even when `iforest_v2` was disabled.
2. `np.sin` / `np.cos` scalar dispatch ran 100,000 times instead of `math.sin` / `math.cos`.
3. `server/ml.py` rebuilt `raw_arr = np.asarray(raw_rows)` a second time and computed full deviation matrices/argsorts for all 50,000 events instead of only the flagged rows (~750 events).
4. `dict.update()` ran twice per event (~100k calls) instead of direct key assignments.

After removing those hotspots without changing detection outputs, accuracy, or evidence integrity:

| Version (50,000 events, same session) | Run 1 (s) | Run 2 (s) | Run 3 (s) | Median (s) |
| --- | ---: | ---: | ---: | ---: |
| `1fc0fee` (before optimization) | 5.0016 | 5.1057 | 4.6396 | `5.0016` |
| `1e693b8` (original baseline) | 3.4617 | 4.4060 | 3.9701 | `3.9701` |
| Optimized `develop` | **2.9172** | 3.4280 | **2.8022** | **`2.9172`** |

Peak Python heap stays modest at **79.88 MiB** for 50,000 events, well within ordinary student hardware limits.

## Reproduce

```powershell
.\.venv\Scripts\python.exe -m tools.evaluate_ml
```
