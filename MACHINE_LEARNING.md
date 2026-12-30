# Machine Learning & Research Evaluation

TraceLens integrates **offline, explainable unsupervised anomaly detection** alongside deterministic correlation rules. No external APIs or large downloaded LLMs are used.

## Implemented Models (`server/ml.py`)

1. **`iforest_v1` (Default Baseline)**: 9-feature Isolation Forest (`n_estimators=96`, `max_samples=min(256, n)`, `random_state=42`, `n_jobs=1`). Count features are `log1p`-transformed. Features: source frequency, account frequency, pair frequency, event-type frequency, 5-minute source activity, recent failures, distinct accounts, UTC hour sine, UTC hour cosine. Flag threshold: `max(0.57, quantile(scores, 0.985))`. Inactive below 64 events.
2. **`iforest_v2` (Experimental 14-Feature)**: Adds source failure ratio, 60-second burst count, log gap seconds since previous IP event, source action diversity, and multi-IP account window.
3. **`robust_zscore` (Statistical Baseline)**: Computes Median/MAD modified z-scores across features, averaging the top-3 deviations per event. Very fast and transparent.
4. **`historical_baseline` (Evaluation Interface)**: Fits on a separate clean benign training matrix and scores unseen held-out batches, preventing attack traffic from polluting the baseline distribution.

## Preserved Baseline Controlled Experiment (`seeds 31–35`)

10,030 synthetic events (5 batches × 1,900 ordinary + 40 benign confounders + 66 labeled positives = **330 positives**). Source: [docs/benchmark.json](docs/benchmark.json) & [docs/ml_evaluation.json](docs/ml_evaluation.json).

| Method | TP | FP | FN | TN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rules (`R1`–`R6`) | 180 | 100 | 150 | 9,600 | 64.3% | 54.5% | 0.590 |
| Isolation Forest (within-case) | 19 | 135 | 311 | 9,565 | 12.3% | 5.8% | 0.079 |
| Union (`Rules ∪ Forest`) | 180 | 187 | 150 | 9,513 | 49.0% | 54.5% | 0.516 |
| Both (`Rules ∩ Forest`) | 19 | 48 | 311 | 9,652 | 28.4% | 5.8% | 0.096 |

**Research finding**: Within-case Isolation Forest added **87 extra false positives** without improving recall. Consequently, TraceLens preserves model-only flags separately for exploratory review rather than merging them silently into critical rule triage.

## Independent Held-Out Evaluation (`train seeds 101–103` → `test seeds 201–205`)

Zero train/test leakage: trained strictly on **5,760 clean benign events**, evaluated on **10,090 unseen events** containing **390 labeled positives** across **40 incidents** (targeted brute-force→success→privilege AND password spraying).

| Method | TP | FP | Precision | Event Recall | Incident Recall | F1 | FPR | Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Rules (R1-R6)` | 200 | 100 | 66.7% | 51.3% | **100.0% (40/40)** | **0.580** | 1.0% | 211.6 ms |
| `Rules (R1-R12)` | 280 | 846 | 24.9% | **71.8%** | **100.0% (40/40)** | 0.369 | 8.7% | 189.5 ms |
| `IForest v1 (within-case)` | 81 | 74 | 52.3% | 20.8% | 70.0% (28/40) | 0.297 | 0.8% | 1,410.8 ms |
| `IForest v1 (historical)` | **186** | 150 | 55.4% | **47.7%** | **87.5% (35/40)** | **0.512** | 1.6% | 1,907.3 ms |
| `IForest v2 (historical)` | 5 | 145 | 3.3% | 1.3% | 12.5% (5/40) | 0.019 | 1.5% | 1,805.2 ms |
| `Robust Z-Score (historical)` | 30 | **29** | 50.9% | 7.7% | 75.0% (30/40) | 0.134 | **0.3%** | 271.1 ms |
| `Union (R1-R6 + IFv2 hist)` | 200 | 195 | 50.6% | 51.3% | 100.0% (40/40) | 0.510 | 2.0% | 2,016.8 ms |
| `Both (R1-R6 & IFv2 hist)` | 5 | 50 | 9.1% | 1.3% | 12.5% (5/40) | 0.023 | 0.5% | 2,016.8 ms |

## Key Scientific Insights

1. **Historical clean baseline beats within-case fitting dramatically**: On identical unseen incidents, removing attack traffic from the training pool raised `IForest v1` F1 from **`0.297 → 0.512`** and incident recall from **`70.0% → 87.5%`**.
2. **Feature dilution hurt `IForest v2`**: Uncalibrated high-variance features (`gap`, `burst`, `ratio`) diluted random axis-aligned tree splits (`F1 = 0.019`), confirming that adding features blindly can degrade Isolation Forest performance.
3. **Extended rule trade-off**: `R1`–`R12` boosted event recall to `71.8%` but multiplied false positives (`100 → 846`) because `R7` flagged legitimate UTC off-hours background logins — justifying opt-in shift-aware configuration.
4. **Incident-level vs event-level metrics**: Early probe failures before a rule threshold lower event-level recall even when `Rules (R1-R6)` catches **40/40 (100%)** of incidents.

## Local Summarization & Optional Ollama

The primary summarizer builds TF-IDF vectors over up to 250 candidate leads and applies Maximal Marginal Relevance (MMR) to select 3 diverse, source-grounded template sentences. `GET /api/settings/ollama` performs a read-only probe against `http://127.0.0.1:11434/api/tags` strictly to detect whether a local Ollama server is running; no models are downloaded and no log data is ever transmitted.

## Reproducibility

```powershell
.\.venv\Scripts\python.exe -m tools.evaluate_ml
```
