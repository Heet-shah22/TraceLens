# Machine Learning & Research Evaluation

TraceLens integrates **offline, explainable unsupervised anomaly detection** alongside deterministic correlation rules. No external APIs or large downloaded LLMs are used.

## Implemented Models (`server/ml.py`)

1. **`iforest_v1` (Default Baseline)**: 9-feature Isolation Forest (`n_estimators=96`, `max_samples=min(256, n)`, `random_state=42`, `n_jobs=1`). Count features are `log1p`-transformed. Features: source frequency, account frequency, pair frequency, event-type frequency, 5-minute source activity, recent failures, distinct accounts, UTC hour sine, UTC hour cosine. Flag threshold: `max(0.57, quantile(scores, 0.985))`. Inactive below 64 events.
2. **`iforest_v2` (Experimental 14-Feature)**: Adds source failure ratio, 60-second burst count, log gap seconds since previous IP event, source action diversity, and multi-IP account window.
3. **`robust_zscore` (Statistical Baseline)**: Computes Median/MAD modified z-scores across features, averaging the top-3 deviations per event.
4. **`historical_baseline` (Strict Validation)**: Accepts a separate clean benign training matrix and **rejects** insufficient (`<64` rows) or mismatched-dimension baselines with `ValueError` rather than silently falling back to within-case fitting.

## Preserved Baseline Controlled Experiment (`seeds 31–35`)

10,030 synthetic events (5 batches × 1,900 ordinary + 40 benign confounders + 66 labeled positives = **330 positives**). Source: [docs/benchmark.json](docs/benchmark.json) & [docs/ml_evaluation.json](docs/ml_evaluation.json).

| Method | TP | FP | FN | TN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rules (`R1`–`R6`) | 180 | 100 | 150 | 9,600 | 64.3% | 54.5% | 0.590 |
| Isolation Forest (within-case) | 19 | 135 | 311 | 9,565 | 12.3% | 5.8% | 0.079 |
| Union (`Rules ∪ Forest`) | 180 | 187 | 150 | 9,513 | 49.0% | 54.5% | 0.516 |
| Both (`Rules ∩ Forest`) | 19 | 48 | 311 | 9,652 | 28.4% | 5.8% | 0.096 |

**Research finding**: Within-case Isolation Forest added **87 extra false positives** without improving recall. Model-only flags therefore remain separated for exploratory review.

## Time-Separated Held-Out Evaluation (`train days 0–2` → `test days 21–25`)

- **Training pool**: `seeds 101–103` × `1,940` clean benign events = **`5,820` events** (`2023-11-14T22:14:51Z` to `2023-11-17T22:11:00Z`).
- **Evaluation pool**: `seeds 201–205` = **`10,090` unseen events** (`2023-12-05T22:15:09Z` to `2023-12-10T22:10:59Z`), **390 labeled positives**, **40 incidents**.
- **Overlap audit**: **`exact_record_overlap = 0`**, **`timestamp_overlap = 0`**, `shared_org_ips = 33` (intentionally representing the same organization across separated weeks).
- **Direct timing**: Every method below is timed directly with `perf_counter()` (no estimated multipliers).

| Method | TP | FP | Precision | Event Recall | Incident Recall | F1 | FPR | Direct Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Rules (R1-R6)` | 200 | 100 | 66.7% | 51.3% | **100.0% (40/40)** | **0.580** | 1.0% | **130.9 ms** |
| `Rules (R1-R12)` (UTC) | 280 | 589 | 32.2% | **71.8%** | **100.0% (40/40)** | 0.445 | 6.1% | 148.6 ms |
| `Rules (R1-R12 shift IST)` | 240 | 400 | 37.5% | 61.5% | **100.0% (40/40)** | 0.466 | 4.1% | 150.6 ms |
| `IForest v1 (within-case)` | 81 | 74 | 52.3% | 20.8% | 60.0% (24/40) | 0.297 | 0.8% | 1,213.7 ms |
| `IForest v1 (historical)` | 43 | 117 | 26.9% | 11.0% | 82.5% (33/40) | 0.156 | 1.2% | 1,627.3 ms |
| `IForest v2 (historical)` | 133 | 145 | 47.8% | 34.1% | **87.5% (35/40)** | 0.398 | 1.5% | 2,087.3 ms |
| `Robust Z-Score (historical)` | 30 | **25** | 54.6% | 7.7% | 75.0% (30/40) | 0.135 | **0.3%** | 234.0 ms |
| `Union (R1-R6 + IFv1 hist)` | 204 | 167 | 55.0% | 52.3% | 100.0% (40/40) | 0.536 | 1.7% | 1,758.2 ms |
| `Both (R1-R6 & IFv1 hist)` | 39 | 50 | 43.8% | 10.0% | 82.5% (33/40) | 0.163 | 0.5% | 1,758.2 ms |
| `Union (R1-R6 + IFv2 hist)` | 210 | 195 | 51.9% | 53.9% | 100.0% (40/40) | 0.528 | 2.0% | 2,218.2 ms |
| `Both (R1-R6 & IFv2 hist)` | 123 | 50 | **71.1%** | 31.5% | 87.5% (35/40) | 0.437 | 0.5% | 2,218.2 ms |

## Honest Scientific Findings

1. **Removing the 55 earlier overlapping confounder records exposed true sensitivity**: After strictly separating training (days 0–2) and evaluation (days 21–25) with daytime-biased normal traffic, `IForest v1 (historical)` dropped from the earlier overlapping result (`F1 = 0.512`) to `F1 = 0.156` (`82.5%` incident recall), while `IForest v2 (historical)` reached `F1 = 0.398` (`87.5%` incident recall) and **`Both (R1-R6 & IFv2 hist)` achieved the highest precision (`71.1%`) at `0.5%` FPR**.
2. **Shift-aware `R7` reduces false positives**: Aligning `R7` to the organization's local shift timezone (`IST +330 min`) cut `R1`–`R12` false positives from **`589 → 400` (-32%)** while maintaining **100% incident recall (40/40)**. Still, `R7`–`R12` stay opt-in until tuned to real organizational shift data.
3. **Rule-only union still adds review cost**: Combining `R1`–`R6` with either historical ML model added only `4–10` extra TP events while adding `67–95` FP events — confirming why ML alerts stay separated as an exploratory view and `iforest_v1` remains the safe default until validated on independently labeled real datasets.

## Reproducibility

```powershell
.\.venv\Scripts\python.exe -m tools.evaluate_ml
```
