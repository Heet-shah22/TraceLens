"""Modular, offline machine learning and statistical anomaly scoring for TraceLens.

Preserves the exact v1 9-feature Isolation Forest baseline while supporting:
- iforest_v1: Baseline 9-feature per-case Isolation Forest (reproducible default).
- iforest_v2: Extended 14-feature behavioral Isolation Forest with ratios, bursts, and novelty.
- robust_zscore: Transparent Median/MAD modified z-score detector baseline.
- historical_baseline: Fit on a separate benign/earlier training matrix, score held-out events.
- Analyst feedback metrics computed strictly from Confirmed (TP) / Benign (FP) dispositions.
- Optional read-only localhost Ollama health check (never downloads models, never uploads logs).
"""
from __future__ import annotations

import json
import math
import urllib.error
import urllib.request
from collections import Counter
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

FEATURES_V1 = [
    'source frequency',
    'account frequency',
    'source and account frequency',
    'event type frequency',
    'recent source activity',
    'recent failures',
    'distinct accounts',
    'hour sine',
    'hour cosine',
]

FEATURES_V2 = FEATURES_V1 + [
    'source failure ratio',
    'burst 60s count',
    'log gap seconds',
    'source action diversity',
    'account multi-ip window',
]

COUNT_COLS_V1 = 7
COUNT_COLS_V2_EXTRA = (10, 11, 12, 13)  # ratio col 9 is already in [0, 1]


def _transform_matrix(features: list[list[float]], mode: str, return_raw: bool = False):
    raw = np.asarray(features, dtype=float)
    if raw.size == 0:
        return (raw, raw) if return_raw else raw
    x = raw.copy() if return_raw else raw
    if mode == 'iforest_v1' or x.shape[1] == len(FEATURES_V1):
        x[:, :COUNT_COLS_V1] = np.log1p(np.maximum(0.0, x[:, :COUNT_COLS_V1]))
    else:
        x[:, :COUNT_COLS_V1] = np.log1p(np.maximum(0.0, x[:, :COUNT_COLS_V1]))
        for idx in COUNT_COLS_V2_EXTRA:
            if idx < x.shape[1]:
                x[:, idx] = np.log1p(np.maximum(0.0, x[:, idx]))
    return (x, raw) if return_raw else x


def _feature_names(mode: str, n_cols: int) -> list[str]:
    if n_cols >= len(FEATURES_V2) and mode != 'iforest_v1':
        return FEATURES_V2
    return FEATURES_V1[:n_cols]


def fit_and_score(
    events: list[dict[str, Any]],
    features_v1: list[list[float]],
    features_v2: list[list[float]] | None = None,
    config: dict[str, Any] | None = None,
    train_matrix: np.ndarray | None = None,
) -> dict[str, Any]:
    """Score events and mutate anomaly metadata in place. Returns model descriptor."""
    cfg = config or {}
    mode = str(cfg.get('ml_mode', 'iforest_v1'))
    minimum = 64
    trees = max(16, min(256, int(cfg.get('iforest_trees', 96))))
    seed = int(cfg.get('iforest_seed', 42))
    floor = float(cfg.get('ml_floor', 0.57))
    quantile = float(cfg.get('ml_quantile', 0.985))
    floor = max(0.0, min(1.0, floor))
    quantile = max(0.5, min(0.999, quantile))

    use_v2 = mode in ('iforest_v2', 'robust_zscore') and features_v2 is not None
    raw_rows = features_v2 if use_v2 else features_v1
    names = _feature_names(mode, len(raw_rows[0]) if raw_rows else len(FEATURES_V1))

    model: dict[str, Any] = dict(
        enabled=False,
        mode=mode,
        minimum=minimum,
        threshold=None,
        floor=round(floor, 4),
        quantile=round(quantile, 4),
        features=names,
        trees=trees if mode != 'robust_zscore' else 0,
        seed=seed,
        distribution=[],
        feature_stats=[],
        reference='held-out' if train_matrix is not None else 'within-case',
    )

    if mode == 'off' or len(events) < minimum:
        if train_matrix is not None and len(train_matrix) < minimum and mode != 'off':
            raise ValueError(f'Historical baseline requires at least {minimum} rows (received {len(train_matrix)}).')
        return model

    x, raw_arr = _transform_matrix(raw_rows, mode, return_raw=True)
    if train_matrix is not None:
        if train_matrix.ndim != 2 or len(train_matrix) < minimum:
            raise ValueError(f'Historical baseline requires at least {minimum} rows (received {len(train_matrix) if train_matrix.ndim == 2 else 0}).')
        if train_matrix.shape[1] != x.shape[1]:
            raise ValueError(f'Historical baseline feature count mismatch: expected {x.shape[1]}, received {train_matrix.shape[1]}.')
        base = train_matrix
    else:
        base = x

    if mode == 'robust_zscore':
        med = np.median(base, axis=0)
        mad = np.median(np.abs(base - med), axis=0)
        scale = np.where(mad > 1e-6, 1.4826 * mad, np.std(base, axis=0) + 1e-6)
        z = np.abs(x - med) / scale
        scores = np.mean(np.sort(z, axis=1)[:, -3:], axis=1)
        # Normalize to an interpretable positive scale; threshold by quantile with floor
        z_floor = max(2.5, float(cfg.get('zscore_floor', 3.0)))
        if train_matrix is not None:
            base_z = np.abs(base - med) / scale
            base_scores = np.mean(np.sort(base_z, axis=1)[:, -3:], axis=1)
            threshold = max(z_floor, float(np.quantile(base_scores, quantile)))
        else:
            threshold = max(z_floor, float(np.quantile(scores, quantile)))
        mean_ref, std_ref = med, scale
        model['floor'] = round(z_floor, 4)
    else:
        forest = IsolationForest(
            n_estimators=trees,
            max_samples=min(256, len(base)),
            random_state=seed,
            n_jobs=1,
        )
        forest.fit(base)
        scores = -forest.score_samples(x)
        if train_matrix is not None:
            base_scores = -forest.score_samples(base)
            threshold = max(floor, float(np.quantile(base_scores, quantile)))
        else:
            threshold = max(floor, float(np.quantile(scores, quantile)))
        mean_ref = base.mean(axis=0)
        std_ref = base.std(axis=0) + 1e-8

    model.update(enabled=True, threshold=round(float(threshold), 6))

    # Compact histogram (20 bins) for ML Analytics UI
    s_min, s_max = float(np.min(scores)), float(np.max(scores))
    if math.isclose(s_min, s_max):
        edges = np.linspace(s_min - 0.05, s_max + 0.05, 21)
    else:
        edges = np.linspace(s_min, s_max, 21)
    hist_counts, hist_edges = np.histogram(scores, bins=edges)
    flagged_mask = scores > threshold
    flagged_counts, _ = np.histogram(scores[flagged_mask], bins=edges)
    model['distribution'] = [
        dict(
            lo=round(float(hist_edges[i]), 4),
            hi=round(float(hist_edges[i + 1]), 4),
            label=f"{hist_edges[i]:.3f}",
            total=int(hist_counts[i]),
            flagged=int(flagged_counts[i]),
        )
        for i in range(len(hist_counts))
    ]

    # Per-event feature deviation summary (descriptive, not tree attribution)
    raw_means = raw_arr.mean(axis=0)
    raw_max = raw_arr.max(axis=0)
    model['feature_stats'] = [
        dict(
            name=names[i],
            mean=round(float(raw_means[i]), 3),
            max=round(float(raw_max[i]), 3),
            flagged_mean=round(float(raw_arr[flagged_mask, i].mean()), 3) if flagged_mask.any() else 0.0,
        )
        for i in range(len(names))
    ]

    # Only compute deviations on ML-flagged rows (avoids allocating a 50k x D matrix).
    flagged_indices = np.flatnonzero(flagged_mask)
    scores_list = scores.tolist()
    for i, e in enumerate(events):
        e['anomaly'] = round(scores_list[i], 6)
        e['ml'] = False
    if len(flagged_indices):
        flagged_devs = np.abs(x[flagged_indices] - mean_ref) / (std_ref + 1e-8)
        for k, idx in enumerate(flagged_indices):
            i = int(idx)
            e = events[i]
            e['ml'] = True
            delta = flagged_devs[k]
            row = raw_rows[i]
            top = delta.argsort()[::-1][:3]
            e['signals'] = [f'{names[j]} = {float(row[j]):g}' for j in top[:2]]
            e['feature_deltas'] = [
                dict(feature=names[j], value=round(float(row[j]), 3), z=round(float(delta[j]), 2))
                for j in top
            ]

    return model


def compute_feedback(events: list[dict[str, Any]], reviews: dict[str, str]) -> dict[str, Any]:
    """Compute live reviewed precision/FP stats and noisy-detector warnings from dispositions."""
    by_detector: dict[str, Counter[str]] = {}
    totals = Counter()
    benign_sigs: Counter[tuple[str, str, str]] = Counter()
    for e in events:
        if not e.get('risk'):
            continue
        disp = reviews.get(e['id'], 'Open')
        totals[disp] += 1
        detectors = list(e.get('rules', [])) + (['ML'] if e.get('ml') else [])
        for d in detectors:
            by_detector.setdefault(d, Counter())[disp] += 1
            if disp == 'Benign':
                benign_sigs[(d, e.get('ip', ''), e.get('user', ''))] += 1
    rows = []
    noisy_detectors = []
    for d in sorted(by_detector):
        c = by_detector[d]
        tp, fp, open_n = c['Confirmed'], c['Benign'], c['Open']
        reviewed = tp + fp
        fpr_val = round(fp / reviewed, 4) if reviewed else None
        if reviewed >= 5 and fpr_val is not None and fpr_val >= 0.5:
            noisy_detectors.append(dict(detector=d, benign=fp, reviewed=reviewed, false_positive_rate=fpr_val))
        rows.append(dict(
            detector=d,
            confirmed=tp,
            benign=fp,
            open=open_n,
            reviewed=reviewed,
            reviewed_precision=round(tp / reviewed, 4) if reviewed else None,
            false_positive_rate=fpr_val,
        ))
    suppressed_patterns = [
        dict(detector=d, ip=ip, user=user, count=n)
        for (d, ip, user), n in benign_sigs.most_common(12)
    ]
    return dict(
        confirmed=totals['Confirmed'],
        benign=totals['Benign'],
        open=totals['Open'],
        reviewed=totals['Confirmed'] + totals['Benign'],
        detectors=rows,
        noisy_detectors=noisy_detectors,
        benign_patterns=suppressed_patterns,
    )


def check_ollama(timeout: float = 0.8) -> dict[str, Any]:
    """Optional localhost-only health probe for Ollama. Never downloads or sends logs."""
    url = 'http://127.0.0.1:11434/api/tags'
    try:
        req = urllib.request.Request(url, method='GET')
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode('utf-8', errors='replace'))
        models = [m.get('name', '') for m in payload.get('models', []) if isinstance(m, dict)]
        return dict(available=True, endpoint='http://127.0.0.1:11434', models=models[:12], note='Opt-in local server detected; offline TF-IDF remains default.')
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return dict(
            available=False,
            endpoint='http://127.0.0.1:11434',
            models=[],
            note='Local Ollama service not running. Offline TF-IDF evidence ranking is active.',
        )
