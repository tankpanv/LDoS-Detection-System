from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from app.services.pcap import PacketPoint


@dataclass(frozen=True)
class FeatureWindow:
    index: int
    start_ts: float
    end_ts: float
    utr: float
    iat_var: float
    len_cv: float


def sliding_windows(points: list[PacketPoint], window_size: int, step: int) -> list[list[PacketPoint]]:
    if window_size <= 1 or step <= 0:
        raise ValueError("window_size must be >1 and step must be >0")
    windows: list[list[PacketPoint]] = []
    for start in range(0, max(0, len(points) - window_size + 1), step):
        windows.append(points[start : start + window_size])
    return windows


def compute_features(points: list[PacketPoint], window_size: int, step: int) -> list[FeatureWindow]:
    windows = sliding_windows(points, window_size=window_size, step=step)
    out: list[FeatureWindow] = []

    for idx, win in enumerate(windows):
        ts = np.array([p.ts for p in win], dtype=np.float64)
        lengths = np.array([p.length for p in win], dtype=np.float64)

        if len(ts) < 2:
            continue

        duration = float(ts[-1] - ts[0])
        # UTR proxy: packets per second in window (avoid divide by zero)
        utr = float(len(win) / max(duration, 1e-9))

        iat = np.diff(ts)
        iat_var = float(np.var(iat)) if iat.size else 0.0

        mean_len = float(np.mean(lengths)) if lengths.size else 0.0
        std_len = float(np.std(lengths)) if lengths.size else 0.0
        len_cv = float(std_len / mean_len) if mean_len > 1e-9 else 0.0

        out.append(
            FeatureWindow(
                index=idx,
                start_ts=float(ts[0]),
                end_ts=float(ts[-1]),
                utr=utr,
                iat_var=iat_var,
                len_cv=len_cv,
            )
        )

    return out


def minmax_normalize(values: list[float]) -> list[float]:
    if not values:
        return []
    vmin = min(values)
    vmax = max(values)
    if abs(vmax - vmin) < 1e-12:
        return [0.0 for _ in values]
    return [(v - vmin) / (vmax - vmin) for v in values]


def normalize_feature_windows(windows: list[FeatureWindow]) -> list[FeatureWindow]:
    utr_n = minmax_normalize([w.utr for w in windows])
    iat_n = minmax_normalize([w.iat_var for w in windows])
    cv_n = minmax_normalize([w.len_cv for w in windows])

    normalized: list[FeatureWindow] = []
    for w, u, i, c in zip(windows, utr_n, iat_n, cv_n):
        normalized.append(
            FeatureWindow(
                index=w.index,
                start_ts=w.start_ts,
                end_ts=w.end_ts,
                utr=u,
                iat_var=i,
                len_cv=c,
            )
        )
    return normalized

