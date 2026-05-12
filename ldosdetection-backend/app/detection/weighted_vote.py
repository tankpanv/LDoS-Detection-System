from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple, List

from app.features.extractor import FeatureWindow
from app.services.params import DetectionParams, get_params


@dataclass(frozen=True)
class DetectionResult:
    window: FeatureWindow
    score: float
    is_attack: bool


def weighted_vote(window: FeatureWindow, params: DetectionParams) -> tuple[float, bool]:
    votes = 0.0
    total = params.weight_utr + params.weight_iat_var + params.weight_len_cv
    if total <= 0:
        total = 1.0

    if window.utr >= params.thresh_utr:
        votes += params.weight_utr
    if window.iat_var >= params.thresh_iat_var:
        votes += params.weight_iat_var
    if window.len_cv >= params.thresh_len_cv:
        votes += params.weight_len_cv

    score = float(votes / total)
    # attack when majority of weighted votes triggered
    return score, score >= 0.5


def detect_windows(windows: List[FeatureWindow], params: Optional[DetectionParams] = None) -> Tuple[List[DetectionResult], bool, Optional[int]]:
    results: list[DetectionResult] = []
    consecutive = 0
    alarm_at: Optional[int] = None

    p = params or get_params()
    for w in windows:
        score, is_attack = weighted_vote(w, p)
        results.append(DetectionResult(window=w, score=score, is_attack=is_attack))
        if is_attack:
            consecutive += 1
            if consecutive >= p.continuous_attack_windows and alarm_at is None:
                alarm_at = w.index
        else:
            consecutive = 0

    return results, alarm_at is not None, alarm_at

