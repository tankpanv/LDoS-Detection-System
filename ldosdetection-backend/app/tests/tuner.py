from __future__ import annotations

import itertools
from dataclasses import asdict
from typing import Any, Dict, List, Optional, Tuple

from app.services.params import DetectionParams
from app.detection.weighted_vote import detect_windows
from app.features.extractor import compute_features, normalize_feature_windows
from app.services.pcap import read_pcap_tcp_points
from app.tests.synthetic_pcap import SyntheticCase, build_synthetic_suite


def _evaluate_cached(cached: List[dict[str, Any]], params: DetectionParams) -> Dict[str, Any]:
    results: List[dict[str, Any]] = []
    for item in cached:
        windows = item["windows"]
        det_results, alarm, alarm_at = detect_windows(windows, params=params)
        expected = item["expected_alarm"]
        if expected is None:
            pass_expected = None
        else:
            pass_expected = bool(alarm) == bool(expected)
        results.append(
            {
                "case_id": item["case_id"],
                "expected_alarm": expected,
                "alarm": bool(alarm),
                "pass_expected": pass_expected,
                "alarm_at_window": alarm_at,
                "windows_count": len(det_results),
            }
        )

    considered = [r for r in results if r.get("pass_expected") is not None]
    pass_cnt = sum(1 for r in considered if r.get("pass_expected") is True)
    fail_cnt = sum(1 for r in considered if r.get("pass_expected") is False)
    skipped = sum(1 for r in results if r.get("pass_expected") is None)

    # Penalize false negatives slightly more than false positives
    fn = 0
    fp = 0
    for r in considered:
        exp = r.get("expected_alarm")
        got = bool(r.get("alarm"))
        if exp is True and got is False:
            fn += 1
        if exp is False and got is True:
            fp += 1
    pass_rate = pass_cnt / max(1, pass_cnt + fail_cnt)
    score = pass_rate - (fn * 0.05) - (fp * 0.02)

    return {
        "score": score,
        "summary": {"total": len(results), "passed": pass_cnt, "failed": fail_cnt, "skipped": skipped},
        "results": results,
    }


def _build_cache(out_dir: str, window_size: int = 200, window_step: int = 50) -> List[dict[str, Any]]:
    cases: List[SyntheticCase] = build_synthetic_suite(out_dir=out_dir)
    cached: List[dict[str, Any]] = []
    for c in cases:
        points, _, _ = read_pcap_tcp_points(c.pcap_path)
        raw_windows = compute_features(points, window_size=window_size, step=window_step)
        windows = normalize_feature_windows(raw_windows)
        cached.append(
            {
                "case_id": c.case_id,
                "expected_alarm": c.expected_alarm,
                "windows": windows,
            }
        )
    return cached


def tune_on_synthetic(
    *,
    out_dir: str = "data/testcases",
    thresholds: Optional[list[float]] = None,
    weights: Optional[list[Tuple[float, float, float]]] = None,
    continuous_attack_windows: Optional[list[int]] = None,
) -> Dict[str, Any]:
    # Coarse-to-fine search to keep runtime manageable.
    ths = thresholds or [0.35, 0.5, 0.6, 0.75]
    caws = continuous_attack_windows or [2, 3, 4]
    wts = weights or [
        (0.34, 0.33, 0.33),
        (0.5, 0.25, 0.25),
        (0.25, 0.5, 0.25),
        (0.25, 0.25, 0.5),
        (0.4, 0.4, 0.2),
        (0.4, 0.2, 0.4),
        (0.2, 0.4, 0.4),
    ]

    cached = _build_cache(out_dir)

    def search(thresholds_list: list[float], seed_best: Optional[DetectionParams] = None) -> Tuple[Optional[DetectionParams], float, Dict[str, Any]]:
        best_params: Optional[DetectionParams] = seed_best
        best_score_local = float("-inf")
        best_summary: Dict[str, Any] = {}

        for (w_utr, w_iat, w_cv), (t_utr, t_iat, t_cv), caw in itertools.product(
            wts, itertools.product(thresholds_list, thresholds_list, thresholds_list), caws
        ):
            params = DetectionParams(
                weight_utr=w_utr,
                weight_iat_var=w_iat,
                weight_len_cv=w_cv,
                thresh_utr=t_utr,
                thresh_iat_var=t_iat,
                thresh_len_cv=t_cv,
                continuous_attack_windows=caw,
            )
            evald = _evaluate_cached(cached, params)
            score = float(evald["score"])
            if score > best_score_local:
                best_score_local = score
                best_params = params
                best_summary = dict(evald["summary"])

                # Early stop if we are effectively perfect on non-skipped cases
                if best_summary.get("failed", 0) == 0:
                    return best_params, best_score_local, best_summary

        return best_params, best_score_local, best_summary

    # 1) coarse
    coarse_params, coarse_score, coarse_summary = search(ths)

    # 2) refine around coarse thresholds
    if coarse_params is not None:
        def around(x: float) -> list[float]:
            cand = sorted({max(0.0, min(1.0, x + d)) for d in (-0.1, -0.05, 0.0, 0.05, 0.1)})
            return cand
        refine_ths = sorted(set(around(coarse_params.thresh_utr) + around(coarse_params.thresh_iat_var) + around(coarse_params.thresh_len_cv)))
        fine_params, fine_score, fine_summary = search(refine_ths, seed_best=coarse_params)
    else:
        fine_params, fine_score, fine_summary = None, coarse_score, coarse_summary

    best: Optional[Dict[str, Any]] = None
    best_score = fine_score
    if fine_params is not None:
        best = {
            "score": best_score,
            "params": asdict(fine_params),
            "env": fine_params.to_env(),
            "summary": fine_summary,
        }

    searched = {
        "thresholds_coarse": ths,
        "weights": wts,
        "continuous_attack_windows": caws,
        "coarse_best": None if coarse_params is None else coarse_params.to_env(),
        "coarse_score": coarse_score,
        "coarse_summary": coarse_summary,
    }
    return {"best": best, "searched": searched}

