from __future__ import annotations

import json
import os
from dataclasses import asdict
from typing import Any, Dict, List, Optional

from app.core.config import settings
from app.detection.weighted_vote import detect_windows
from app.features.extractor import compute_features, normalize_feature_windows
from app.services.pcap import infer_attack_trace, infer_flow_key, read_pcap_tcp_points
from app.services.params import DetectionParams, get_params
from app.tests.synthetic_pcap import SyntheticCase, build_synthetic_suite
from app.visualization.plots import save_detection_plot


def _explain_window(w) -> list[str]:
    params = get_params()
    reasons: list[str] = []
    if w.utr >= params.thresh_utr:
        reasons.append("UTR≥THRESH_UTR")
    if w.iat_var >= params.thresh_iat_var:
        reasons.append("IAT_VAR≥THRESH_IAT_VAR")
    if w.len_cv >= params.thresh_len_cv:
        reasons.append("LEN_CV≥THRESH_LEN_CV")
    return reasons


def run_case(case: SyntheticCase, limit_packets: Optional[int] = None, params: Optional[DetectionParams] = None) -> Dict[str, Any]:
    points, total_packets, total_tcp_packets = read_pcap_tcp_points(case.pcap_path, limit=limit_packets)
    flow_key = infer_flow_key(points)
    raw_windows = compute_features(points, window_size=settings.window_size, step=settings.window_step)
    windows = normalize_feature_windows(raw_windows)
    det_results, alarm, alarm_at = detect_windows(windows, params=params)
    plot_path = save_detection_plot(det_results, out_dir="data/plots")

    # Explain which thresholds were hit in windows that became attack
    attack_windows = [r for r in det_results if r.is_attack]
    explain: dict[str, Any] = {
        "attack_windows": [
            {"index": r.window.index, "score": r.score, "reasons": _explain_window(r.window)} for r in attack_windows[:20]
        ],
        "attack_windows_count": len(attack_windows),
    }

    expected = case.expected_alarm
    pass_expected: Optional[bool]
    if expected is None:
        pass_expected = None
    else:
        pass_expected = bool(alarm) == bool(expected)

    verdict = "疑似LDoS攻击" if alarm else "正常流量"

    return {
        "case": asdict(case),
        "flow_key": flow_key,
        "attack_trace": attack_trace,
        "verdict": verdict,
        "total_packets": total_packets,
        "total_tcp_packets": total_tcp_packets,
        "window_size": settings.window_size,
        "window_step": settings.window_step,
        "windows_count": len(det_results),
        "alarm": alarm,
        "alarm_at_window": alarm_at,
        "plot_path": plot_path,
        "explain": explain,
        "expected_alarm": expected,
        "pass_expected": pass_expected,
    }


def run_suite(out_dir: str = "data/testcases", params: Optional[DetectionParams] = None) -> Dict[str, Any]:
    cases = build_synthetic_suite(out_dir=out_dir)
    results: List[Dict[str, Any]] = []
    for c in cases:
        results.append(run_case(c, params=params))

    passed = [r for r in results if r["pass_expected"] is True]
    failed = [r for r in results if r["pass_expected"] is False]
    skipped = [r for r in results if r["pass_expected"] is None]

    summary = {
        "total": len(results),
        "passed": len(passed),
        "failed": len(failed),
        "skipped": len(skipped),
        "results": results,
    }
    os.makedirs("data/logs", exist_ok=True)
    with open("data/logs/test_suite.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    return summary


def main() -> None:
    summary = run_suite()
    print(json.dumps({k: v for k, v in summary.items() if k != "results"}, ensure_ascii=False))


if __name__ == "__main__":
    main()

