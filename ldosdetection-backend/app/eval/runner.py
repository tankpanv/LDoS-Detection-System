from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional

from app.core.config import settings
from app.detection.weighted_vote import detect_windows
from app.eval.manifest import EvalItem, load_manifest_jsonl
from app.features.extractor import compute_features, normalize_feature_windows
from app.services.pcap import infer_flow_key, read_pcap_tcp_points
from app.services.params import get_params
from app.visualization.plots import save_detection_plot


@dataclass(frozen=True)
class EvalResult:
    pcap_path: str
    label: str
    predicted_alarm: bool
    alarm_at_window: Optional[int]
    windows_count: int
    flow_key: Optional[str]
    detection_ms: float
    plot_path: Optional[str]
    title: str = ""
    description: str = ""


def _window_reasons(w) -> List[str]:
    params = get_params()
    reasons: List[str] = []
    if w.utr >= params.thresh_utr:
        reasons.append("UTR>=THRESH_UTR")
    if w.iat_var >= params.thresh_iat_var:
        reasons.append("IAT_VAR>=THRESH_IAT_VAR")
    if w.len_cv >= params.thresh_len_cv:
        reasons.append("LEN_CV>=THRESH_LEN_CV")
    return reasons


def _metrics(results: List[EvalResult]) -> Dict[str, Any]:
    # label: "attack" => positive, "normal" => negative
    tp = fp = tn = fn = 0
    det_times: List[float] = []

    for r in results:
        is_pos = r.label.lower() == "attack"
        pred = bool(r.predicted_alarm)
        if is_pos and pred:
            tp += 1
            det_times.append(r.detection_ms)
        elif is_pos and not pred:
            fn += 1
        elif (not is_pos) and pred:
            fp += 1
        else:
            tn += 1

    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0  # detection rate
    fpr = fp / (fp + tn) if (fp + tn) else 0.0     # false positive rate
    avg_det_ms = sum(det_times) / len(det_times) if det_times else 0.0
    return {
        "total": total,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": accuracy,
        "recall": recall,
        "false_positive_rate": fpr,
        "avg_detection_ms": avg_det_ms,
    }


def _build_error_analysis(
    items: List[EvalItem],
    eval_results: List[EvalResult],
    det_windows_map: Dict[str, list[Any]],
) -> Dict[str, Any]:
    fp_cases: List[Dict[str, Any]] = []
    fn_cases: List[Dict[str, Any]] = []

    for it, er in zip(items, eval_results):
        is_attack = it.label.lower() == "attack"
        pred_alarm = bool(er.predicted_alarm)
        dw = det_windows_map.get(er.pcap_path, [])
        attack_windows = [r for r in dw if bool(r.is_attack)]
        top_by_score = sorted(dw, key=lambda x: float(x.score), reverse=True)[:3]

        if (not is_attack) and pred_alarm:
            fp_cases.append(
                {
                    "pcap_path": er.pcap_path,
                    "title": er.title,
                    "flow_key": er.flow_key,
                    "alarm_at_window": er.alarm_at_window,
                    "reason": "Predicted alarm on normal-labeled sample.",
                    "attack_windows_count": len(attack_windows),
                    "attack_windows": [
                        {
                            "index": int(r.window.index),
                            "score": float(r.score),
                            "reasons": _window_reasons(r.window),
                        }
                        for r in attack_windows[:5]
                    ],
                }
            )

        if is_attack and (not pred_alarm):
            fn_cases.append(
                {
                    "pcap_path": er.pcap_path,
                    "title": er.title,
                    "flow_key": er.flow_key,
                    "reason": "Missed attack-labeled sample (no continuous alarm).",
                    "top_windows": [
                        {
                            "index": int(r.window.index),
                            "score": float(r.score),
                            "reasons": _window_reasons(r.window),
                        }
                        for r in top_by_score
                    ],
                }
            )

    return {
        "fp_count": len(fp_cases),
        "fn_count": len(fn_cases),
        "fp_cases": fp_cases,
        "fn_cases": fn_cases,
    }


def run_eval(manifest_path: str = "data/eval/manifest.jsonl") -> Dict[str, Any]:
    items = load_manifest_jsonl(manifest_path)
    results: List[EvalResult] = []
    det_windows_map: Dict[str, list[Any]] = {}

    for it in items:
        t0 = time.perf_counter()
        points, total_packets, total_tcp_packets = read_pcap_tcp_points(it.pcap_path)
        raw = compute_features(points, window_size=settings.window_size, step=settings.window_step)
        windows = normalize_feature_windows(raw)
        det_results, alarm, alarm_at = detect_windows(windows)
        det_windows_map[it.pcap_path] = det_results
        # Detection latency metric should reflect detection stage itself.
        # Plot rendering is IO/visualization overhead and excluded from detection_ms.
        dt_ms = (time.perf_counter() - t0) * 1000.0
        plot_path = save_detection_plot(det_results, out_dir="data/plots")
        results.append(
            EvalResult(
                pcap_path=it.pcap_path,
                label=it.label,
                predicted_alarm=bool(alarm),
                alarm_at_window=alarm_at,
                windows_count=len(det_results),
                flow_key=infer_flow_key(points),
                detection_ms=dt_ms,
                plot_path=plot_path,
                title=it.title,
                description=it.description,
            )
        )

    metrics = _metrics(results)
    error_analysis = _build_error_analysis(items, results, det_windows_map)
    out = {
        "manifest_path": manifest_path,
        "metrics": metrics,
        "results": [asdict(r) for r in results],
        "error_analysis": error_analysis,
    }
    os.makedirs("data/logs", exist_ok=True)
    with open("data/logs/eval_report.json", "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    return out

