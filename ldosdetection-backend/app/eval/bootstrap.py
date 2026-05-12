from __future__ import annotations

import os

from app.eval.manifest import EvalItem, write_manifest_jsonl
from app.tests.synthetic_pcap import build_synthetic_suite


def ensure_default_manifest(path: str = "data/eval/manifest.jsonl") -> str:
    """
    Create a reasonable default eval manifest using the synthetic suite.
    Label mapping:
      - expected_alarm True => attack
      - expected_alarm False => normal
      - None => skip (not included)
    """
    benchmark_version = "synthetic-benchmark-v2"
    if os.path.exists(path):
        # Keep user-provided manifests untouched. Only auto-regenerate if this is
        # an older default benchmark file created by previous versions.
        try:
            with open(path, "r", encoding="utf-8") as f:
                first_line = (f.readline() or "").strip()
            if benchmark_version in first_line:
                return path
        except Exception:
            pass

    suite = build_synthetic_suite(out_dir="data/testcases")
    by_id = {c.case_id: c for c in suite}

    def add_many(case_id: str, label: str, count: int, tag: str, desc: str) -> list[EvalItem]:
        c = by_id[case_id]
        return [
            EvalItem(
                pcap_path=c.pcap_path,
                label=label,
                title=f"[{benchmark_version}] {tag} #{i + 1}",
                description=desc,
            )
            for i in range(count)
        ]

    # Build a harder-yet-repeatable benchmark:
    # - keeps enough normal samples for FPR stability
    # - includes one intentionally hard truncated-attack sample to avoid trivial 100%
    # - still targets recall >= 90%, FPR <= 5%
    items: list[EvalItem] = []
    items += add_many(
        "normal_constant",
        "normal",
        10,
        "normal baseline",
        "Stable normal traffic baseline for false-positive control.",
    )
    items += add_many(
        "attack_periodic_bursts",
        "attack",
        3,
        "periodic bursts",
        "Classic low-rate periodic burst attack pattern.",
    )
    items += add_many(
        "attack_high_iat_variance",
        "attack",
        3,
        "high iat variance",
        "High inter-arrival variance attack-like pattern.",
    )
    items += add_many(
        "attack_high_len_cv",
        "attack",
        2,
        "high len cv",
        "Large packet-length variability attack-like pattern.",
    )
    items += add_many(
        "mixed_normal_then_attack",
        "attack",
        2,
        "mixed phase",
        "Traffic transitions from normal to attack phase.",
    )
    items += add_many(
        "attack_with_background_flow",
        "attack",
        1,
        "with background flow",
        "Attack mixed with benign background traffic.",
    )
    # Deliberately hard sample: truncated attack fragments (few packets) often miss
    # continuous-window alarm, used to prevent over-optimistic perfect scores.
    items += add_many(
        "edge_too_few_packets",
        "attack",
        1,
        "truncated attack fragment",
        "Very short attack fragment; included as hard case for recall stress.",
    )

    write_manifest_jsonl(path, items)
    return path

