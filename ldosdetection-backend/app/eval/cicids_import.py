from __future__ import annotations

import os
from typing import Iterable

from app.eval.manifest import EvalItem, write_manifest_jsonl


_PCAP_EXTS = (".pcap", ".pcapng")
_NORMAL_HINTS = ("benign", "normal")
_ATTACK_HINTS = (
    "attack",
    "dos",
    "ddos",
    "slowloris",
    "slowhttptest",
    "hulk",
    "goldeneye",
    "heartbleed",
    "bot",
    "bruteforce",
    "infiltration",
    "portscan",
    "webattack",
)


def _iter_pcaps(dataset_dir: str) -> Iterable[str]:
    for root, _dirs, files in os.walk(dataset_dir):
        for name in files:
            lower = name.lower()
            if lower.endswith(_PCAP_EXTS):
                yield os.path.join(root, name)


def _infer_label(path: str) -> str:
    s = path.lower()
    if any(k in s for k in _NORMAL_HINTS):
        return "normal"
    if any(k in s for k in _ATTACK_HINTS):
        return "attack"
    # default to attack to avoid under-reporting suspicious unknown classes
    return "attack"


def build_manifest_from_cicids(dataset_dir: str, out_path: str = "data/eval/manifest.cicids2017.jsonl") -> dict:
    dataset_dir = os.path.abspath(dataset_dir)
    if not os.path.isdir(dataset_dir):
        raise FileNotFoundError(f"dataset_dir not found: {dataset_dir}")

    items: list[EvalItem] = []
    normal = 0
    attack = 0

    for p in _iter_pcaps(dataset_dir):
        label = _infer_label(p)
        rel = os.path.relpath(p, dataset_dir)
        title = rel.replace("\\", "/")
        desc = "Imported from CICIDS2017 directory scan; label inferred by path keywords."
        items.append(EvalItem(pcap_path=p, label=label, title=title, description=desc))
        if label == "normal":
            normal += 1
        else:
            attack += 1

    if not items:
        raise ValueError(f"no .pcap/.pcapng found under: {dataset_dir}")

    write_manifest_jsonl(out_path, items)
    return {
        "dataset_dir": dataset_dir,
        "manifest_path": out_path,
        "total": len(items),
        "normal": normal,
        "attack": attack,
        "note": "Please manually spot-check labels for edge-case filenames.",
    }

