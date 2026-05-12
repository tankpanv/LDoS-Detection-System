from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Iterator, List, Optional


@dataclass(frozen=True)
class EvalItem:
    pcap_path: str
    label: str  # "attack" | "normal"
    title: str = ""
    description: str = ""


def load_manifest_jsonl(path: str) -> List[EvalItem]:
    if not os.path.exists(path):
        raise FileNotFoundError(f"manifest not found: {path}")
    items: List[EvalItem] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            items.append(
                EvalItem(
                    pcap_path=str(obj["pcap_path"]),
                    label=str(obj["label"]),
                    title=str(obj.get("title", "")),
                    description=str(obj.get("description", "")),
                )
            )
    return items


def write_manifest_jsonl(path: str, items: List[EvalItem]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for it in items:
            f.write(
                json.dumps(
                    {
                        "pcap_path": it.pcap_path,
                        "label": it.label,
                        "title": it.title,
                        "description": it.description,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )

