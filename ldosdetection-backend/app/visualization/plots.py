from __future__ import annotations

import os
from datetime import datetime
from typing import Optional

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from app.detection.weighted_vote import DetectionResult


def save_detection_plot(results: list[DetectionResult], out_dir: str) -> Optional[str]:
    if not results:
        return None

    os.makedirs(out_dir, exist_ok=True)
    xs = [r.window.index for r in results]
    utr = [r.window.utr for r in results]
    iat = [r.window.iat_var for r in results]
    cv = [r.window.len_cv for r in results]
    score = [r.score for r in results]
    attack = [1.0 if r.is_attack else 0.0 for r in results]

    fig, axes = plt.subplots(4, 1, figsize=(10, 9), sharex=True)

    axes[0].plot(xs, utr, label="UTR (norm)")
    axes[0].plot(xs, iat, label="IAT Var (norm)")
    axes[0].plot(xs, cv, label="Len CV (norm)")
    axes[0].set_ylabel("Features")
    axes[0].legend(loc="upper right")

    axes[1].plot(xs, score, color="purple", label="Weighted score")
    axes[1].axhline(0.5, color="gray", linestyle="--", linewidth=1)
    axes[1].set_ylabel("Score")
    axes[1].legend(loc="upper right")

    axes[2].step(xs, attack, where="mid", color="red", label="Attack (per window)")
    axes[2].set_ylabel("Attack")
    axes[2].set_yticks([0, 1])
    axes[2].legend(loc="upper right")

    axes[3].plot(xs, [r.window.end_ts - r.window.start_ts for r in results], label="Window duration (s)")
    axes[3].set_ylabel("Seconds")
    axes[3].set_xlabel("Window index")
    axes[3].legend(loc="upper right")

    fig.tight_layout()
    ts = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"detection_{ts}.png"
    path = os.path.join(out_dir, filename)
    fig.savefig(path, dpi=150)
    plt.close(fig)
    # `app.main` mounts `data/` at `/static`
    return f"/static/plots/{filename}"

