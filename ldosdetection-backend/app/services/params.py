from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional

from app.core.config import settings


@dataclass(frozen=True)
class DetectionParams:
    weight_utr: float
    weight_iat_var: float
    weight_len_cv: float
    thresh_utr: float
    thresh_iat_var: float
    thresh_len_cv: float
    continuous_attack_windows: int

    def to_env(self) -> Dict[str, Any]:
        return {
            "WEIGHT_UTR": self.weight_utr,
            "WEIGHT_IAT_VAR": self.weight_iat_var,
            "WEIGHT_LEN_CV": self.weight_len_cv,
            "THRESH_UTR": self.thresh_utr,
            "THRESH_IAT_VAR": self.thresh_iat_var,
            "THRESH_LEN_CV": self.thresh_len_cv,
            "CONTINUOUS_ATTACK_WINDOWS": self.continuous_attack_windows,
        }


_override: Optional[DetectionParams] = None


def get_params() -> DetectionParams:
    if _override is not None:
        return _override
    return DetectionParams(
        weight_utr=settings.weight_utr,
        weight_iat_var=settings.weight_iat_var,
        weight_len_cv=settings.weight_len_cv,
        thresh_utr=settings.thresh_utr,
        thresh_iat_var=settings.thresh_iat_var,
        thresh_len_cv=settings.thresh_len_cv,
        continuous_attack_windows=settings.continuous_attack_windows,
    )


def set_override(params: Optional[DetectionParams]) -> None:
    global _override
    _override = params


def get_override_dict() -> Optional[Dict[str, Any]]:
    if _override is None:
        return None
    return asdict(_override)

