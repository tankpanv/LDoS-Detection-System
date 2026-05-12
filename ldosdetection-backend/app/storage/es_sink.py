from __future__ import annotations

import base64
import json
import ssl
from datetime import datetime, timezone
from typing import Any, List, Optional
from urllib import error, request

from app.core.config import settings


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _index_name(event_type: str, now: Optional[datetime] = None) -> str:
    ts = now or _now_utc()
    date_str = ts.strftime("%Y.%m.%d")
    safe_type = "".join(ch if ch.isalnum() or ch in {"_", "-"} else "_" for ch in event_type.lower())
    return f"{settings.es_index_prefix}-{safe_type}-{date_str}"


def _es_request(method: str, path: str, body: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    base = settings.es_url.rstrip("/")
    data = None
    headers = {"content-type": "application/json"}
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")

    if settings.es_username:
        token = base64.b64encode(f"{settings.es_username}:{settings.es_password}".encode("utf-8")).decode("utf-8")
        headers["authorization"] = f"Basic {token}"

    req = request.Request(url=f"{base}{path}", method=method, data=data, headers=headers)
    ctx = None
    if base.startswith("https://") and not settings.es_verify_tls:
        ctx = ssl._create_unverified_context()  # noqa: SLF001

    try:
        with request.urlopen(req, timeout=settings.es_timeout_sec, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            if not raw:
                return {"ok": True, "status": resp.status}
            obj = json.loads(raw)
            obj["_http_status"] = resp.status
            return obj
    except error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"ES HTTP {e.code}: {detail}") from e
    except Exception as e:
        raise RuntimeError(f"ES request failed: {e}") from e


def es_enabled() -> bool:
    return bool(settings.es_enabled)


def emit_event(event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    if not es_enabled():
        return {"ok": False, "disabled": True}
    now = _now_utc()
    doc = {
        "@timestamp": now.isoformat(),
        "event_type": event_type,
        "service": "ldosdetection-backend",
        "payload": payload,
    }
    idx = _index_name(event_type, now=now)
    return _es_request("POST", f"/{idx}/_doc", body=doc)


def es_health() -> dict[str, Any]:
    """Backward-compatible minimal health; prefer es_full_status for UI/checklists."""
    return es_full_status()


def es_full_status() -> dict[str, Any]:
    """
    Elasticsearch integration status + actionable hints for operators / Kibana setup.
    """
    hints: List[str] = []
    next_steps: List[str] = []

    if not es_enabled():
        hints.append("后端当前未写入 Elasticsearch（ES_ENABLED=false）。")
        next_steps.append("在 ldosdetection-backend/.env 中设置 ES_ENABLED=true，并填写 ES_URL / ES_USERNAME / ES_PASSWORD。")
        next_steps.append("部署步骤见 docs/KIBANA_SETUP.md；验收清单见 docs/KIBANA_ACCEPTANCE_CHECKLIST.md。")
        return {
            "enabled": False,
            "ok": False,
            "detail": "ES_ENABLED=false",
            "hints": hints,
            "next_steps": next_steps,
        }

    try:
        ping = _es_request("GET", "/_cluster/health")
        cluster_status = ping.get("status")
        hints.append(f"集群状态为「{cluster_status}」（开发环境 yellow/green 均可）。")
        hints.append(f"索引前缀为「{settings.es_index_prefix}」，文档内含字段 event_type、payload。")
        next_steps.append("写入测试事件：curl -s -X POST http://127.0.0.1:8034/integrations/es/test")
        next_steps.append("导入仪表盘：scripts/kibana_import_dashboard.sh（见 docs/KIBANA_SETUP.md）")
        next_steps.append("5 分钟验收：docs/KIBANA_ACCEPTANCE_CHECKLIST.md")
        return {
            "enabled": True,
            "ok": True,
            "cluster_name": ping.get("cluster_name"),
            "status": cluster_status,
            "number_of_nodes": ping.get("number_of_nodes"),
            "active_primary_shards": ping.get("active_primary_shards"),
            "es_url": settings.es_url,
            "index_prefix": settings.es_index_prefix,
            "hints": hints,
            "next_steps": next_steps,
        }
    except Exception as e:
        hints.append("无法连接 Elasticsearch，请确认进程已启动且网络可达。")
        hints.append("核对 ES_URL、账号密码；HTTPS 自签名见 ES_VERIFY_TLS。")
        next_steps.append("一键启动：ES_PASSWORD=changeme scripts/kibana_stack.sh start")
        next_steps.append("排查详见 docs/KIBANA_SETUP.md 第 8 节常见问题")
        return {
            "enabled": True,
            "ok": False,
            "detail": str(e),
            "es_url": settings.es_url,
            "index_prefix": settings.es_index_prefix,
            "hints": hints,
            "next_steps": next_steps,
        }

