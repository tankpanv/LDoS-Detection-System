#!/usr/bin/env python3
"""
轻量防御联动：轮询后端 /monitor/latest，在告警时 dry-run 打印或执行自定义 hook。
不含默认真实封禁（避免误伤）；生产环境请通过 --hook 调用 iptables/nftables/ACL。
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request


def fetch_latest(api_base: str, timeout: float) -> dict:
    url = f"{api_base.rstrip('/')}/monitor/latest"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def extract_alarm(data: dict) -> tuple[bool, dict]:
    kinds = data.get("kinds") or {}
    for key in ("detect_live", "detect_pcap"):
        block = kinds.get(key)
        if not isinstance(block, dict):
            continue
        inner = block.get("response")
        if isinstance(inner, dict) and inner.get("alarm"):
            return True, {"source_kind": key, "response": inner}
    latest = data.get("latest")
    if isinstance(latest, dict) and latest.get("kind") in ("detect_live", "detect_pcap"):
        payload = latest.get("payload") or {}
        resp = payload.get("response")
        if isinstance(resp, dict) and resp.get("alarm"):
            return True, {"source_kind": latest["kind"], "response": resp}
    return False, {}


def main() -> int:
    ap = argparse.ArgumentParser(description="LDoS defense hook (poll monitor/latest)")
    ap.add_argument("--api", default=os.environ.get("LDOS_API", "http://127.0.0.1:8034"))
    ap.add_argument("--once", action="store_true", help="poll once and exit")
    ap.add_argument("--interval", type=float, default=2.0, help="seconds between polls")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--execute", action="store_true", help="without this flag: print only (dry-run)")
    ap.add_argument(
        "--hook",
        default="",
        help="shell command; alarm JSON passed via env LDOS_ALARM_JSON",
    )
    args = ap.parse_args()
    dry_run = not args.execute

    def handle(payload: dict) -> None:
        blob = json.dumps(payload, ensure_ascii=False)
        print(f"[ALARM] {blob}", flush=True)
        if dry_run:
            print("[dry-run] would run hook; pass --execute --hook '...' to act", flush=True)
            return
        if not args.hook.strip():
            print("[execute] no --hook given; nothing executed", flush=True)
            return
        env = os.environ.copy()
        env["LDOS_ALARM_JSON"] = blob
        subprocess.run(args.hook, shell=True, env=env, check=False)

    last_seen = False
    while True:
        try:
            data = fetch_latest(args.api, args.timeout)
            firing, info = extract_alarm(data)
            if firing and not last_seen:
                handle(info)
            last_seen = firing
        except json.JSONDecodeError as e:
            print(f"[warn] bad json: {e}", file=sys.stderr, flush=True)
        except Exception as e:
            print(f"[warn] fetch failed: {e}", file=sys.stderr, flush=True)

        if args.once:
            return 0
        time.sleep(max(0.5, args.interval))


if __name__ == "__main__":
    raise SystemExit(main())
