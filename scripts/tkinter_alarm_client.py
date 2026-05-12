#!/usr/bin/env python3
"""
桌面 Tkinter 告警：轮询 /monitor/latest，检测告警上升沿并弹窗。
需图形环境（DISPLAY）；后端需可访问。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

try:
    import tkinter as tk
    from tkinter import messagebox
except ImportError:
    print("tkinter not available (install python3-tk)", file=sys.stderr)
    sys.exit(1)


def fetch_latest(api_base: str, timeout: float) -> dict:
    url = f"{api_base.rstrip('/')}/monitor/latest"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def latest_alarm_image_url(api_base: str, timeout: float) -> str:
    try:
        url = f"{api_base.rstrip('/')}/alarms/list?limit=1"
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        alarms = data.get("alarms") or []
        if not alarms:
            return ""
        img = alarms[0].get("image")
        if isinstance(img, str) and img.startswith("/"):
            return f"{api_base.rstrip('/')}{img}"
        return ""
    except Exception:
        return ""


def alarm_from_kinds(data: dict) -> tuple[bool, dict]:
    kinds = data.get("kinds") or {}
    for key in ("detect_live", "detect_pcap"):
        block = kinds.get(key)
        if not isinstance(block, dict):
            continue
        resp = block.get("response")
        if isinstance(resp, dict) and resp.get("alarm"):
            return True, {"kind": key, **resp}
    return False, {}


class App:
    def __init__(self, api: str, interval_ms: int, timeout: float) -> None:
        self.api = api
        self.interval_ms = interval_ms
        self.timeout = timeout
        self.last_alarm = False
        self.root = tk.Tk()
        self.root.withdraw()
        self.root.title("LDoS Alarm Client")

    def tick(self) -> None:
        try:
            data = fetch_latest(self.api, self.timeout)
            firing, detail = alarm_from_kinds(data)
            if firing and not self.last_alarm:
                fk = detail.get("flow_key") or "-"
                aw = detail.get("alarm_at_window")
                msg = f"LDoS 告警\n\n来源: {detail.get('kind')}\nflow: {fk}\nalarm_at_window: {aw}"
                img = latest_alarm_image_url(self.api, self.timeout)
                if img:
                    msg += f"\n\n最近告警截图: {img}"
                messagebox.showwarning("LDoS ALARM", msg)
            self.last_alarm = firing
        except urllib.error.URLError as e:
            pass
        except json.JSONDecodeError:
            pass
        self.root.after(self.interval_ms, self.tick)

    def run(self) -> None:
        self.root.after(100, self.tick)
        self.root.mainloop()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default=os.environ.get("LDOS_API", "http://127.0.0.1:8034"))
    ap.add_argument("--interval-ms", type=int, default=2000)
    ap.add_argument("--timeout", type=float, default=10.0)
    args = ap.parse_args()
    App(args.api, args.interval_ms, args.timeout).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
