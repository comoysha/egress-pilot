"""ACK-gated webhook alerting (Feishu interactive cards, Slack, Discord, generic JSON)."""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Callable

TIMEOUT_SECONDS = 5
LEVEL_COLORS = {"error": "red", "warning": "orange", "success": "green", "info": "blue"}

Poster = Callable[[str, dict[str, Any]], Any]


def _http_post(url: str, payload: dict[str, Any]) -> dict[str, Any]:
    import requests

    session = requests.Session()
    session.trust_env = False  # Never route alert traffic through the monitored proxy
    resp = session.post(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json; charset=utf-8"},
        timeout=TIMEOUT_SECONDS,
    )
    parsed: dict[str, Any] = {}
    try:
        body = json.loads(resp.text)
        if isinstance(body, dict):
            parsed = body
    except ValueError:
        parsed = {}
    return {"_http_status": resp.status_code, **parsed}


def build_payload(
    title: str,
    markdown: str,
    *,
    level: str = "info",
    note: str = "",
    webhook_type: str = "generic",
    project_tag: str = "EgressPilot",
) -> dict[str, Any]:
    """Build webhook payload formatted for the target channel."""
    wtype = (webhook_type or "generic").strip().lower()
    header_title = f"[{project_tag}] {title}"
    if wtype == "feishu":
        elements: list[dict[str, Any]] = [{"tag": "div", "text": {"tag": "lark_md", "content": markdown}}]
        if note:
            elements.append({"tag": "hr"})
            elements.append({"tag": "note", "elements": [{"tag": "lark_md", "content": note}]})
        return {
            "msg_type": "interactive",
            "card": {
                "config": {"wide_screen_mode": True},
                "header": {
                    "template": LEVEL_COLORS.get(level, "blue"),
                    "title": {"tag": "plain_text", "content": header_title},
                },
                "elements": elements,
            },
        }
    text = f"**{header_title}**\n{markdown}" + (f"\n_{note}_" if note else "")
    if wtype == "slack":
        return {"text": text}
    if wtype == "discord":
        return {"content": text[:1900]}
    return {
        "title": header_title,
        "level": level,
        "markdown": markdown,
        "note": note,
    }


def send_alert(
    title: str,
    markdown: str,
    *,
    level: str = "info",
    note: str = "",
    webhook_url: str | None = None,
    webhook_type: str = "generic",
    poster: Poster | None = None,
) -> bool:
    """Deliver alert notification and return True only when the gateway confirms receipt."""
    url = (webhook_url or os.environ.get("EGRESS_WEBHOOK_URL") or "").strip()
    if not url:
        return False
    wtype = (webhook_type or os.environ.get("EGRESS_WEBHOOK_TYPE") or "generic").strip().lower()
    payload = build_payload(title, markdown, level=level, note=note, webhook_type=wtype)
    try:
        data = (poster or _http_post)(url, payload)
    except Exception as exc:  # noqa: BLE001 - alert errors must never crash probe loop
        # Log only exception class name; message may contain sensitive webhook URLs.
        print(f"[notifier] delivery failed: {type(exc).__name__}", file=sys.stderr)
        return False

    if isinstance(data, bool):
        return data
    if not isinstance(data, dict):
        print("[notifier] response is not a JSON object, treating as undelivered", file=sys.stderr)
        return False

    if wtype == "feishu":
        code = data.get("code", data.get("StatusCode"))
        if code != 0:
            print(f"[notifier] feishu rejected: code={code}", file=sys.stderr)
            return False
        return True

    http_status = data.get("_http_status")
    if http_status is not None:
        ok = 200 <= int(http_status) < 300
        if not ok:
            print(f"[notifier] webhook HTTP {http_status}", file=sys.stderr)
        return ok
    return bool(data.get("ok", True))
