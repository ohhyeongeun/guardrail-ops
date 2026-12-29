"""Slack Incoming Webhook 형식의 요약 알림."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from .model import SEVERITY_KO, InputError


def build_message(result: dict, limit: int = 5) -> dict:
    s = result["summary"]
    counts = ", ".join(f"{SEVERITY_KO[k]} {v}" for k, v in s["by_severity"].items())
    lines = [f"보안 점검 {result['as_of']}: 조치 필요 {s['open']}건 ({counts}), 기한 초과 {s['overdue']}건"]
    urgent = [f for f in result["findings"] if f["state"] == "open" and f["severity"] == "critical"]
    # 채널에는 이름이나 계정 대신 번호만 보낸다. 상세 내용은 권한이 있는 보고서에서 본다.
    lines += [f"• {f['id']} {f['control']} 기한 {f['due']}" for f in urgent[:limit]]
    if len(urgent) > limit:
        lines.append(f"• 그 밖의 긴급 {len(urgent) - limit}건")
    return {"text": "\n".join(lines)}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def send(url: str, message: dict) -> None:
    if not url.startswith("https://"):
        raise InputError("GUARDRAIL_WEBHOOK_URL은 https:// 주소여야 합니다")
    request = urllib.request.Request(
        url, json.dumps(message).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=10):
            pass
    except urllib.error.HTTPError as e:
        raise InputError(f"알림 전송 실패: HTTP {e.code}") from None
    except (OSError, ValueError):
        raise InputError("알림 전송 실패: 주소나 네트워크를 확인하세요") from None  # 주소는 비밀값이라 출력하지 않는다.
