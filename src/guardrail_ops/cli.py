"""명령줄 진입점."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import date
from pathlib import Path

from . import __version__, evidence, notify, redact, report
from .controls import run
from .load import load_dataset
from .model import SEVERITIES, SEVERITY_KO, InputError


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise InputError(f"{path}: 읽을 수 없습니다 ({e})") from None
    if not isinstance(value, dict):
        raise InputError(f"{path}: JSON 객체가 아닙니다")
    return value


def _report(path: Path) -> dict:
    value = _json(path)
    if value.get("schema") != 1 or "findings" not in value:
        raise InputError(f"{path}: guardrail이 만든 report.json이 아닙니다")
    return value


def cmd_check(args) -> int:
    previous = _report(args.previous) if args.previous else None
    result = run(load_dataset(args.data), args.as_of, previous)
    s = result["summary"]
    print(f"조치 필요 {s['open']}건, 기한 초과 {s['overdue']}건, 승인된 예외 {s['excepted']}건")
    for f in result["findings"]:
        if f["state"] == "open":
            line = f"[{SEVERITY_KO[f['severity']]}] {f['control']} {f['subject']}: {f['detail']}"
            print(re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", line))
    if args.out:
        _write(args.out / "report.json", json.dumps(result, ensure_ascii=False, indent=2) + "\n")
        _write(args.out / "report.md", report.markdown(result))
        _write(args.out / "report.html", report.html(result, args.banner))
        evidence.write_manifest(args.data, args.out, result["as_of"])
        print(f"저장: {args.out}")
    if args.fail_on == "none":
        return 0
    limit = SEVERITIES.index(args.fail_on)
    return int(any(s["by_severity"][x] for x in SEVERITIES[:limit + 1]))


def cmd_verify(args) -> int:
    problems = evidence.verify(args.out, args.data)
    print("\n".join(problems) or "증적이 기록과 일치합니다")
    return int(bool(problems))


def cmd_prompt(args) -> int:
    data = load_dataset(args.data)
    text, mapping = redact.build_prompt(run(data, args.as_of), data)
    _write(args.out, text)
    _write(args.mapping, json.dumps(mapping, ensure_ascii=False, indent=2) + "\n")
    print(f"AI에 보낼 파일: {args.out}\n보내면 안 되는 대응표: {args.mapping}")
    return 0


def cmd_restore(args) -> int:
    try:
        answer = args.answer.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise InputError(f"{args.answer}: 읽을 수 없습니다 ({e})") from None
    text, unknown = redact.restore(answer, _json(args.mapping))
    print(text)
    if unknown:
        print("대응표에 없는 가명입니다. AI가 지어냈을 수 있습니다: " + ", ".join(unknown), file=sys.stderr)
    return int(bool(unknown))


def cmd_notify(args) -> int:
    message = notify.build_message(_report(args.report))
    print(message["text"])
    if args.send:
        notify.send(os.environ.get("GUARDRAIL_WEBHOOK_URL", ""), message)
        print("전송했습니다")
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="guardrail", description="보안 운영 점검 도구")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    def command(name, func, text):
        c = sub.add_parser(name, help=text)
        c.set_defaults(func=func)
        return c

    def source(c):
        c.add_argument("--data", type=Path, required=True, help="입력 파일 폴더")
        c.add_argument("--as-of", type=date.fromisoformat, default=date.today(), help="기준일 YYYY-MM-DD")

    c = command("check", cmd_check, "점검하고 보고서와 증적을 만든다")
    source(c)
    c.add_argument("--out", type=Path, help="결과 폴더")
    c.add_argument("--previous", type=Path, help="직전 report.json. 신규·해결 항목을 비교한다")
    c.add_argument("--fail-on", choices=(*SEVERITIES, "none"), default="critical",
                   help="이 심각도 이상이 남아 있으면 종료 코드 1 (기본 critical)")
    c.add_argument("--banner", default="", help="HTML 보고서 위에 넣을 안내 문구")

    c = command("verify", cmd_verify, "증적이 바뀌지 않았는지 확인한다")
    c.add_argument("out", type=Path)
    c.add_argument("--data", type=Path, help="입력 파일까지 대조할 때 지정")

    c = command("ai-prompt", cmd_prompt, "식별 정보를 가린 AI 요청문을 만든다")
    source(c)
    c.add_argument("--out", type=Path, default=Path("out/ai-prompt.md"))
    c.add_argument("--mapping", type=Path, default=Path("out/mapping.json"))

    c = command("ai-restore", cmd_restore, "AI 답변의 가명을 되돌린다")
    c.add_argument("answer", type=Path)
    c.add_argument("--mapping", type=Path, default=Path("out/mapping.json"))

    c = command("notify", cmd_notify, "알림 문구를 보여 준다. --send를 붙이면 전송한다")
    c.add_argument("report", type=Path)
    c.add_argument("--send", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except InputError as e:
        print(f"입력 오류: {e}", file=sys.stderr)
        return 2
