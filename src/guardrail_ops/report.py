"""점검 결과를 Markdown과 단일 HTML 파일로 만든다."""

from __future__ import annotations

import re
from html import escape

from .controls import CONTROLS
from .model import SEVERITIES, SEVERITY_KO


def _md(value: str) -> str:
    text = escape(" ".join(str(value).split()), quote=False)
    return re.sub(r"([\\|\[\]*_`])", r"\\\1", text)


def markdown(result: dict) -> str:
    s, c = result["summary"], result["coverage"]
    out = [f"# 보안 점검 결과 {result['as_of']}", "",
           f"조치 필요 **{s['open']}건**, 기한 초과 **{s['overdue']}건**, 승인된 예외 **{s['excepted']}건**", "",
           "| " + " | ".join(SEVERITY_KO[x] for x in SEVERITIES) + " |", "|---:|---:|---:|---:|",
           "| " + " | ".join(str(s["by_severity"][x]) for x in SEVERITIES) + " |", "",
           f"점검 범위: 인원 {c['people']}, 계정 {c['accounts']}, 단말 {c['devices']}, "
           f"AWS 탐지 {c['aws_findings']}, 예외 {c['exceptions']}", "", "## 조치 필요", "",
           "| 심각도 | 항목 | 대상 | 내용 | 할 일 | 기한 |", "|---|---|---|---|---|---|"]
    for f in result["findings"]:
        if f["state"] == "open":
            detail = "; ".join([f["detail"], *f["reasons"]])
            due = f["due"] + (" (초과)" if f["overdue"] else "")
            out.append(f"| {SEVERITY_KO[f['severity']]} | {f['control']} {_md(f['title'])} | "
                       f"{_md(f['subject'])} | {_md(detail)} | {_md(f['action'])} | {due} |")
    out += ["", "## 승인된 예외", "", "| 항목 | 대상 | 이유 | 대신 적용한 조치 | 승인자 | 만료일 |",
            "|---|---|---|---|---|---|"]
    for f in result["findings"]:
        if f["state"] == "excepted":
            e = f["exception"]
            out.append(f"| {f['control']} | {_md(f['subject'])} | {_md(e['reason'])} | "
                       f"{_md(e['alternative'])} | {_md(e['approved_by'])} | {e['expires_on']} |")
    if result["resolved"]:
        out += ["", "## 지난 점검 이후 해결", ""]
        out += [f"- {f['control']} {_md(f['subject'])}" for f in result["resolved"]]
    if result["notes"]:
        out += ["", "## 확인할 점", ""] + [f"- {_md(n)}" for n in result["notes"]]
    return "\n".join(out) + "\n"


CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1c2430;--sub:#5a6575;--line:#d9dee5;--soft:#f4f6f8;
--critical:#b42318;--high:#a34a00;--medium:#6b5b00;--low:#3d5a80;--focus:#1d5fbf}
@media(prefers-color-scheme:dark){:root{--bg:#14181e;--fg:#e8ebef;--sub:#a3adba;--line:#333b46;
--soft:#1d232b;--critical:#ff9489;--high:#ffb070;--medium:#e6cf5c;--low:#9dbfe8;--focus:#8ab8ff}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 system-ui,"Malgun Gothic","Apple SD Gothic Neo",sans-serif;word-break:keep-all;overflow-wrap:anywhere}
main{max-width:1120px;margin:auto;padding:32px 20px 64px}
h1{font-size:26px;line-height:1.3;margin:0}h2{font-size:19px;margin:40px 0 12px}
p{margin:6px 0}.sub{color:var(--sub)}.big{font-size:18px;margin-top:20px}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0}
button{font:inherit;color:inherit;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:6px 12px;cursor:pointer}
button[aria-pressed=true]{background:var(--fg);color:var(--bg);border-color:var(--fg)}
button:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
table{width:100%;border-collapse:collapse;table-layout:fixed}
th,td{text-align:left;vertical-align:top;padding:12px 10px 12px 0;border-bottom:1px solid var(--line)}
th{color:var(--sub);font-weight:600;font-size:13px}
.w1{width:72px}.w2{width:27%}.w5{width:116px}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}
.sev,.late{font-weight:700}.late{color:var(--critical)}td small{display:block;color:var(--sub);font-size:13px}
[hidden]{display:none!important}
@media(max-width:720px){thead{display:none}table,tbody,tr,td,td.w1,td.w2,td.w5{display:block;width:auto}
tr{border-bottom:1px solid var(--line);padding:14px 0}td{border:0;padding:3px 0}
td[data-l]::before{content:attr(data-l) " ";color:var(--sub);font-size:13px}}
"""
JS = """
const buttons=document.querySelectorAll('[data-filter]');
buttons.forEach(b=>b.addEventListener('click',()=>{
 buttons.forEach(x=>x.setAttribute('aria-pressed',String(x===b)));
 document.querySelectorAll('[data-sev]').forEach(r=>{r.hidden=b.dataset.filter!=='all'&&r.dataset.sev!==b.dataset.filter});
}));
"""


def html(result: dict, banner: str = "") -> str:
    s, c, e = result["summary"], result["coverage"], escape
    rows, excepted = [], []
    for f in result["findings"]:
        name = f["title"] if f["control"] == "AWS-01" else CONTROLS[f["control"]]
        head = f"<td class=w2><strong>{e(name)}</strong><small>{e(f['control'])} · {e(f['subject'])}</small></td>"
        if f["state"] == "excepted":
            x = f["exception"]
            excepted.append(f"<tr>{head}<td data-l='이유'>{e(x['reason'])}</td><td data-l='대신 적용'>"
                            f"{e(x['alternative'])}</td><td class=w5 data-l='만료'>{e(x['expires_on'])}</td></tr>")
            continue
        reasons = "".join(f"<small>{e(r)}</small>" for r in f["reasons"])
        late = "<span class=late>기한 초과</span>" if f["overdue"] else ""
        rows.append(
            f"<tr data-sev={f['severity']}><td class='w1 sev {f['severity']}'>{SEVERITY_KO[f['severity']]}</td>"
            f"{head}<td>{e(f['detail'])}{reasons}</td><td data-l='할 일'>{e(f['action'])}</td>"
            f"<td class=w5 data-l='기한'>{f['due']} {late}</td></tr>")
    filters = f"<button type=button data-filter=all aria-pressed=true>전체 {s['open']}</button>" + "".join(
        f"<button type=button data-filter={k} aria-pressed=false>{SEVERITY_KO[k]} {n}</button>"
        for k, n in s["by_severity"].items())
    extra = ""
    if excepted:
        extra += ("<h2>승인된 예외</h2><table><thead><tr><th class=w2>항목</th><th>이유</th>"
                  "<th>대신 적용한 조치</th><th class=w5>만료일</th></tr></thead><tbody>"
                  + "".join(excepted) + "</tbody></table>")
    if result["resolved"]:
        extra += "<h2>지난 점검 이후 해결</h2><ul>" + "".join(
            f"<li>{e(f['control'])} {e(f['subject'])}</li>" for f in result["resolved"]) + "</ul>"
    if result["notes"]:
        extra += "<h2>확인할 점</h2><ul>" + "".join(f"<li>{e(n)}</li>" for n in result["notes"]) + "</ul>"
    note = f"<p class=sub>{e(banner)}</p>" if banner else ""
    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>보안 점검 결과 {result['as_of']}</title><style>{CSS}</style></head><body><main>
<h1>보안 점검 결과</h1><p class=sub>기준일 {result['as_of']} · 인원 {c['people']} · 계정 {c['accounts']} · 단말 {c['devices']} · AWS 탐지 {c['aws_findings']}</p>{note}
<p class=big>조치 필요 <strong>{s['open']}건</strong>, 그중 기한 초과 <strong>{s['overdue']}건</strong></p>
<div class=filters role=group aria-label="심각도로 거르기">{filters}</div>
<table><thead><tr><th class=w1>심각도</th><th class=w2>항목과 대상</th><th>확인한 내용</th><th>할 일</th><th class=w5>기한</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>{extra}
</main><script>{JS}</script></body></html>
"""
