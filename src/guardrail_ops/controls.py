"""점검 항목. 각 함수는 위반 사항만 돌려주고 외부 시스템은 바꾸지 않는다."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import date, timedelta

from .load import Dataset
from .model import SEVERITIES, SEVERITY_KO, ExceptionRule, Finding, InputError, Person

CONTROLS = {
    "ID-01": "퇴사자 활성 계정",
    "ID-02": "소유자 미확인 계정",
    "ID-03": "담당자가 퇴사한 서비스 계정",
    "ID-04": "MFA 미적용",
    "ID-05": "장기 미사용 계정",
    "ID-06": "부서와 맞지 않는 권한",
    "EP-01": "EDR 미수신 단말",
    "EP-02": "디스크 암호화 미적용",
    "EP-03": "보안 패치 지연",
    "EP-04": "퇴사자·미등록자 단말",
    "AWS-01": "AWS 보안 탐지",
    "EX-01": "효력이 없는 예외",
}


def _age(day: date, as_of: date, where: str) -> int:
    if day > as_of:
        raise InputError(f"{where}: 기준일({as_of})보다 미래의 날짜 {day}가 있습니다")
    return (as_of - day).days


def check_accounts(data: Dataset, people: dict[str, Person], as_of: date) -> Iterator[Finding]:
    p = data.policy
    unknown_groups = set()
    for a in data.accounts:
        if a.status != "active":
            continue
        owner = people.get(a.owner_email)
        admin = a.privilege == "admin"
        if owner is None:
            yield Finding("ID-02", a.subject, CONTROLS["ID-02"],
                          f"인사 명단에 없는 소유자: {a.owner_email}" if a.owner_email
                          else "소유자가 적혀 있지 않습니다",
                          "critical" if admin else "high",
                          "시스템 관리자에게 사용처를 확인하고, 확인되지 않으면 정지 후 삭제 절차 진행")
        elif owner.has_left(as_of):
            when = f"{owner.end_date} 퇴사" if owner.end_date else "퇴사 상태"
            if a.kind == "service":
                # 바로 끄면 서비스가 멈출 수 있으므로 정지가 아니라 인계를 제안한다.
                yield Finding("ID-03", a.subject, CONTROLS["ID-03"],
                              f"담당자 {owner.name}: {when}", "high",
                              "새 담당자를 지정하고 비밀값을 교체. 의존 서비스 확인 전에는 정지하지 않기",
                              a.owner_email, since=owner.end_date)
            else:
                after = bool(owner.end_date and a.last_login and a.last_login > owner.end_date)
                yield Finding("ID-01", a.subject, CONTROLS["ID-01"],
                              f"{owner.name}: {when}", "critical",
                              "계정 정지, 세션과 토큰 폐기"
                              + (", 퇴사 후 접속 기록 조사" if after else ""),
                              a.owner_email,
                              [f"퇴사 후 접속 기록 있음 ({a.last_login})"] if after else [],
                              owner.end_date)
            continue  # 정지 또는 인계가 먼저이므로 나머지 항목은 겹쳐 알리지 않는다.

        if a.kind == "human" and a.mfa is not True:
            state = "MFA가 꺼져 있습니다" if a.mfa is False else "MFA 상태를 확인할 수 없습니다"
            yield Finding("ID-04", a.subject, CONTROLS["ID-04"], state,
                          "critical" if admin else "high",
                          "패스키 등 MFA 등록 안내. 등록 전에는 조건부 접근으로 관리 단말만 허용",
                          a.owner_email, ["관리자 권한"] if admin else [])
        if a.last_login is None:
            idle = "사용 기록이 없습니다"
        else:
            days = _age(a.last_login, as_of, a.subject)
            idle = f"{days}일 동안 사용하지 않았습니다" if days > p.dormant_days else ""
        if idle:
            yield Finding("ID-05", a.subject, CONTROLS["ID-05"], idle,
                          "high" if admin else "medium",
                          "소유자에게 필요 여부를 묻고, 필요 없으면 정지. 필요할 때 다시 여는 절차 안내",
                          a.owner_email, ["관리자 권한"] if admin else [])
        if owner:
            unknown_groups |= set(a.groups) - set(p.groups)
            extra = [g for g in a.groups
                     if g in p.groups and owner.department not in p.groups[g]]
            if extra:
                yield Finding("ID-06", a.subject, CONTROLS["ID-06"],
                              f"현재 부서 {owner.department}에 허용되지 않은 그룹: {', '.join(extra)}",
                              "high", "이전 업무 인계가 끝났는지 확인하고 그룹에서 제외",
                              a.owner_email)
    if unknown_groups:
        data.notes.append("정책에 없어 부서 적합성을 판단하지 못한 그룹: "
                          + ", ".join(sorted(unknown_groups)))


def check_devices(data: Dataset, people: dict[str, Person], as_of: date) -> Iterator[Finding]:
    p = data.policy
    for d in data.devices:
        owner = people.get(d.owner_email)
        if owner is None or owner.has_left(as_of):
            why = (f"{owner.name}: 퇴사했지만 단말이 남아 있습니다" if owner
                   else f"인사 명단에 없는 사용자: {d.owner_email}" if d.owner_email
                   else "사용자가 적혀 있지 않습니다")
            yield Finding("EP-04", d.device_id, CONTROLS["EP-04"], why, "high",
                          "단말 회수 여부 확인. 회수되지 않았으면 원격 잠금 검토", d.owner_email,
                          since=owner.end_date if owner else None)
            continue
        if d.edr_last_seen is None:
            edr = "EDR 수신 기록이 없습니다"
        else:
            days = _age(d.edr_last_seen, as_of, d.device_id)
            edr = f"EDR 신호가 {days}일째 없습니다" if days > p.edr_stale_days else ""
        if edr:
            yield Finding("EP-01", d.device_id, CONTROLS["EP-01"], edr, "high",
                          "휴가·교체 여부를 먼저 확인하고 에이전트 재설치", d.owner_email)
        if d.disk_encrypted is not True:
            tool = "FileVault" if "mac" in d.os.lower() else "BitLocker"
            yield Finding("EP-02", d.device_id, CONTROLS["EP-02"],
                          "암호화가 꺼져 있습니다" if d.disk_encrypted is False
                          else "암호화 상태를 확인할 수 없습니다", "high",
                          f"{tool} 적용 후 복구 키 보관 확인", d.owner_email)
        if d.last_patch is None:
            patch = "패치 기록이 없습니다"
        else:
            days = _age(d.last_patch, as_of, d.device_id)
            patch = f"마지막 패치 후 {days}일이 지났습니다" if days > p.patch_max_days else ""
        if patch:
            yield Finding("EP-03", d.device_id, CONTROLS["EP-03"], patch, "medium",
                          "업무 시간을 피해 재시작 일정을 정하고 업데이트", d.owner_email)


def check_aws(data: Dataset, people: dict[str, Person], as_of: date) -> Iterator[Finding]:
    """AWS 심각도에 계정 소유자와 운영 환경 정보를 더해 우선순위를 다시 정한다."""
    iam = {a.account_id: a for a in data.accounts if a.system == "aws"}
    for f in data.aws:
        _age(f.created, as_of, f.id)
        severity, reasons, owner_email = f.severity, [], ""
        if f.production:
            severity = SEVERITIES[max(0, SEVERITIES.index(severity) - 1)]
            reasons.append("운영 환경 자원")
        for user in f.iam_users:
            account = iam.get(user)
            owner = people.get(account.owner_email) if account else None
            if owner is None:
                reasons.append(f"소유자를 알 수 없는 IAM 사용자 {user}")
                severity = "critical" if severity == "high" else severity
                continue
            owner_email = owner_email or owner.email
            if owner.has_left(as_of):
                reasons.append(f"퇴사자 소유 IAM 사용자 {user}")
                severity = "critical"
            elif account.kind == "human" and account.mfa is not True:
                reasons.append(f"MFA가 확인되지 않은 IAM 사용자 {user}")
                severity = SEVERITIES[max(0, SEVERITIES.index(severity) - 1)]
        if severity != f.severity:
            reasons.append(f"AWS 심각도 {SEVERITY_KO[f.severity]}에서 {SEVERITY_KO[severity]}으로 올림")
        yield Finding("AWS-01", f.id, f"{f.product}: {f.title}",
                      "대상: " + ", ".join(f.resources), severity,
                      "탐지 내용을 확인하고 자원 담당자와 조치. 키 유출이 의심되면 키부터 비활성화"
                      if f.iam_users else "자원 담당자와 영향 범위를 확인하고 조치 일정 확정",
                      owner_email, reasons, f.created)


def _exception_problem(rule: ExceptionRule, finding: Finding | None, data: Dataset,
                       people: dict[str, Person], as_of: date) -> str:
    approver = people.get(rule.approved_by.lower())
    length = (rule.expires_on - rule.approved_on).days
    if rule.control not in CONTROLS:
        return f"없는 점검 항목 {rule.control}"
    if rule.control in data.policy.non_exemptible or rule.control == "EX-01":
        return "정책상 예외를 허용하지 않는 항목"
    if rule.approved_on > as_of:
        return "승인일이 기준일보다 미래"
    if rule.expires_on < as_of:
        return f"{rule.expires_on}에 만료"
    if length > data.policy.exception_max_days:
        return f"예외 기간 {length}일이 최대 {data.policy.exception_max_days}일을 넘음"
    if approver is None or approver.has_left(as_of):
        return "승인자가 재직자 명단에 없음"
    if finding and finding.owner == approver.email:
        return "본인이 본인의 예외를 승인"
    return ""


def apply_exceptions(findings: list[Finding], data: Dataset, people: dict[str, Person],
                     as_of: date) -> list[Finding]:
    index = {(f.control, f.subject): f for f in findings}
    extra = []
    for rule in data.exceptions:
        target = index.get((rule.control, rule.subject))
        problem = _exception_problem(rule, target, data, people, as_of)
        if problem:
            extra.append(Finding(
                "EX-01", f"{rule.control}:{rule.subject}", CONTROLS["EX-01"], problem, "medium",
                "안전한 대안을 다시 검토한 뒤 재승인하거나 예외 삭제", rule.approved_by.lower()))
        elif target is None:
            data.notes.append(f"해당 위반이 없어 정리할 수 있는 예외: {rule.control} {rule.subject}")
        else:
            target.state = "excepted"
            target.exception = {
                "reason": rule.reason, "alternative": rule.alternative,
                "approved_by": rule.approved_by, "expires_on": rule.expires_on.isoformat()}
    return findings + extra


def run(data: Dataset, as_of: date, previous: dict | None = None) -> dict:
    """점검 결과를 만든다. previous는 직전 report.json의 내용이다."""
    people = {p.email: p for p in data.people}
    data.notes = list(data.notes)
    findings = [*check_accounts(data, people, as_of), *check_devices(data, people, as_of),
                *check_aws(data, people, as_of)]
    findings = apply_exceptions(findings, data, people, as_of)

    before = {f["id"]: f for f in (previous or {}).get("findings", [])}
    rows = []
    for f in findings:
        first = f.since or as_of
        if f.id in before:
            first = min(first, date.fromisoformat(before[f.id]["since"]))
        f.since, f.due = first, first + timedelta(days=data.policy.sla_days[f.severity])
        rows.append({
            "id": f.id, "control": f.control, "subject": f.subject, "title": f.title,
            "detail": f.detail, "severity": f.severity, "state": f.state, "owner": f.owner,
            "reasons": f.reasons, "action": f.action, "since": f.since.isoformat(),
            "due": f.due.isoformat(), "overdue": f.state == "open" and f.due < as_of,
            "new": previous is not None and f.id not in before, "exception": f.exception})
    rows.sort(key=lambda r: (r["state"] != "open", SEVERITIES.index(r["severity"]),
                             r["due"], r["control"], r["subject"]))
    now = {r["id"] for r in rows}
    opened = [r for r in rows if r["state"] == "open"]
    return {
        "schema": 1,
        "as_of": as_of.isoformat(),
        "summary": {
            "open": len(opened), "excepted": len(rows) - len(opened),
            "overdue": sum(r["overdue"] for r in rows),
            "by_severity": {s: sum(r["severity"] == s for r in opened) for s in SEVERITIES}},
        "coverage": {"people": len(data.people), "accounts": len(data.accounts),
                     "devices": len(data.devices), "aws_findings": len(data.aws),
                     "exceptions": len(data.exceptions)},
        "findings": rows,
        "resolved": [{k: f[k] for k in ("id", "control", "subject", "title")}
                     for i, f in before.items() if i not in now],
        "notes": data.notes,
    }
