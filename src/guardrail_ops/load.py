"""내보내기 파일을 읽는다. 애매한 값은 넘기지 않고 파일과 행 번호를 알려 준다."""

from __future__ import annotations

import csv
import json
import tomllib
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from .model import (SEVERITIES, Account, CloudFinding, Device, ExceptionRule,
                    InputError, Person)

FILES = {
    "people": "people.csv",
    "accounts": "accounts.csv",
    "devices": "devices.csv",
    "aws": "aws_findings.json",
    "exceptions": "exceptions.toml",
    "policy": "policy.toml",
}
COLUMNS = {
    "people": ("employee_id", "name", "email", "department", "status", "end_date"),
    "accounts": ("system", "account_id", "kind", "owner_email", "status",
                 "privilege", "mfa", "last_login", "groups"),
    "devices": ("device_id", "owner_email", "os", "edr_last_seen",
                "disk_encrypted", "last_patch"),
}


@dataclass(frozen=True)
class Policy:
    dormant_days: int
    edr_stale_days: int
    patch_max_days: int
    exception_max_days: int
    sla_days: dict[str, int]
    non_exemptible: frozenset[str]
    groups: dict[str, tuple[str, ...]]
    columns: dict[str, dict[str, str]]


@dataclass
class Dataset:
    people: list[Person]
    accounts: list[Account]
    devices: list[Device]
    aws: list[CloudFinding]
    exceptions: list[ExceptionRule]
    policy: Policy
    notes: list[str] = field(default_factory=list)


def _text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise InputError(f"{path.name}: 파일이 없습니다") from None
    except UnicodeDecodeError:
        raise InputError(f"{path.name}: UTF-8 파일이 아닙니다") from None


def _toml(path: Path) -> dict:
    try:
        return tomllib.loads(_text(path))
    except tomllib.TOMLDecodeError as e:
        raise InputError(f"{path.name}: TOML 문법 오류: {e}") from None


def load_policy(path: Path) -> Policy:
    raw = _toml(path)

    def days(table: dict, key: str) -> int:
        value = table.get(key)
        if type(value) is not int or value < 0:
            raise InputError(f"{path.name}: {key}는 0 이상의 정수여야 합니다")
        return value

    limits, sla = raw.get("limits", {}), raw.get("sla_days", {})
    groups = {}
    for name, departments in raw.get("groups", {}).items():
        if not isinstance(departments, list) or not all(isinstance(d, str) for d in departments):
            raise InputError(f"{path.name}: groups.{name}은 부서 이름 목록이어야 합니다")
        groups[name] = tuple(departments)
    columns = raw.get("columns", {})
    for table, mapping in columns.items():
        unknown = set(mapping) - set(COLUMNS.get(table, ()))
        if table not in COLUMNS or unknown:
            raise InputError(f"{path.name}: columns.{table}에 모르는 항목이 있습니다 {sorted(unknown)}")
    return Policy(
        dormant_days=days(limits, "dormant_days"),
        edr_stale_days=days(limits, "edr_stale_days"),
        patch_max_days=days(limits, "patch_max_days"),
        exception_max_days=days(limits, "exception_max_days"),
        sla_days={s: days(sla, s) for s in SEVERITIES},
        non_exemptible=frozenset(raw.get("exceptions", {}).get("non_exemptible", [])),
        groups=groups,
        columns=columns,
    )


class _Row:
    def __init__(self, where: str, values: dict[str, str]):
        self.where, self.values = where, values

    def fail(self, message: str) -> InputError:
        return InputError(f"{self.where}: {message}")

    def text(self, key: str, required: bool = True) -> str:
        value = self.values[key].strip()
        if required and not value:
            raise self.fail(f"{key} 값이 비어 있습니다")
        return value

    def email(self, key: str, required: bool = True) -> str:
        return self.text(key, required).lower()

    def choice(self, key: str, allowed: tuple[str, ...]) -> str:
        value = self.text(key).lower()
        if value not in allowed:
            raise self.fail(f"{key}={value!r}는 {', '.join(allowed)} 중 하나여야 합니다")
        return value

    def flag(self, key: str) -> bool | None:
        value = self.text(key, required=False).lower()
        if value in ("true", "yes", "1"):
            return True
        if value in ("false", "no", "0"):
            return False
        if not value:
            return None  # 확인 불가. 점검에서는 통과시키지 않는다.
        raise self.fail(f"{key}={value!r}는 true, false 또는 빈칸이어야 합니다")

    def day(self, key: str) -> date | None:
        value = self.text(key, required=False)
        if not value:
            return None
        try:
            return datetime.fromisoformat(value).date()
        except ValueError:
            raise self.fail(f"{key}={value!r}는 YYYY-MM-DD 형식이 아닙니다") from None


def _rows(path: Path, table: str, policy: Policy) -> list[_Row]:
    reader = csv.DictReader(_text(path).splitlines(), strict=True)
    mapping = {c: policy.columns.get(table, {}).get(c, c) for c in COLUMNS[table]}
    missing = [src for src in mapping.values() if src not in (reader.fieldnames or [])]
    if missing:
        raise InputError(f"{path.name}: 열이 없습니다: {', '.join(missing)}")
    rows = []
    try:
        for raw in reader:
            where = f"{path.name}:{reader.line_num}"
            if None in raw or None in raw.values():
                raise InputError(f"{where}: 열 개수가 머리글과 다릅니다")
            rows.append(_Row(where, {c: raw[src] for c, src in mapping.items()}))
    except csv.Error as e:
        raise InputError(f"{path.name}:{reader.line_num}: CSV 오류: {e}") from None
    return rows


def _unique(rows: list[_Row], items: list, key) -> list:
    seen = set()
    for row, item in zip(rows, items):
        if key(item) in seen:
            raise row.fail(f"중복된 항목입니다: {key(item)}")
        seen.add(key(item))
    return items


def load_people(path: Path, policy: Policy) -> list[Person]:
    rows = _rows(path, "people", policy)
    if not rows:
        raise InputError(f"{path.name}: 인사 명단이 비어 있어 점검할 수 없습니다")
    people = [Person(r.text("employee_id"), r.text("name"), r.email("email"),
                     r.text("department"),
                     r.choice("status", ("active", "leave", "terminated")),
                     r.day("end_date")) for r in rows]
    return _unique(rows, people, lambda p: p.email)


def load_accounts(path: Path, policy: Policy) -> list[Account]:
    rows = _rows(path, "accounts", policy)
    accounts = [Account(
        r.text("system").lower(), r.text("account_id"),
        r.choice("kind", ("human", "service")),
        r.email("owner_email", required=False),
        r.choice("status", ("active", "suspended")),
        r.choice("privilege", ("admin", "user")),
        r.flag("mfa"), r.day("last_login"),
        tuple(g.strip() for g in r.text("groups", False).split(";") if g.strip()),
    ) for r in rows]
    return _unique(rows, accounts, lambda a: a.subject)


def load_devices(path: Path, policy: Policy) -> list[Device]:
    rows = _rows(path, "devices", policy)
    devices = [Device(r.text("device_id"), r.email("owner_email", False), r.text("os"),
                      r.day("edr_last_seen"), r.flag("disk_encrypted"),
                      r.day("last_patch")) for r in rows]
    return _unique(rows, devices, lambda d: d.device_id)


def load_aws(path: Path) -> tuple[list[CloudFinding], list[str]]:
    """`aws securityhub get-findings`의 ASFF JSON을 읽는다."""
    try:
        raw = json.loads(_text(path))
    except json.JSONDecodeError as e:
        raise InputError(f"{path.name}:{e.lineno}: JSON 문법 오류") from None
    if not isinstance(raw, dict) or not isinstance(raw.get("Findings"), list):
        raise InputError(f"{path.name}: 최상위에 Findings 목록이 없습니다")
    if raw.get("NextToken"):
        raise InputError(f"{path.name}: NextToken이 남아 있습니다. 일부만 내보낸 파일입니다")
    result, closed, info, seen = [], 0, 0, set()
    for i, f in enumerate(raw["Findings"]):
        where = f"{path.name}: Findings[{i}]"
        try:
            label = f["Severity"]["Label"].lower()
            if label not in (*SEVERITIES, "informational"):
                raise InputError(f"{where}: 모르는 심각도 {label!r}")
            if (f.get("RecordState") == "ARCHIVED"
                    or f.get("Workflow", {}).get("Status") in ("RESOLVED", "SUPPRESSED")):
                closed += 1
                continue
            if label == "informational":
                info += 1
                continue
            if f["Id"] in seen:
                raise InputError(f"{where}: 중복된 Id {f['Id']}")
            seen.add(f["Id"])
            users, production = [], False
            for r in f["Resources"]:
                key = r.get("Details", {}).get("AwsIamAccessKey", {})
                name = key.get("PrincipalName") or key.get("UserName")
                if name:
                    users.append(name)
                elif r["Type"] == "AwsIamUser":
                    users.append(r["Id"].rsplit("/", 1)[-1])
                tags = {k.lower(): str(v).lower() for k, v in r.get("Tags", {}).items()}
                production |= (tags.get("env") or tags.get("environment")) in ("prod", "production")
            result.append(CloudFinding(
                f["Id"], f.get("ProductName") or "AWS", f["Title"], label,
                datetime.fromisoformat(f["CreatedAt"]).date(),
                tuple(r["Id"] for r in f["Resources"]),
                tuple(dict.fromkeys(users)), production))
        except (KeyError, TypeError, AttributeError, ValueError) as e:
            raise InputError(f"{where}: ASFF 필수 항목을 읽을 수 없습니다 ({e})") from None
    notes = []
    if closed:
        notes.append(f"AWS 탐지 중 이미 종료되거나 숨김 처리된 {closed}건은 제외했습니다.")
    if info:
        notes.append(f"AWS 탐지 중 정보성 {info}건은 제외했습니다.")
    return result, notes


def load_exceptions(path: Path) -> list[ExceptionRule]:
    rules = []
    for i, raw in enumerate(_toml(path).get("exception", []), 1):
        values = {}
        for name in ExceptionRule.__dataclass_fields__:
            value = raw.get(name)
            wanted = date if name.endswith("_on") else str
            if type(value) is not wanted or value == "" or (wanted is str and not value.strip()):
                raise InputError(f"{path.name}: {i}번째 예외의 {name} 값이 없거나 형식이 다릅니다")
            values[name] = value
        if any((r.control, r.subject) == (values["control"], values["subject"]) for r in rules):
            raise InputError(f"{path.name}: {i}번째 예외가 앞의 예외와 겹칩니다")
        rules.append(ExceptionRule(**values))
    return rules


def load_dataset(folder: Path) -> Dataset:
    policy = load_policy(folder / FILES["policy"])
    aws, notes = load_aws(folder / FILES["aws"])
    return Dataset(
        people=load_people(folder / FILES["people"], policy),
        accounts=load_accounts(folder / FILES["accounts"], policy),
        devices=load_devices(folder / FILES["devices"], policy),
        aws=aws,
        exceptions=load_exceptions(folder / FILES["exceptions"]),
        policy=policy,
        notes=notes,
    )
