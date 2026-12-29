"""점검에 쓰는 데이터 구조."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import date

SEVERITIES = ("critical", "high", "medium", "low")  # 심각한 순서
SEVERITY_KO = {"critical": "긴급", "high": "높음", "medium": "보통", "low": "낮음"}


class InputError(Exception):
    """입력이 잘못되어 점검 결과를 믿을 수 없는 상태."""


@dataclass(frozen=True)
class Person:
    employee_id: str
    name: str
    email: str
    department: str
    status: str
    end_date: date | None

    def has_left(self, as_of: date) -> bool:
        """퇴사일 당일까지는 재직으로 본다. 날짜가 없으면 상태값을 따른다."""
        if self.end_date:
            return self.end_date < as_of
        return self.status == "terminated"


@dataclass(frozen=True)
class Account:
    system: str
    account_id: str
    kind: str
    owner_email: str
    status: str
    privilege: str
    mfa: bool | None
    last_login: date | None
    groups: tuple[str, ...]

    @property
    def subject(self) -> str:
        return f"{self.system}/{self.account_id}"


@dataclass(frozen=True)
class Device:
    device_id: str
    owner_email: str
    os: str
    edr_last_seen: date | None
    disk_encrypted: bool | None
    last_patch: date | None


@dataclass(frozen=True)
class CloudFinding:
    id: str
    product: str
    title: str
    severity: str
    created: date
    resources: tuple[str, ...]
    iam_users: tuple[str, ...]
    production: bool


@dataclass(frozen=True)
class ExceptionRule:
    control: str
    subject: str
    reason: str
    alternative: str
    approved_by: str
    approved_on: date
    expires_on: date


@dataclass
class Finding:
    control: str
    subject: str
    title: str
    detail: str
    severity: str
    action: str
    owner: str = ""
    reasons: list[str] = field(default_factory=list)
    since: date | None = None
    due: date | None = None
    state: str = "open"  # open | excepted
    exception: dict | None = None

    @property
    def id(self) -> str:
        digest = hashlib.sha256(f"{self.control}|{self.subject}".encode()).hexdigest()
        return f"{self.control}-{digest[:10]}"
