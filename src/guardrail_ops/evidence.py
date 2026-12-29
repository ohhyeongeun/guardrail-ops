"""감사 증적: 입력과 결과 파일의 해시를 남기고 나중에 대조한다."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import __version__
from .load import FILES
from .model import InputError

MANIFEST = "manifest.json"
OUTPUTS = ("report.json", "report.md", "report.html")


def sha256(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def write_manifest(data_dir: Path, out_dir: Path, as_of: str) -> None:
    manifest = {
        "tool": f"guardrail-ops {__version__}", "as_of": as_of,
        "inputs": {name: sha256(data_dir / name) for name in sorted(FILES.values())},
        "outputs": {name: sha256(out_dir / name) for name in OUTPUTS},
    }
    (out_dir / MANIFEST).write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def verify(out_dir: Path, data_dir: Path | None = None) -> list[str]:
    try:
        manifest = json.loads((out_dir / MANIFEST).read_text(encoding="utf-8"))
        targets = [(out_dir, manifest["outputs"], set(OUTPUTS))]
        if data_dir:
            targets.append((data_dir, manifest["inputs"], set(FILES.values())))
        # 목록에서 항목을 지워 검사를 피하지 못하게, 있어야 할 이름도 확인한다.
        if any(set(expected) != names for _, expected, names in targets):
            raise InputError(f"{MANIFEST}: 파일 목록이 올바르지 않습니다")
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise InputError(f"{MANIFEST}을 읽을 수 없습니다: {e}") from None
    problems = []
    for folder, expected, _ in targets:
        for name, digest in expected.items():
            path = folder / name
            if not path.is_file():
                problems.append(f"{name}: 파일이 없습니다")
            elif sha256(path) != digest:
                problems.append(f"{name}: 내용이 바뀌었습니다")
    return problems
