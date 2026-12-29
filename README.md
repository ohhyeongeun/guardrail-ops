# guardrail-ops

[![CI](https://github.com/ohhyeongeun/guardrail-ops/actions/workflows/ci.yml/badge.svg)](https://github.com/ohhyeongeun/guardrail-ops/actions/workflows/ci.yml)

인사 명단, 계정 목록, 단말 현황, AWS 탐지 결과를 **사람 기준으로 연결**해 먼저 처리할 보안 문제를 찾는 명령줄 도구입니다.

**[데모 보고서 보기](https://ohhyeongeun.github.io/guardrail-ops/)** (모두 가상 데이터)

## 왜 연결해서 보나요

샘플 데이터에는 GuardDuty가 "보통"으로 분류한 탐지가 하나 있습니다. 탐지 결과만 보면 뒤로 밀리기 쉽습니다. 다른 자료와 연결하면 이렇게 달라집니다.

| 자료 | 알 수 있는 사실 |
|---|---|
| GuardDuty | 평소와 다른 위치에서 IAM 사용자 `noeul-cli`의 키를 사용함 |
| 계정 목록 | `noeul-cli`는 관리자 권한이 있고 아직 활성 상태임 |
| 인사 명단 | 소유자는 12월 11일에 퇴사함 |
| 마지막 접속 | 퇴사 후인 12월 20일에 접속함 |

그래서 이 탐지를 "긴급"으로 올리고, 올린 이유를 함께 적습니다.

## 실행하기

Python 3.11 이상이 필요합니다. 실행할 때 쓰는 외부 패키지는 없습니다.

```bash
git clone https://github.com/ohhyeongeun/guardrail-ops.git
cd guardrail-ops
python -m pip install .
guardrail check --data examples --as-of 2026-12-29 --out out
```

`out/report.html`을 브라우저로 열면 결과를 볼 수 있습니다. 샘플에는 긴급 항목이 있어서 종료 코드가 1입니다.

| 종료 코드 | 뜻 |
|---:|---|
| 0 | `--fail-on` 기준 이상으로 남은 항목이 없음 |
| 1 | 기준 이상으로 남은 항목이 있음 (기본 기준: `critical`) |
| 2 | 입력이 잘못되어 점검하지 못함 |

## 점검 항목

| 번호 | 내용 | 제안하는 조치 |
|---|---|---|
| ID-01 | 퇴사자의 활성 계정 | 계정 정지, 세션과 토큰 폐기 |
| ID-02 | 소유자를 알 수 없는 계정 | 사용처 확인 후 정지 |
| ID-03 | 담당자가 퇴사한 서비스 계정 | 새 담당자 지정, 비밀값 교체 |
| ID-04 | MFA 미적용 | MFA 등록, 등록 전에는 관리 단말만 허용 |
| ID-05 | 장기 미사용 계정 | 필요 여부 확인 후 정지 |
| ID-06 | 부서 이동 뒤 남은 권한 | 인계 확인 후 그룹에서 제외 |
| EP-01 ~ EP-04 | EDR 미수신, 디스크 암호화, 패치 지연, 퇴사자·미등록자 단말 | 항목별 안내 |
| AWS-01 | GuardDuty, Inspector 등 Security Hub 탐지 | 소유자와 운영 환경을 반영해 우선순위 조정 |
| EX-01 | 만료됐거나 조건에 맞지 않는 예외 | 재검토 또는 삭제 |

## 설계에서 정한 것

- **확인할 수 없으면 통과시키지 않습니다.** MFA나 암호화 값이 비어 있으면 "확인할 수 없음"으로 알립니다. 형식이 틀리거나 일부만 내보낸 파일이면 점검을 멈춥니다.
- **퇴사자의 서비스 계정은 바로 끄라고 하지 않습니다.** 배포가 멈출 수 있어 담당자 인계와 비밀값 교체를 먼저 제안합니다.
- **예외에는 대안과 기한이 필요합니다.** 이유, 대신 적용한 조치, 승인자, 만료일이 모두 있어야 합니다. 만료, 본인 승인, 90일 초과는 인정하지 않으며 위반 항목이 다시 열립니다.
- **시스템을 직접 바꾸지 않습니다.** 읽고 제안만 합니다. 계정 정지 같은 조치는 사람이 확인하고 실행합니다.

## 조치 추적

직전 결과를 넘기면 새로 생긴 항목과 해결된 항목을 구분합니다. 처음 발견한 날짜가 유지되므로 기한 초과도 계산됩니다.

```bash
guardrail check --data data --out out/new --previous out/old/report.json
```

## 생성형 AI를 안전하게 쓰기

점검 결과를 정리하는 데 AI를 쓰되, 이름과 계정은 넘기지 않는 흐름입니다. 이 도구가 AI를 직접 호출하지는 않습니다.

```bash
guardrail ai-prompt --data examples --as-of 2026-12-29
# out/ai-prompt.md를 회사가 허용한 AI에 보내고 답변을 answer.md로 저장
guardrail ai-restore answer.md
```

이름, 메일, 계정, 단말, ARN, 접근 키, IP를 `[사람-001]` 같은 가명으로 바꿉니다. 원래 값과의 대응표 `out/mapping.json`은 밖으로 보내면 안 됩니다. AI가 대응표에 없는 가명을 만들면 경고합니다.

자동 가림은 완벽하지 않습니다. 탐지 제목에 적힌 고객 이름처럼 명단이나 패턴에 없는 정보는 남을 수 있으니, 보내기 전에 직접 읽어 보세요.

## 증적과 알림

```bash
guardrail verify out --data examples   # 입력과 결과가 그대로인지 SHA-256으로 대조
guardrail notify out/report.json       # 알림 문구 미리 보기
```

- `verify`는 저장한 뒤에 바뀐 파일을 찾습니다. 서명 기능은 아니어서, `manifest.json`까지 새로 만들 수 있는 사람의 변조는 막지 못합니다. 감사에 쓰려면 수정할 수 없는 저장소에 따로 보관하세요.
- `notify --send`는 환경 변수 `GUARDRAIL_WEBHOOK_URL`의 Slack Webhook으로 보냅니다. 채널에는 이름과 계정을 빼고 항목 번호와 기한만 남깁니다.

## 내 데이터로 쓰기

[`examples`](examples) 폴더와 같은 파일을 준비합니다. 실제 인사·계정 정보는 저장소에 커밋하지 마세요.

| 파일 | 내용 |
|---|---|
| `people.csv` | 재직 상태와 퇴사일 |
| `accounts.csv` | IdP, AWS, DB, VPN 등의 계정 |
| `devices.csv` | 단말별 EDR, 암호화, 패치 상태 |
| `aws_findings.json` | `aws securityhub get-findings` 결과 |
| `policy.toml` | 점검 기준, 조치 기한, 그룹별 허용 부서 |
| `exceptions.toml` | 승인된 예외 |

열 이름이 다르면 `policy.toml`의 `[columns.accounts]` 같은 표에서 연결할 수 있습니다. 값 자체는 샘플 형식에 맞아야 합니다.

## 한계

- 가상 데이터로만 검증했습니다. 실제 Entra ID, Okta, Google Workspace, EDR, AWS 계정에 연결해 시험하지 않았습니다.
- 각 제품의 API에서 자료를 가져오는 기능은 없습니다. 내보낸 파일을 읽습니다.
- 사람은 메일 주소로 연결하므로, 계정 목록에 소유자 메일이 있어야 합니다.
- 조치 기한과 점검 기준은 예시입니다. 조직의 정책에 맞게 바꿔야 합니다.

## 테스트

```bash
python -m unittest discover -s tests
```

## 라이선스

[MIT](LICENSE)
