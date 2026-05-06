# AI Firewall Policy Risk Reviewer

FortiGate 방화벽 정책 Export 데이터를 기반으로 과도한 허용 정책과 운영 리스크를 자동 탐지하는 AI 기반 방화벽 정책 리뷰 시스템입니다.

정책의 Source, Destination, Service, Action, NAT, Logging, Hit Count 정보를 분석하여 Any 허용, 외부망 원격관리 포트 허용, 로그 미설정, 보안 프로파일 미적용, 미사용 정책 등을 자동 점검하고, 리스크 등급과 조치 권고사항을 자동 생성하도록 구현했습니다.

## 프로젝트 목적

이 프로젝트는 정보보안 담당자 또는 IT 인프라 운영 담당자의 실무형 포트폴리오를 목적으로 제작되었습니다.

방화벽 정책은 시간이 지나면서 임시 허용, 테스트 정책, 미사용 정책, 로그 누락 정책이 누적되기 쉽습니다. 이 웹앱은 FortiGate 정책 CSV를 브라우저에서 분석하여 보안 담당자가 정책 리뷰를 빠르게 시작할 수 있도록 돕습니다.

## 주요 기능

- FortiGate 정책 CSV 업로드
- FortiOS 버전별 CSV 컬럼명 자동 매핑
- 한글/영문 컬럼명 지원
- UTF-8 BOM CSV 처리
- Any to Any 허용 정책 탐지
- WAN에서 내부망으로 위험 포트 허용 정책 탐지
- 미사용 정책 탐지
- 로그 미설정 정책 탐지
- 보안 프로파일 미적용 정책 탐지
- 비활성 정책 탐지
- 정책명 표준화 미흡 탐지
- 정책별 High / Medium / Low / Clean 등급 산정
- KPI 대시보드
- 정책 목록 필터 및 검색
- Risk Center
- Markdown 보고서 자동 생성 및 다운로드
- 분석 결과 CSV 다운로드
- LocalStorage 기반 최근 분석 데이터 복원


## V2 개선 사항

이번 버전에서는 포트폴리오 시연 완성도를 높이기 위해 다음 기능을 추가했습니다.

- Policy Health Score 자동 산정
- AI Review Console 형태의 분석 로그 UI
- CSV 컬럼 자동 매핑 결과 시각화
- 정책 목록 테이블 클릭 정렬 기능
- CSV 분석 중 스캐닝 오버레이 애니메이션
- Hero 영역 보안 SaaS 스타일 모션 칩
- KPI 카드 카운트업 및 리스크 강조 애니메이션 강화
- High/Medium/Low/Clean 기준 시각적 구분 강화

## 파일 구조

```text
firewall-policy-risk-reviewer/
├─ index.html
├─ styles.css
├─ app.js
├─ README.md
└─ sample_fortigate_policy.csv
```

## 실행 방법

별도 서버, Python, Node.js, DB가 필요 없습니다.

1. 이 저장소를 GitHub에 업로드합니다.
2. GitHub Pages를 활성화합니다.
3. `index.html`에 접속합니다.
4. `sample_fortigate_policy.csv`를 불러오거나 FortiGate에서 Export한 CSV를 업로드합니다.

로컬에서 바로 확인하려면 `index.html` 파일을 브라우저로 열면 됩니다.

단, 일부 브라우저는 로컬 파일 환경에서 `sample_fortigate_policy.csv` fetch를 제한할 수 있습니다. 이 경우에도 앱 내부에 내장 샘플 데이터가 있어 샘플 분석은 동작합니다.

## CSV 컬럼 자동 매핑

FortiGate CSV는 FortiOS 버전과 GUI 컬럼 설정에 따라 컬럼명이 달라질 수 있습니다. 이 프로젝트는 다음과 같은 컬럼명을 자동 인식합니다.

| 의미 | 인식 컬럼 예시 |
|---|---|
| 정책 ID | ID, Policy ID, PolicyID, policyid, 번호 |
| 상태 | Status, Enabled, 상태 |
| 정책명 | Name, Policy Name, 이름, 정책명 |
| 수신 인터페이스 | Incoming Interface, Incoming, srcintf, From, 수신 인터페이스 |
| 송신 인터페이스 | Outgoing Interface, Outgoing, dstintf, To, 송신 인터페이스 |
| 출발지 | Source, Src Address, srcaddr, 출발지, 소스 |
| 목적지 | Destination, Dst Address, dstaddr, 목적지 |
| 서비스 | Service, Services, service, 서비스 |
| 동작 | Action, action, 동작 |
| NAT | NAT, nat, NAT 사용 |
| 스케줄 | Schedule, schedule, 스케줄 |
| 보안 프로파일 | Security Profiles, Profiles, 보안 프로파일 |
| 로그 | Log Allowed Traffic, Log, Logging, 로그 |
| 히트 수 | Hit Count, Hit, Hits, hitcount, 히트 수 |
| 마지막 사용 | Last Used, Last Hit, Last Used Time, 마지막 사용 |
| 주석 | Comments, Comment, Description, 주석, 설명 |

## 리스크 탐지 기준

### High Risk

#### Any to Any 허용 정책
- Source가 `all`, `any`, `ALL`
- Destination이 `all`, `any`, `ALL`
- Service가 `ALL`, `ANY`
- Action이 `ACCEPT`, `Allow`, `허용`

#### WAN 위험 포트 허용
- Incoming Interface가 `wan`, `wan1`, `wan2`, `external`, `internet` 등을 포함
- Service가 RDP, SSH, TELNET, FTP, SMB, MSSQL, MYSQL, POSTGRES, VNC 또는 3389, 22, 23, 21, 445, 1433, 3306, 5432, 5900에 해당
- Action이 `ACCEPT` 또는 `Allow`

### Medium Risk

- Hit Count가 0이거나 Last Used가 비어 있는 정책
- 허용 정책인데 Log 값이 Disabled, Off, None, No, 비활성인 정책
- HTTP, HTTPS, ALL 서비스 허용 정책인데 보안 프로파일이 없는 정책

### Low Risk

- Status가 Disabled, Disable, 비활성, 꺼짐인 정책
- 정책명이 test, temp, 임시, allow, policy, 정책1 등 목적을 알기 어려운 값이거나 너무 짧은 정책

## 주의사항

이 도구의 보안 리스크 탐지는 실제 운영 환경에서 100% 정답을 보장하지 않습니다.

업무 목적, 예외 승인 여부, 망 구성, NAT 구성, VPN 구성, 객체 정의, 보안 장비 운영 정책에 따라 실제 위험도는 달라질 수 있습니다. 따라서 본 결과는 보안 담당자의 1차 리뷰를 돕는 보조 도구로 활용해야 합니다.

## 포트폴리오 설명문

FortiGate 방화벽 정책 Export 데이터를 기반으로 과도한 허용 정책과 운영 리스크를 자동 탐지하는 AI 기반 방화벽 정책 리뷰 시스템을 개발했습니다. 정책의 Source, Destination, Service, Action, Logging, Hit Count 정보를 분석하여 Any 허용, 외부망 원격관리 포트 허용, 로그 미설정, 보안 프로파일 미적용, 미사용 정책 등을 자동 점검하고, 리스크 등급과 조치 권고사항을 자동 생성하도록 구현했습니다.

## 기술 스택

- HTML
- CSS
- Vanilla JavaScript
- LocalStorage
- GitHub Pages

## 배포

GitHub Pages에서 바로 배포할 수 있습니다.

```text
Settings → Pages → Branch: main → /root → Save
```

배포 후 URL 예시는 다음과 같습니다.

```text
https://사용자명.github.io/firewall-policy-risk-reviewer/
```


---

## Final Portfolio Edition 업데이트

이번 완성형 버전에서는 단순 CSV 분석기를 넘어, 실제 포트폴리오 시연에 적합한 보안 운영 도구처럼 보이도록 다음 기능을 추가했습니다.

### 추가 기능

- Policy Detail Modal
  - 정책 행 클릭 시 상세 분석 팝업 제공
  - 원본 정책 정보, 탐지 결과, 영향도 점수, Before/After 개선안 제공

- Remediation Planner
  - High / Medium / Low / Clean 기준으로 조치 우선순위 보드 자동 생성
  - 즉시 조치, 월내 개선, 정리 대상, 모니터링으로 분류

- Risk Rule Settings
  - WAN 인터페이스 키워드, 위험 서비스명, 위험 포트 목록을 사용자가 수정 가능
  - LocalStorage에 룰 저장
  - 저장 후 기존 CSV 데이터 재분석 가능

- Audit JSON Export
  - 분석 결과, 탐지 룰, 컬럼 매핑, 통계, 정책별 리스크를 JSON으로 다운로드
  - 감사 대응 또는 포트폴리오 시연용 Evidence Artifact로 활용 가능

- Executive Snapshot
  - 경영진 보고용 요약 문구 자동 생성
  - Health Score, High Risk, WAN Risk, No Logging 등 핵심 지표 표시

- Print-ready Report
  - 보고서 화면 인쇄 지원
  - Markdown 보고서 복사 및 다운로드 지원

## 시연 포인트

면접 또는 포트폴리오 발표 시 다음 순서로 시연하면 좋습니다.

1. 샘플 데이터 불러오기
2. Dashboard에서 Health Score와 High Risk 확인
3. Column Mapping에서 FortiGate CSV 컬럼 자동 인식 확인
4. Policy Review에서 High Risk 필터 적용
5. 정책 행 클릭 후 Policy Detail Modal 확인
6. Remediation 메뉴에서 조치 우선순위 확인
7. Risk Rules에서 위험 포트 또는 WAN 키워드 수정 후 재분석
8. Report 메뉴에서 Markdown 보고서 생성 확인
9. Audit JSON 또는 분석 결과 CSV 다운로드

## 포트폴리오용 한 줄 설명

FortiGate 방화벽 정책 CSV를 브라우저 로컬에서 분석하여 Any 허용, WAN 위험 포트, 로그 미설정, 보안 프로파일 미적용, 미사용 정책을 자동 탐지하고, 정책별 리스크 등급·조치 우선순위·보고서·감사 아티팩트를 생성하는 보안 운영 자동화 웹앱입니다.


## 폰트 적용 방법

이 프로젝트는 `styles.css`에서 메이플스토리 폰트를 참조하도록 설정되어 있습니다.

레포지토리 루트 기준으로 아래처럼 폰트 파일을 직접 추가하세요.

```text
firewall-policy-risk-reviewer/
├─ index.html
├─ styles.css
├─ app.js
├─ README.md
├─ sample_fortigate_policy.csv
└─ fonts/
   ├─ Maplestory Bold.ttf
   └─ Maplestory Light.ttf
```

`styles.css`에는 다음 `@font-face`가 적용되어 있습니다.

```css
@font-face {
  font-family: "Maplestory";
  src: url("./fonts/Maplestory Light.ttf") format("truetype");
  font-weight: 300;
}

@font-face {
  font-family: "Maplestory";
  src: url("./fonts/Maplestory Bold.ttf") format("truetype");
  font-weight: 700;
}
```

폰트 파일명을 변경하면 `styles.css`의 경로도 함께 변경해야 합니다.
