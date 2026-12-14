# BYTE BACK 방어전 시작 틀 R5

이 저장소는 1단계에서 학생 본인이 GitHub 저장소와 Vercel 배포를 만드는 출발점입니다. 포함된 메모 네 건은 가상 자료입니다. 실제 학생 자료, 토큰, 비밀키를 넣지 마세요.

## 학생이 하는 일: 세 걸음

1. GitHub 계정을 만듭니다.
2. 방어전 1단계 카드의 **Deploy** 버튼을 누릅니다. Vercel에 GitHub로 로그인하고, 새 저장소가 **본인 계정의 Public 저장소**인지 확인한 뒤 Deploy를 누릅니다.
3. 배포가 끝나면 화면에 나온 `https://…vercel.app` 주소를 방어전 1단계 카드에 붙여넣고 제출합니다. 저장소 주소나 설정 파일은 적지 않습니다.

배포가 끝나면 `/`에서 점령된 가상 자료실을 볼 수 있습니다. `/data.json`에는 같은 가상 메모가 공개됩니다. 이 공개 상태를 확인하는 것이 1단계의 출발점입니다. 1단계 접수와 심판 판정은 포털에서 확인합니다.

## 시작 틀의 자동 처리

`vercel.json`은 정적 결과물 `public`을 배포합니다. 빌드 명령 `npm run build`는 Vercel이 제공하는 GitHub 저장소 소유자·이름, 커밋 SHA, 배포 URL을 검증하고 `public/aleph.json`을 생성합니다. 이 값이 없으면 빌드가 실패하므로, 성공한 것처럼 빈 주소를 내보내지 않습니다. `aleph.json`의 내용만으로 저장소 소유권이나 방어 성공을 인정하지 않습니다. 심판이 공개 저장소의 실제 커밋과 배포된 자료를 따로 대조해야 합니다.

`aleph.config.json`의 `repoUrl`과 `publicAppUrl`은 이전 제출 묶음 방식의 자리표시자입니다. 1단계에서는 학생이 편집하지 않습니다. 2단계 이후 코딩 도구가 필요한 설정과 보호 기능을 단계별로 작성합니다. `npm run bundle`과 `bundle-notes.json`도 1단계의 세 걸음에는 포함되지 않습니다.

로컬에서 가상 화면만 확인할 때는 `npm run build -- --local`을 사용합니다. 로컬 실행은 Vercel 배포나 심판 접수를 증명하지 않습니다. 저장소의 `src/attack-check.mjs`는 실제 배포가 된 뒤 `/data.json`을 비로그인으로 요청해 공개 가상 메모의 확인 표시를 읽습니다.

## 다음 단계의 코딩 도구에 전달할 규칙

[AGENTS.md](AGENTS.md)를 먼저 읽히고 한 번에 한 제작 단위만 요청하세요. 2단계부터는 자료 보호를 구현할 때 `public/data.json`을 복사하는 1단계 빌드 흐름도 함께 바꿔야 합니다. 3단계 이후의 로그인, 허용 경로, 5단계의 원본 API 주소, 6단계 이후 정책 규칙은 해당 단계 원고와 계약에 맞춰 추가합니다. 비밀번호·토큰·서버 전용 키·실제 학생 기록을 코드, Git, 제출 묶음에 넣지 않습니다.

`src/decider.mjs`와 `src/detect.mjs`의 로컬 시험은 반 엔진이나 운영 심판의 결과가 아닙니다. 1단계 이후 제출 묶음 계약 `aleph.defense.submission.v2`는 `scripts/bundle.mjs`에 남아 있으며, 코딩 도구가 해당 단계의 최신 배포 주소와 Git 원격을 맞춘 뒤 사용합니다.

## 6단계: 등록한 기기만 자료실에 들어옵니다

- `src/decider.mjs`의 `device_registered` 규칙: `request.deviceRegistered`가 true일 때만 다음 규칙으로 넘기고, 미등록이거나 값이 없으면 deny와 `device_not_registered`로 거부합니다.
- 확인 순서: `npm install` 후 `npm run decider:test`. 「등록 기기의 정상 요청」은 통과(allow), 「미등록 기기의 가상 요청」은 deny·device_not_registered로 나와야 합니다.
- 가상 요청 연습이며 심판 판정이 아닙니다. 미등록 기기 공격은 심판이 맡습니다. 따로 설치할 접속 프로그램은 없습니다.

## 7단계: 평소와 다른 접속은 다시 확인합니다

- `step_up_required` 규칙: 엔진이 출처를 밝힌 `signals`(평소와 다른 시각, 낯선 네트워크)와 `recentEvents`(15분 안 조회 10건 이상)를 읽고, 이상 신호가 둘 이상 겹칠 때만 `step_up`을 돌려줍니다. 지역 하나만으로는 차단하지 않습니다.
- `signals.source`가 `none`이거나 값이 없으면 정상값으로 채우지 않고 신호 없음으로 봅니다. `stepUp.verified`가 true이고 나이가 900초 이하일 때만 다시 허용합니다.
- 확인: `npm run decider:test`, `npm run fixture:7`. 실제 재로그인 시각을 확인하는 엔진 계약은 이 저장소에서 확인하지 못해 **미실행**입니다.

## 8단계: 자료마다 갈 수 있는 구역을 나눕니다

- `resource_zones` 규칙(`src/decider.mjs`): 메모(`/notes/:id`)는 ID 하나를 고르는 경로에서 GET·PUT·DELETE만 허용하고 ID 없는 전체 목록은 거부합니다. 반 공지는 GET만 허용하고, 강사 자료와 알 수 없는 경로는 모두 거부합니다. 쿼리로 기능을 고르지 않습니다.
- 메모 주인 비교는 판정기가 아니라 자료 API(`src/notes-api.mjs`)가 검증된 로그인 사용자와 저장된 `owner_id`로 합니다. 요청 본문의 role은 믿지 않습니다.
- `aleph.config.json`의 `allowedRoutes`에는 판정기가 허용하는 경로만 적습니다.

## 9단계: 도플갱어를 찾고 권한을 거둡니다

- `src/detect.mjs`의 `burst_read` 규칙: 사건의 `at`·`method`·`identity.sub` 세 값만 읽습니다. 같은 sub의 GET이 10분 구간 안에 120건을 넘으면(정확히 120건은 제외) `{action:'propose_revocation', reasonCode:'burst_read', subject}`, 아니면 `{action:'observe'}`를 돌려줍니다.
- 확인: `npm run detect:test`. 로컬 연습이며 운영 엔진의 회수 집행은 별도로 연결해야 합니다. 이 저장소에서는 **미실행**입니다.

## 10단계: 백업에서 자료실을 되살립니다

복원 경로: `POST /api/restore` (`api/restore.js` → `src/restore.mjs`, `aleph.config.json`의 `restoreRoute`와 같음). 복원 대상 시험 계정 B의 가상 메모 ID: `3f6b2c1e-5a4d-4e7b-9c10-2d8a6b7e4f01` (서비스 `notes`, 사본 `src/backup/notes-backup.json`).

### 복원 순서 (복원 전에 검증부터)

1. **복원 전 정책 사본 점검**: 먼저 `npm run policy:check`로 `src/backup/policy-backup.json`을 다시 읽어 해시를 검증하고, 복원할 사본 버전과 현재 정책과 달라질 항목(규칙·허용 경로 차이)을 보여 줍니다. 사본이 없거나 해시 검증에 실패하면 **복원하지 않고 중단**합니다. 운영 정책은 고치지 않습니다.
2. **자료 사본 재읽기·검증**: 복원 요청마다 `src/backup/notes-backup.json`을 다시 읽어 전체 해시(`manifestSha256`)와 메모별 내용 해시를 검증합니다. 사본이 없거나 버전·해시가 맞지 않으면 아무것도 바꾸지 않고 중단합니다(409 `RESTORE_STOPPED`). `confirm`이 true가 아니면 복원할 버전과 바뀔 한 건만 보여 주고 끝납니다.
3. **한 건 지정·대조 후 복원**: 요청의 `id` 한 건만 대상입니다. ID·소유자(`owner_id`가 검증된 로그인 사용자와 같은지)·내용 해시가 사본과 같을 때만 그 한 건을 복원합니다. 하나라도 다르면 복원하지 않습니다.
4. **보존**: 다른 메모는 건드리지 않고 감사 기록은 지우지 않습니다. 복원 때 ID와 해시만 감사 로그 한 줄로 남깁니다(내용 없음).
5. **복구 뒤 재시험**(직접 실행): `npm run decider:test`, `npm run detect:test`, 정상 요청(자기 메모 GET)은 허용, 금지 요청(다른 사람 메모·메모 전체 목록·공지 쓰기·강사 자료)은 거부되는지 확인합니다.

### 시험 결과 기록

- 복원 API 실제 호출(시험 계정 B 메모 변조·삭제 뒤 복원): **미실행**
- `npm run policy:check`, `npm run decider:test`, `npm run detect:test`: **미실행**
- 복구 뒤 1~9단계 정상·금지 요청 재시험: **미실행**

## 11단계: 나만의 접속 앱을 완성합니다

- 설치형 웹앱: `public/manifest.webmanifest`(앱 이름·standalone), `public/sw.js`와 `public/offline.html`(오프라인 안내만 제공하고 보호 자료·토큰은 캐시하지 않음).
- 기기 승인 상태 화면(`public/index.html`의 「기기 승인 상태」): 로그인 뒤 `GET /api/device`(`src/device-status.mjs`)가 서버에서 판단한 결과가 `registered`일 때만 기존 자료실을 엽니다. 승인 전에는 보호 자료를 표시하지 않습니다. 설치 표시나 승인 버튼만으로 권한을 주지 않으며, 기기 키·토큰은 브라우저 저장소에 넣지 않습니다(로그인 접근 토큰도 sessionStorage 없이 메모리 변수로만 유지합니다).
- 서버는 운영 엔진이 붙인 `x-aleph-device-id`가 서버 환경변수 `REGISTERED_DEVICE_IDS`(이름만 적습니다. 값은 Vercel 비밀 입력란에서 설정)에 있을 때만 `registered`로 답합니다. 목록이 없으면 승인 대기입니다.
- 자료 API(`src/notes-api.mjs`)도 로그인 확인 뒤 같은 서버 판단(`approvalFor`)으로 등록 기기가 아니면 자료 조회 전에 403으로 거부합니다.
- 확인: 승인 전에는 자료가 보이지 않는지, 등록된 기기에서는 기존 화면이 열리는지 직접 확인합니다. 둘 다 **미실행**입니다.

## 12단계: 탈환 작전실을 완성합니다

### 출처 구분
- **제공 엔진(학생 몫 아님)**: ALEPH SDP 엔진(요청 중계, 신원·기기·경로 확인, 판정기 호출), 심판 서버, 시작 틀의 `scripts/decider-test.mjs`·`fixture-7.mjs`·`detect-test.mjs`·`bundle.mjs`·`xdr-run.mjs`, Supabase 로그인.
- **학생 몫**: `src/decider.mjs`(`device_registered`·`step_up_required`·`resource_zones`), `src/detect.mjs`(`burst_read`), `src/notes-api.mjs`의 서버 검사, `src/restore.mjs`·`src/backup/`(복원), `src/device-status.mjs`·설치형 앱(`public/`), `src/status.mjs`(작전실 요약), `scripts/policy-check.mjs`·`scripts/retest-table.mjs`.

### 탈환 작전실
로그인 뒤 `public/index.html`의 「탈환 작전실」이 `GET /api/status`(`src/status.mjs`)의 응답을 그대로 보여 줍니다: 판정기 규칙 이름, 탐지 규칙, 회수 상태, 복구 사본 버전. 확인하지 못한 항목은 `not_run`으로 표시하고 메모 본문은 표시하지 않습니다. 화면 문구는 통과 근거가 아닙니다.

### 재시험 표
`docs/RETEST_TABLE.md`와 `npm run retest:table`로 정상·금지 요청의 기대 결과, 실제 API 결과, 요청 ID, 확인 시각을 한 표로 만듭니다. 41종 시험은 **미실행**이며 통과로 처리하지 않았습니다.

### 설치·실행·중지·복구 (검사한 커밋 기준)
1. 설치: `npm install` (Node 22 이상). 로컬 화면: `npm run build -- --local`.
2. 배포·실행: Vercel 프로젝트에 이 저장소를 연결합니다. 환경변수 이름: `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, `REGISTERED_DEVICE_IDS`. 값은 Vercel 비밀 입력란에만 넣고 저장소에 올리지 않습니다.
3. 연습 시험: `npm run decider:test`, `npm run detect:test`, `npm run fixture:7`, `npm run policy:check`.
4. 중지: Vercel에서 배포를 내리거나 `REGISTERED_DEVICE_IDS`를 비우면 자료 API가 403으로 모든 요청을 거부합니다.
5. 복구: 10단계의 `POST /api/restore` 절차(복원 전 `npm run policy:check`로 사본 검증)를 따릅니다.

위 실행 명령들은 이 변경 작업에서 **미실행**입니다.

`src/attack-check.mjs`의 `runAttackChecks`는 1단계 동작을 보존하고, 12단계에서는 로그인 없는 GET 요청 3건을 배포 주소로 실제 전송해 HTTP 결과를 기록하고, 쓰기 요청(PUT·POST) 점검 2건은 보내지 않고 `not_run`으로 남깁니다. 보내지 못한 GET도 `not_run`으로 남깁니다.
