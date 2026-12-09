# PAIL gRPC interposer (Viam 구동체 API)

> 영문판([README.md](README.md))이 정본입니다. 두 판이 다르면 영문판이 우선합니다.

실험 단계입니다. Viam의 가짜(`fake`) 구동체로만 측정했고, 실물 로봇에서는 검증하지 않았습니다.

`interposer`는 요청자와, Viam의 구동체 API(`viam.component.base.v1`, `viam.robot.v1`)를 제공하는 로봇 사이에 서는
gRPC 서버입니다. 요청자가 보낸 호출마다 처리 표에서 행을 찾습니다. 이동 명령이면 값을 재서 PAIL 게이트
라이브러리(`libpail_gate`, C ABI)에 넘기고, 게이트가 허가할 때만 받은 바이트를 그대로 로봇에 전달합니다.
interposer는 판정하지 않습니다. 판정은 ROS 2 게이트와 Microduck 어댑터에서처럼 모두 라이브러리가 합니다.
로봇 자체의 제어 루프나 로봇의 보호 기능을 대신하지 않습니다.

이 어댑터는 선택 사항입니다. Core, ROS 2 참조 구현, 평가 꾸러미는 이 어댑터를 빌드하거나 실행하지 않으며,
평가 꾸러미에는 이 어댑터의 이미지나 실행 파일이 없습니다. 사용자가 이 소스에서 직접 빌드합니다.

## 호출마다 일어나는 일

처리 표는 데이터입니다: [`interposer.yaml`](interposer.yaml). gRPC 호출 하나에 행 하나입니다.

| 호출 | 처리 | interposer가 하는 일 |
|---|---|---|
| `/viam.component.base.v1.BaseService/SetVelocity` | judge | 전진 속도(`linear.y`)와 회전 속도(`angular.z`)를 재서 게이트에 묻고, PERMIT이면 전달합니다. 다른 축이 들어 있으면 거부합니다. |
| `/viam.component.base.v1.BaseService/MoveStraight` | judge | 속도(`mm_per_sec`)를 재서 게이트에 묻고, PERMIT이면 전달합니다. 응답이 로봇의 완료 보고입니다. `distance_mm`은 재지 않고 그대로 넘깁니다. |
| `/viam.component.base.v1.BaseService/Spin` | judge | 회전 속도(`degs_per_sec`)를 재서 게이트에 묻고, PERMIT이면 전달합니다. 응답이 로봇의 완료 보고입니다. `angle_deg`는 재지 않고 그대로 넘깁니다. |
| `/viam.component.base.v1.BaseService/SetPower` | deny | 거부합니다. 출력 비율은 한도가 쓰는 단위로 잴 수 없습니다. |
| `/viam.component.base.v1.BaseService/DoCommand` | deny | 거부합니다. 임의 명령 통로입니다. |
| `/viam.component.base.v1.BaseService/Stop` | pass | 그대로 전달합니다. 정지는 거부하지 않습니다. |
| `/viam.component.base.v1.BaseService/IsMoving` | pass | 그대로 전달합니다(읽기 전용). |
| `/viam.component.base.v1.BaseService/GetProperties` | pass | 그대로 전달합니다(읽기 전용). |
| `/viam.component.base.v1.BaseService/GetGeometries` | pass | 그대로 전달합니다(읽기 전용). |
| `/viam.robot.v1.RobotService/StartSession` | session | interposer가 답하고 로봇에는 전달하지 않습니다. |
| `/viam.robot.v1.RobotService/SendSessionHeartbeat` | session | interposer가 답하고 로봇에는 전달하지 않습니다. |
| `/viam.robot.v1.RobotService/ResourceNames` | pass | 그대로 전달합니다(읽기 전용). |
| `/viam.robot.v1.RobotService/GetMachineStatus` | pass | 그대로 전달합니다(읽기 전용). |
| `/viam.robot.v1.RobotService/GetVersion` | pass | 그대로 전달합니다(읽기 전용). |
| `/viam.robot.v1.RobotService/StopAll` | pass | 그대로 전달합니다. 정지는 거부하지 않습니다. |

처리 표에 없는 호출은 `PERMISSION_DENIED`로 거부합니다. Viam의 다른 구성요소와 서비스가 모두 여기에 해당합니다.
이 판은 바퀴 구동체만 다룹니다.

판정 대상 요청은 받은 바이트 그대로 전달되므로, 그 안의 모든 내용이 표에 적혀 있어야 합니다. 표의 행이
이름을 대지 않은 것이 들어 있는 요청은 0으로 판정하지 않고 잴 수 없는 요청으로 거부합니다: 다른 속도 축(예:
`linear.x`), 내용이 든 `extra`, 이 빌드가 모르는 필드, `--base`로 준 구동체가 아닌 다른 구성요소. 속도는
절댓값으로 잽니다. `distance_mm`과 `angle_deg`는 전달하지만 재지 않습니다. 이 값들을 묶는 한도는 없고, 단계의
제한 시간과 잰 속도가 묶습니다.

**로봇 세션.** 게이트가 허가를 내면 interposer는 로봇과 세션 하나를 열고 heartbeat를 보냅니다(로봇이 알려 준
heartbeat 창의 3분의 1마다, 길어도 250 ms마다). 판정 대상 명령은 그 명령을 판정한 허가 아래에서, 그 세션으로만
전달됩니다.

- 로봇 세션이 없으면(열지 못했으면) 명령을 거부합니다(`UNAVAILABLE`, "no robot session is held"). 로봇 연결이 끊겨 있으면,
  또는 로봇 연결이 명령을 받아 가지 않으면, 연결을 계속 기다리지 않고 300 ms 안에 거부합니다("the robot link is
  not connected", "the robot link did not take the command"). 게이트에 묻기 전에 연결 때문에 거부한 명령은
  판정하지 않은 것이며 원장에 남지 않습니다. "the robot link did not take the command"와 "the permit ended before
  the command was sent" 거부는 게이트가 명령을 허가한 뒤에 일어납니다. 그 판정은 원장에 남고 명령은 전달되지 않았습니다.
- 판정과 전송 사이에 허가가 끝난 명령은 거부합니다("the permit ended before the command was sent").
- 허가가 끝나면(제한 시간, 만료나 폐기, Issuer의 응답 없음) interposer는 세션을 버리고 설정된 구동체에 `Stop`을
  보냅니다. 로봇은 나중에 보낸 `Stop`보다 먼저 보낸 명령을 뒤늦게 적용할 수 있습니다. 그래서 허가가 끝난 뒤에
  로봇이 전달된 호출에 답하면 interposer는 `Stop`을 한 번 더 보냅니다(그때 쥐고 있는 세션으로). 그렇게 늦게 온
  응답은 단계를 완료로 처리하지 않습니다.
- 전달한 호출은 요청자의 호출이 끝나도 끝나지 않습니다. 호출이 로봇에 가 있는 동안 요청자가 취소하거나 요청자의
  제한 시간이 지나면, interposer는 `Stop`을 보냅니다(그 동작을 기다리는 사람이 없으므로). 그리고 로봇의 응답을
  60초까지 기다렸다가, 응답이 오면 `Stop`을 다시 보냅니다. 동작을 일찍 끝내려면 호출을 취소하지 말고 `Stop`을
  부르십시오.
- 로봇이 60초 안에 답하지 않은 판정 대상 호출은 취소하고 구동체를 멈춥니다. 요청자가 아직 기다리고 있어도 그렇습니다.
  호출이 `UNAVAILABLE`로 끝났을 때에도 같습니다(`DEADLINE_EXCEEDED`, `CANCELLED`, `INTERNAL`, `UNKNOWN`, `DATA_LOSS`도
  같습니다. interposer는 이를 로봇이 답하지 않은 호출로 보며, 로봇이 스스로 그렇게 답한 경우도 같습니다. 호출 도중 끊긴
  연결이 이 중 일부를 냅니다). 명령을 보내다 실패했는데 그 바이트가 이미 나갔을 수 있을 때에도 같습니다. 60초보다 오래
  걸리는 동작은 명령을 여러 번으로 나눠야 합니다.
- 게이트가 판정하는 동안 요청자가 떠난 명령은 허가가 나도 보내지 않습니다(`CANCELLED`).
- interposer가 보내는 `Stop`(허가가 끝났을 때, 늦게 온 응답 뒤, 요청자가 떠났거나 로봇이 답하지 않은 호출 뒤)은
  바로 앞에 허가된 명령까지 멈출 수 있습니다. 예를 들어 다음 단계의 첫 명령이 그렇습니다. 그때에는 요청자가 그 명령을 다시 보내야 합니다.
- 게이트의 틱을 부를 수 없거나 토큰을 넣을 수 없을 때, 그리고 heartbeat가 실패했을 때에는 `Stop`을 보내고,
  게이트가 다시 동작하고 허가된 명령이 다시 로봇 세션을 얻을 때까지 판정 대상 명령을 거부합니다. 같은 허가가
  이어지며, 이를 위해 새 계획을 낼 필요는 없습니다.
- SIGTERM이나 SIGINT를 받으면 `Stop`을 보내고, 진행 중인 호출에 3초까지 시간을 준 뒤, 끝내기 전에 `Stop`을 한 번 더
  보냅니다(진행 중이던 명령이 첫 `Stop` 뒤에 효력을 낼 수 있으므로). 비정상 종료나 `SIGKILL`에서는 아무것도 보내지
  못합니다. 그때는 로봇 자체의 세션 시간 초과만이 구동체를 멈춥니다.

요청자의 세션 호출은 interposer가 직접 답하므로, 요청자가 로봇의 세션을 쥘 수 없습니다. 요청자의 메타데이터는
로봇에 전달하지 않습니다(`authorization` 헤더도, 요청자가 붙인 다른 헤더도). 로봇에는 그 호출이 어느 PAIL
세션에 속하는지만 알립니다.

## 이 판의 한계

움직이는 것을 연결하기 전에 읽으십시오.

- **세 구간이 모두 평문입니다.** 요청자 쪽 포트, 로봇 쪽 연결, PAIL 에이전트 쪽 연결에 TLS와 클라이언트 인증이
  없습니다. 그 네트워크에 닿을 수 있는 사람은 요청자 명령, 토큰, 에이전트 응답을 읽고 바꿀 수 있으며 로봇을
  직접 호출할 수 있습니다. interposer는 격리된 네트워크에서만 쓰십시오. 시작할 때 평문 구간마다 주소와 함께
  한 줄씩 로그에 냅니다(production 프로필에서는 `PAIL PREFLIGHT WARN:`, 그 밖에는 `PAIL PREFLIGHT NOTE:`).
  이 판에는 TLS가 구현돼 있지 않습니다.
- **로봇을 인증 없이 호출합니다.** interposer가 로봇에 보내는 호출(세션, heartbeat, `Stop`, 전달하는 명령)에는
  자격 증명이 없고, 넣을 옵션도 없습니다. 로봇이 그 호출을 받아야 하므로 로봇 망도 격리돼 있어야 합니다. 평문
  한계와 합치면, 로봇 망의 다른 기기가 PAIL을 거치지 않고 로봇에 직접 명령할 수 있다는 뜻입니다. 이 판에는 로봇
  자격 증명이 구현돼 있지 않습니다.
- **기본 listen 주소는 `127.0.0.1:9090`입니다.** 다른 호스트에 제공하려면 `--listen`을 직접 지정해야 하고,
  그때는 위의 평문 한계가 그 네트워크에 적용됩니다.
- **안전 피드는 로봇 연결뿐입니다.** 이 어댑터에서 게이트의 안전 입력은 출처가 `VIAM_LINK` 하나입니다. heartbeat가
  응답하면(세션이 없을 때는 읽기 전용 호출이 응답하면) 수준 `OK`로 보고합니다.
  여기서 `OK`는 로봇 연결이 응답한다는 뜻이며, 로봇이 안전하다는 뜻이 아닙니다. 로봇 자체의 고장이나 비상정지 상태는 읽지 않습니다. 연결이
  응답하지 않으면 피드가 오래된 것으로 처리되고 새 허가가 나지 않습니다.
- **관찰 모드가 없습니다.** 정책이 `gate_mode: observe`이면 interposer는 시작을 거부합니다(종료 코드 78). 어댑터
  계약의 관찰 동작(전달하고, 막았을 것을 기록)은 이 판에 구현돼 있지 않습니다.
- **가짜(`fake`) 구동체로만 측정했습니다.** 적합성 리그는 viam-server의 `fake` 구동체 모델을 구동합니다. 실물
  로봇, 실제 모터 제어기, 실제 네트워크 장애는 측정하지 않았습니다. 실물 구동체의 정지 거리와 정지 시간은
  주장하지 않습니다.
- **바퀴 구동체만 다룹니다.** 팔, 그리퍼, 모션 계획과 그 밖의 Viam API는 표에 없으므로 거부합니다.
- **게이트의 틱은 주기적으로 부르며, 명령마다 먼저 부르지 않습니다.** interposer는 `--recheck`(기본 100 ms)마다
  `pail_gate_tick`을 부릅니다. 단계의 제한 시간이 지난 뒤 다음 틱 전에 도착한 명령이 어떻게 답해지는지는
  [어댑터 계약](../../spec/ADAPTER_CONTRACT.ko.md) 2절에 있습니다.
- **느린 로봇 연결에서는 세션이 끊깁니다.** heartbeat가 heartbeat 창의 절반 안에(그리고 heartbeat 주기보다 짧지
  않은 시간 안에) 응답받지 못하면 세션을 잃은 것으로 봅니다. `Stop`을 보내고, 새 세션이 열릴 때까지 판정 대상
  명령을 거부합니다. 왕복 시간이 그 값에 가까운 연결에서는 모든 세션이 이렇게 끊기고 그때마다 구동체가 멈춥니다.
  게이트의 허가는 이것으로 끝나지 않으며, 같은 허가가 다음 세션으로 이어집니다.
- **증명(attestation)에는 읽을 수 있는 실행 파일이 필요합니다.** interposer는 자기 실행 파일을 재서
  `--build-info` 문자열과 함께 에이전트에 증명합니다. Issuer는 그 측정값이 등록돼 있을 때만 알려진 구성요소로
  취급하며, 그렇지 않으면 호출에는 답하되 측정값을 알 수 없는 것으로 기록합니다. 기본 문자열은 구성요소 이름만
  말하고 판 번호를 주장하지 않으므로, 사용자의 빌드 값을 주십시오. production 프로필에서는 실행 파일을 읽지 못하면 시작을 거부합니다.
- **호출 처리 중 패닉이 나면** interposer는 `Stop`을 보내고, 다시 시작할 때까지 판정 대상 명령을 거부합니다.
- **요청자의 로컬 세션**에는 로봇의 값과 관계없이 heartbeat 창 2초로 답합니다.
- **cgo 없이 빌드한 실행 파일은 돌지 않습니다.** "빌드와 시험"을 보십시오.

## viam-server는 이 배포물에 들어 있지 않습니다

interposer는 Go 모듈 `go.viam.com/api`(Apache-2.0)로 공개된 Viam API를 사용합니다. 로봇 서버인 viam-server는
AGPL-3.0 라이선스입니다. 이 저장소와 PAIL 꾸러미 어디에도 포함하지 않으며, PAIL 실행 파일에 링크하지 않습니다.
적합성 리그는 가짜 로봇 이미지를 사용자 컴퓨터에서 빌드합니다. 그 빌드가 고정된 viam-server 릴리스를 Viam의
배포 주소에서 내려받아 SHA-256을 확인하고, 리그는 그것을 자기 컨테이너 안의 별도 프로세스로 실행합니다. 그
이미지를 재배포하면 그 이미지에는 AGPL-3.0의 조건이 적용됩니다.

## 빌드와 시험

판정 라이브러리는 C ABI 뒤의 C++이므로, 집행하는 interposer는 cgo 빌드입니다.

C 도구 없이 도는 단위 시험(공개 CI가 도는 것과 같습니다):

```sh
cd adapters/grpc_interposer
CGO_ENABLED=0 GOFLAGS=-mod=readonly go vet ./... && CGO_ENABLED=0 GOFLAGS=-mod=readonly go test -count=1 ./...
```

이렇게 만든 실행 파일에는 게이트 라이브러리가 없습니다. 포트를 열기 전에
`PAIL PREFLIGHT FAIL: libpail_gate: libpail_gate is not linked: …`와 종료 코드 78로 시작을 거부합니다.

집행하는 빌드는 저장소 루트에서 합니다(Docker):

```sh
docker build -f examples/viam/Dockerfile -t pail/viam-interposer:local .
```

이 레시피는 이 트리에서 `libpail_gate`를 빌드하고, cgo를 켠 Go 시험을 실제 라이브러리에 대고 돌린 뒤,
`interposer`와 리그 프로그램을 남깁니다. Docker 밖에서 빌드하려면 라이브러리를 설치하고, 빌드할 때
`CGO_LDFLAGS=-L<라이브러리 폴더>`를, 실행할 때 `LD_LIBRARY_PATH`를 주십시오.

시작하려면 정책 파일, 키링, 처리 표, 로봇 종류의 스킬 등록 파일
([`config/skills.viam_base.yaml`](../../config/skills.viam_base.yaml))이 필요합니다. 옵션은 `interposer --help`가
보여 줍니다. production 프로필(`PAIL_PROFILE`이 `dev`가 아닐 때)에서는 처리 표와 등록 파일이 서로 맞지 않거나
신뢰 기준(trust anchor)이 없으면 시작을 거부합니다.

## 적합성 리그

[`pvs-public/conformance/rig_viam.sh`](../../pvs-public/conformance/rig_viam.sh)는 viam-server의 `fake` 구동체를
로봇으로 삼아 이 interposer에 어댑터 적합성 사례를 돌립니다. Docker, 평가 꾸러미의 Issuer 평가 이미지와 Core
도구 이미지, 그리고 두 이미지를 빌드할 때의 네트워크 접속이 필요합니다. 명령은 스크립트 머리말에 있습니다.
[`spec/ADAPTERS.tsv`](../../spec/ADAPTERS.tsv)의 이 어댑터 행이 어댑터 계약의 사례 가운데 몇 건을 실행했는지
적고, 건너뛴 사례를 이유와 함께 모두 적습니다. 이름이 `RIG-…`인 행은 리그 자체를 확인하는 행이며 사례 수에
세지 않습니다. 관리자가 마지막으로 돌린 실행의 행은
[`spec/reports/viam/mac-arm64.json`](../../spec/reports/viam/mac-arm64.json)에 있습니다.

## 상표와 Viam과의 관계

Viam은 Viam, Inc.의 상표입니다. 이 어댑터는 공개된 Viam API(`go.viam.com/api`, Apache-2.0)를 사용하는 독립적인
구현입니다. Viam과 제휴하거나 Viam의 후원·보증을 받은 것이 아닙니다.
