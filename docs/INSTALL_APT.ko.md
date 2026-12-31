# 로봇 쪽 구성 요소를 Debian 꾸러미로 설치하기

이 안내서는 Ubuntu와 ROS 2가 도는 로봇에 PAIL 게이트, 모션 브리지, 로봇 에이전트를 설치합니다. 세 구성 요소는
Debian 꾸러미로 들어가고 systemd가 관리합니다. Docker 배치를 대신하는 길입니다. Docker 이미지는 그대로 제공하며,
PAIL을 처음 써 볼 때는 여전히 Docker가 첫 길입니다.

이 판은 오프라인 묶음으로 설치합니다. 온라인 apt 저장소는 이 판에서 제공하지 않습니다.

이 꾸러미는 미리보기이고, 꾸러미와 명령의 이름이 바뀔 수 있습니다. 실물 로봇에서는 아직 시험하지 않았습니다.
진짜 systemd가 도는 Ubuntu 가상 머신과 컨테이너에서 시험했습니다.

## 1. 설치되는 것

`apt-get install pail-robot`은 아래 표에서 "예"로 표시한 꾸러미를 설치합니다. 개발용 꾸러미 둘은 라이브러리에 맞춰
빌드하는 사람을 위해 저장소에 들어 있고, `pail-robot`이 끌어오지 않습니다. `<배포판>`은 Ubuntu 22.04에서
`humble`, Ubuntu 24.04에서 `jazzy`입니다.

| 꾸러미 | `pail-robot`이 설치함 | 담긴 것 |
|---|---|---|
| `pail-robot` | 예 | 단위 `pail-gate.service`와 `pail-bridge.service`, 예제 정책과 스킬 등록부, DDS 루프백 프로필, 이 안내서 |
| `pail-robot-agent` | 예 | 로봇 에이전트와 그 단위 `pail-robot-agent.service`, `pail.target`, 서비스 사용자 `pail`, 준비 명령 `pail-setup` |
| `ros-<배포판>-pail-robot` | 예 | 게이트와 브리지를 띄우는 launch 파일 |
| `ros-<배포판>-pail-pep-gate` | 예 | 게이트 노드와 그 기동 스크립트 |
| `ros-<배포판>-pail-motion-bridge` | 예 | 모션 브리지 노드와 그 기동 스크립트 |
| `ros-<배포판>-pail-msgs` | 예 | PAIL ROS 메시지 |
| `ros-<배포판>-pail-deploy-guard` | 예 | 두 기동 스크립트가 함께 쓰는 기동 검사, 배치 가드 |
| `ros-<배포판>-pail-action-observer` | 아니요(선택) | 행동 관측기 노드와 시작 스크립트 |
| `pail-action-observer` | 아니요(선택) | 행동 관측기의 서비스와 사용자 |
| `ros-<배포판>-pail-gate` | 아니요(개발용) | 판정 라이브러리, 그 헤더와 CMake 파일 |
| `ros-<배포판>-pail-proto` | 아니요(개발용) | 통신 형식 정의 |

`pail-robot`은 자기와 정확히 같은 판의 ROS 꾸러미를 요구합니다. 그래서 일곱 꾸러미는 늘 함께 올라갑니다.

## 2. 시작하기 전에

- Ubuntu 22.04와 ROS 2 Humble, 또는 Ubuntu 24.04와 ROS 2 Jazzy. arm64 또는 amd64.
- ROS 2 apt 저장소. 없으면 아래 두 번째 블록이 더합니다.
- 시각 동기화. 게이트와 에이전트는 `time-sync.target` 뒤에 시작합니다. 이 목표가 첫 동기화를 기다리도록
  `systemd-time-wait-sync.service`를 켭니다. 배터리 시계가 없는 보드에서 시계가 뒤처진 채 게이트가 시작하면,
  게이트는 동작하지 않고 종료 78과 `ERR_CLOCK_DRIFT`로 거부합니다.
- 로봇의 현재 폴더에 복사한 파일 셋:
  - 로봇의 ROS 2 배포판과 아키텍처에 맞는 이 판의 묶음 하나 `PAIL-apt-<판>-<배포판>-linux-<아키텍처>.tar`.
    Ubuntu 22.04는 `humble`, Ubuntu 24.04는 `jazzy` 묶음입니다. 묶음 하나에는 한 배포판의 꾸러미만 들어 있습니다.
    아래 값 블록이 Ubuntu 판으로 묶음을 고릅니다.
  - 같은 판의 Core 소스에서 꺼낸 릴리스 공개 키 `RELEASE-SIGNING-KEY.pub`
  - 운영자가 만든 로봇 설정 폴더: 인증서, 키링 묶음과 그 루트 키, 정책, 스킬 등록부, SROS2 키 저장소.
    빠졌거나 잘못된 것이 있으면 `pail-setup install`이 그 이름을 말하고 종료 78로 거부합니다.
    운영자는 이 폴더를 운영자 PC에서 `examples/tb3/HARDWARE.md`의 `issuer_host.sh robot-config` 절차로 만듭니다.
- 릴리스 키 지문. 공개 저장소 `SECURITY.md`의 "Release signing key" 절과 릴리스 페이지에서 가져옵니다. 묶음 안의
  파일에서 가져오지 않습니다. 아래 첫 블록에는 지금 릴리스 키의 지문이 들어 있습니다. 그 두 사본과 비교합니다.

아래 블록은 `sudo`를 쓸 수 있는 사용자가 한 셸에서 차례로 실행합니다.

## 3. 설치

이 로봇과 이 판의 값을 정합니다.

```sh
# Values for this robot and this release. Change them before you run the next blocks.
ROS_DISTRO="$(. /etc/os-release; case "$VERSION_ID" in (22.04) echo humble ;; (24.04) echo jazzy ;; (*) echo "STOP: Ubuntu $VERSION_ID has no PAIL bundle (22.04 Humble, 24.04 Jazzy)" >&2 ;; esac)"
PAIL_BUNDLE="$(ls "$PWD"/PAIL-apt-*-"$ROS_DISTRO"-linux-"$(dpkg --print-architecture)".tar)"
PAIL_RELEASE_KEY="$PWD/RELEASE-SIGNING-KEY.pub"
PAIL_RELEASE_FINGERPRINT=8917d27e9c68e0e88538177c76279db450ad615ffe00a58f338a45474f318a17
PAIL_CONFIG="$HOME/robot-config"
PAIL_ISSUER=192.0.2.10:50064
```

다음 블록들이 쓰는 도구를 설치하고, ROS 2 apt 저장소가 없으면 더합니다. `openssl`은 `ca-certificates`와 함께
들어옵니다. 최소 설치나 컨테이너에는 이 단계 전에 `openssl`이 없을 수 있습니다.

```sh
# Tools for the bundle check, and the ROS 2 apt repository when it is missing.
sudo apt-get update
sudo apt-get install -y --no-install-recommends ca-certificates curl gnupg python3
if ! grep -rqs 'packages.ros.org/ros2' /etc/apt/sources.list /etc/apt/sources.list.d/; then
  . /etc/os-release
  sudo curl -fsSL https://raw.githubusercontent.com/ros/rosdistro/master/ros.key -o /usr/share/keyrings/ros-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/ros-archive-keyring.gpg] http://packages.ros.org/ros2/ubuntu $VERSION_CODENAME main" | sudo tee /etc/apt/sources.list.d/ros2.list
fi
```

묶음을 확인하고 자리에 놓습니다. 이 블록은 복사해 온 릴리스 키의 지문을 계산해 공개된 지문과 비교합니다. 다음에
묶음 매니페스트의 서명을 OpenSSL로 확인합니다. 매니페스트에 "릴리스용이 아님" 표시나 "일회용 시험 키로 서명함"
표시가 있으면 거부합니다. 마지막으로 모든 파일을 `sha256sum`으로 매니페스트와 대조합니다. 확인 하나라도 실패하면
`STOP`으로 시작하는 줄이나 실패한 명령의 오류를 보이고 아무것도 놓지 않습니다. 그러면 다음 블록들은 PAIL 저장소를
찾지 못합니다. 저장소는 apt의 내려받기 사용자 `_apt`가 읽을 수 있는 권한으로 복사합니다. `umask`가 `077`이어도
마찬가지입니다.

이 확인은 파일이 발행자가 릴리스 키로 서명한 그 파일임을 보여 줍니다.
소프트웨어에 결함이 없다는 것은 보여 주지 않습니다. 릴리스 키 파일과 지문이 함께 바뀐 로봇도 지켜 주지 못합니다.

```sh
( set -e  # check the bundle with what is outside it; place it only when every check passes
  FPR=$(openssl pkey -pubin -in "$PAIL_RELEASE_KEY" -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1)
  [ "$FPR" = "$PAIL_RELEASE_FINGERPRINT" ] || { echo "STOP: the release key fingerprint is $FPR, not the published one"; exit 1; }
  T=$(mktemp -d)
  tar -xf "$PAIL_BUNDLE" -C "$T"
  openssl pkeyutl -verify -pubin -inkey "$PAIL_RELEASE_KEY" -rawin -in "$T/PAIL-apt-manifest.json" -sigfile "$T/PAIL-apt-manifest.json.sig"
  python3 -I -c '
import json, sys
m = json.load(open(sys.argv[1]))
if m.get("kind") != "PAIL apt repository" or m.get("verdict") != "PASS":
    sys.exit("STOP: not a release repository: %s %s" % (m.get("kind"), m.get("verdict")))
if "not_for_release" in m:
    sys.exit("STOP: the bundle is marked not for release")
if m.get("repository_key") == "throwaway":
    sys.exit("STOP: the repository is signed with a throwaway test key")
if not sys.argv[2] or m.get("distro") != sys.argv[2]:
    sys.exit("STOP: the bundle is for %s, this robot runs %s" % (m.get("distro"), sys.argv[2] or "no supported distribution"))
for name, f in sorted(m["files"].items()):
    print(f["sha256"] + "  " + name)
' "$T/PAIL-apt-manifest.json" "$ROS_DISTRO" > "$T.sha256"
  (cd "$T" && sha256sum --check --strict --quiet "$T.sha256")
  [ "$(find "$T" -type f | wc -l)" -eq "$(($(wc -l < "$T.sha256") + 2))" ] || { echo "STOP: the bundle has files the manifest does not list"; exit 1; }
  [ -z "$(find "$T" ! -type f ! -type d)" ] || { echo "STOP: the bundle has links or special files"; exit 1; }
  sudo rm -rf /srv/pail-repo.new
  sudo cp -R "$T" /srv/pail-repo.new
  sudo chmod -R a+rX /srv/pail-repo.new
  sudo rm -rf /srv/pail-repo
  sudo mv /srv/pail-repo.new /srv/pail-repo
  sudo install -D -m 0644 /srv/pail-repo/pail-archive-keyring.gpg /etc/apt/keyrings/pail-archive-keyring.gpg
  . /etc/os-release
  echo "deb [signed-by=/etc/apt/keyrings/pail-archive-keyring.gpg] file:/srv/pail-repo $VERSION_CODENAME main" | sudo tee /etc/apt/sources.list.d/pail.list
  echo "PAIL bundle checked and placed"
)
```

꾸러미를 설치합니다.

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends pail-robot
```

꾸러미는 아무 서비스도 켜거나 시작하지 않습니다. 아래의 `pail-setup install`이 `pail.target`을 켜고 시작하기
전에는 PAIL 서비스가 돌지 않습니다. 그 전에 서비스를 손으로 시작하면 종료 78로 끝나고 저널에
`PAIL PREFLIGHT FAIL`(게이트, 브리지) 또는 `PAIL STARTUP REFUSED`(에이전트) 줄을 남깁니다. systemd는 다시
시작하지 않습니다.

로봇 설정을 설치하고 결과를 확인합니다.

```sh
sudo pail-setup install --config "$PAIL_CONFIG" --issuer "$PAIL_ISSUER"
sudo pail-setup check
```

`pail-setup install`은 아무것도 바꾸기 전에 폴더 전체를 검사합니다. 그다음 설정을 `/etc/pail`에 놓고, 서비스를
시작하고, 끝에 `pail-setup check`를 돌립니다. 종료 코드는 다음과 같습니다.

| 종료 | 뜻 |
|---|---|
| `0` | 설치하고 시작함. 검사에서 실패한 줄이 없음 |
| `1` | 그 밖의 실패. 예: 서비스가 준비 상태가 되지 않음. 이전 설정을 되돌려 놓고, 되돌릴 수 없으면 문구가 그렇게 말함 |
| `2` | 설치하고 시작했지만 검사에서 문제가 나옴. 이전 설정은 이미 지워졌으므로, 되돌리려면 이전 설정 폴더로 다시 설치함 |
| `64` | 명령줄이 틀림 |
| `78` | 설정을 거부함. 아무것도 바꾸지 않음. `PAIL SETUP REFUSED:` 줄이 어느 검사인지 말함 |

`ros2 security`가 만드는 키 저장소는 각 `key.pem`을 권한 0644로 씁니다. `pail-setup install`은 다른 사용자가 읽을
수 있는 비밀 키를 거부합니다. 먼저 설정 폴더에서 그 권한을 0600으로 바꿉니다.

`pail-setup check`는 검사마다(CK-1~CK-8) 한 줄씩 PASS, WARN, FAIL, SKIP을 보이고, 실패한 줄이 없으면 0으로
끝납니다. `pail-setup status`는 꾸러미 판, 프로필, 로봇 이름, 서비스, 인증서와 키링 묶음의 남은 기간을 보입니다.
기록은 저널에 있습니다: `journalctl -u pail-gate`, `-u pail-bridge`, `-u pail-robot-agent`.

## 4. 로봇의 다른 ROS 노드

게이트와 브리지는 `/etc/pail/ros.env`를 읽습니다. 이 파일에는 `ROS_DOMAIN_ID`와 DDS 프로필(기본값은 공유 메모리
없이 127.0.0.1의 UDP만)이 있습니다. 구동 드라이버 같은 로봇의 다른 ROS 노드도 같은 파일로 시작해야 게이트에
닿습니다. `/etc/pail`에는 root와 `pail` 무리만 들어갈 수 있으므로, 이 파일은 두 방법 가운데 하나로 읽습니다.
systemd 단위에서는 `EnvironmentFile=/etc/pail/ros.env`를 더합니다. 그러면 서비스 관리자가 이 파일을 읽습니다. 이
파일의 값이 이깁니다. `Environment=` 줄로는 덮어쓸 수 없습니다. 자기 값은 그 뒤의 둘째 `EnvironmentFile=`에
둡니다. 다른 사용자의 셸에서는 복사본을 씁니다. 이 파일에는 비밀이 없습니다. `pail-setup install`이 설정을 바꾸면
복사본을 다시 만듭니다. 사용자를 `pail` 무리에 넣지 않습니다. 그러면 다른 설정 파일까지 열립니다. SROS2를 켜면
그 노드들에 자기 enclave가 필요합니다. `export-enclaves`가 그 enclave를 설정 폴더에서 꺼내 그 사용자가 소유한
폴더로 복사합니다.

```text
sudo install -m 0644 /etc/pail/ros.env ~/pail-ros.env
set -a; . ~/pail-ros.env; set +a
sudo pail-setup export-enclaves --config "$PAIL_CONFIG" --to /home/robot/pail-enclaves --owner robot
export ROS_SECURITY_KEYSTORE=/home/robot/pail-enclaves
```

같은 노드의 단위에서는 이렇게 합니다.

```text
[Service]
EnvironmentFile=/etc/pail/ros.env
EnvironmentFile=/etc/robot/drive-ros.env
```

`/etc/robot/drive-ros.env`에는 `ROS_SECURITY_KEYSTORE=/home/robot/pail-enclaves`를 둡니다.

### 켜는 순서와 프로그램 사이의 연결

SROS 2를 켜면 두 프로그램은 서로를 확인하는 절차(인증)가 끝나야 메시지를 주고받습니다. 끝나지 않은 인증을 통신 부품이
다시 시도하지는 않습니다. 여러 프로그램이 같은 순간에 로봇의 ROS 2 통신에 들어오면 서로의 인증을 밀어냅니다.
TurtleBot3(Raspberry Pi 3B+, 프로그램 9개)에서 한꺼번에 켰을 때는 5번 중 4번 인증 하나가 끝나지 않았습니다. 13초 간격으로
켰을 때는 5번 중 0번이었습니다. 그래서 네 가지를 합니다.

**PAIL의 프로그램은 차례로 켜집니다.** 단위 파일이 브리지, 게이트, 행동 관측기의 순서로 13초 간격을 두고 켭니다. 한
프로그램만 다시 켜질 때는 늦어지지 않습니다. 예외가 하나 있습니다(systemd 249에서 잰 것). 간격은 `ExecStartPost`의
기다림이고, 프로그램이 그 기다림 안에 멈추면 systemd는 기다림이 끝난 뒤에야 움직입니다. 그래서 다시 켜지는 때가 멈춘 뒤
5초가 아니라 최대 18초입니다. 간격을 바꾸려면 `/etc/pail/bridge.env`와 `/etc/pail/gate.env`에
`PAIL_START_SPACING_S`를 적습니다(0이면 간격이 없습니다). 로봇의 다른 ROS 노드도 할 수 있으면 서로 떨어뜨려 켭니다. 그
노드들끼리의 인증은 그 노드들의 것이라 PAIL이 고칠 수 없습니다. 컨테이너를 한꺼번에 켜고 간격을 줄 스크립트가 없는
곳에서는 PAIL 컨테이너마다 `PAIL_START_DELAY_S`를 줍니다(0에서 300까지의 초. 그 컨테이너가 다시 켜질 때마다
되풀이됩니다).

**필요한 연결이 없는 프로그램은 스스로 다시 켜집니다.** 게이트에는 `/safe_cmd_vel`을 구독하는 프로그램(브리지),
`/pail/evidence`를 발행하는 프로그램, 그리고 정책이 요구하면 `/pail/safety_state`를 발행하는 프로그램이 필요합니다.
브리지에는 자기 출력을 구독하는 프로그램(구동 드라이버)이 필요합니다. 이런 연결이 프로그램이 켜진 뒤 90초 동안
없으면(이번 부팅에서 연결이 한 번 다 맺어진 뒤에는 45초) 프로그램은 종료 상태 75로 끝나고 systemd가 다시
켭니다(`Restart=on-failure`. 설정이 틀렸다는 뜻의 상태 78은 지금처럼 다시 켜지 않습니다). 최대 세 번까지만 하고,
허가가 살아 있는 동안에는 하지 않습니다. 세 번 뒤에는 켜진 채로 1분마다 알립니다. 저널에는 이렇게 남습니다.

```text
PAIL_GATE_RELINK attempt=1/3 missing=bridge waited_s=90 — leaving to be started again (exit 75)
PAIL_GATE_LINK_OK after_attempts=1
PAIL_GATE_LINK_STUCK missing=bridge attempts=3 — not trying again; start the missing program or restart the robot's programs
```

브리지는 같은 줄을 `PAIL_BRIDGE_RELINK`, `PAIL_BRIDGE_LINK_OK`, `PAIL_BRIDGE_LINK_STUCK`으로 남깁니다. 각 프로그램의
상태에는 `link_guard_state`(`ok`, `waiting`, `gave_up`, `off`)가 들어 있습니다. 증거 프로그램이 없는 로봇은
`/etc/pail/gate.env`에 `PAIL_LINK_GUARD_REQUIRE=bridge,safety`를 적습니다. `PAIL_LINK_GUARD=off`는 다시 켜지는 것만 끄고 알림은
남깁니다. 컨테이너에서는 게이트와 브리지에 재시작 정책을 줍니다(`--restart on-failure:5`). 없으면 끝난 프로그램이 꺼진
채 남습니다. 행동 관측기는 다시 켜지지 않습니다. 출처 하나가 60초 동안 연결되지 않으면 ROS 2 통신에서 나갔다가 다시
들어옵니다(`spec/ACTION_RECORD.md`).

**게이트는 듣는 프로그램이 없으면 명령을 내보내지 않습니다.** `/safe_cmd_vel`을 구독하는 프로그램이 없는 동안 게이트는
모든 명령에 BLOCK `ERR_OUTPUT_UNHEARD`로 답합니다. 허가를 조회하지도 쓰지도 않습니다. 허가를 잡고 있을 때 마지막
구독자가 사라지면 그 사유의 정지 기록을 남기고 허가를 멈춥니다.

**두 규칙은 강제 배치의 규칙입니다.** 정책에 `gate_mode: observe`가 있으면 배선이
다릅니다. 베이스가 명령을 직접 읽고, 브리지는 켜지 않으며, 게이트의 출력을 구독하는 프로그램이 없습니다. 이때
게이트는 `/safe_cmd_vel`을 구독하는 프로그램이 없어도 명령을 하나하나 판정하고 기록합니다. 필요한 연결은 증거와 안전
입력뿐이고(증거 프로그램이 없는 로봇은 `PAIL_LINK_GUARD_REQUIRE=safety`), `PAIL_LINK_GUARD_REQUIRE`에 `bridge`를 적으면
게이트는 시작을 거부합니다. 꾸러미는 이 배선을 만들어 주지 않습니다. `pail.target`은 브리지를 켜고, 브리지는 정책이
그렇게 말하면 물러나며, 베이스의 배선은 꾸러미의 일이 아닙니다. 전환 절차는 다음 절에 있습니다.

**게이트에 코어 주기(선택).** 다른 프로그램이 통신에 들어오는 동안에는 모든 프로그램이 그 일로 바쁘고, 게이트의 판정이
늦어질 수 있습니다. TurtleBot3에서 게이트와 로봇 에이전트만 네 코어 가운데 둘에 두었더니, 다른 프로그램이 들어오는 동안
10 ms를 넘긴 판정이 42건에서 6건으로 줄었습니다(주행 5번씩). 나머지 코어에 남은 프로그램들이 무엇을 잃는지는 재지
못했습니다. 두 단위에 각각 덮어쓰기 파일을 둡니다.

```text
# /etc/systemd/system/pail-gate.service.d/cpu.conf  (and the same for pail-robot-agent.service)
[Service]
CPUAffinity=2 3
```

### 강제와 관측 사이의 전환

로봇의 모드는 `/etc/pail/policy.yaml`의 한 줄 `gate_mode`입니다. 값은 `enforce`(줄이 없을 때도 같습니다) 또는
`observe`입니다. 강제 모드는 운영에 씁니다. 게이트가 명령과 베이스 사이에 서 있습니다. 관측 모드는 평가에 씁니다. 로봇을
강제 모드로 운영하기 전에 해 보는 개념 검증(PoC)이 그런 예입니다. 관측 모드에서는 베이스가 명령을 직접 읽고, 게이트는
명령을 판정하고 기록만 하며 아무것도 막지 않습니다. 꾸러미는 두 모드를 모두 설치합니다. 관측 모드는 뒤 절의 행동 기록
관측기와 다른 것입니다. 관측기는 로봇이 실제로 한 일을 기록하는 프로그램이고 두 모드 어디서나 돕니다. 이 절은 모드에 따라
무엇이 바뀌고 어떻게 전환하는지 적습니다. 전환을 일부만 한 로봇이 거부되거나 바로 드러나게 하려는 것입니다.

게이트는 모드를 시작할 때 한 번 읽습니다. 그래서 전환은 설정을 새로 설치하고 다시 시작하는 일이며, 다음이 함께 바뀝니다.

| 무엇 | 강제 | 관측 | 누가 바꾸는가 |
|---|---|---|---|
| 정책의 `gate_mode` | `enforce`, 또는 줄 없음 | `observe` | 운영자가 설정 폴더에서 바꿉니다. |
| 구동 드라이버가 구독하는 토픽 | `/drive_cmd_vel`(브리지의 출력) | `/cmd_vel`(명령 그 자체) | 구동 드라이버의 실행 파일을 관리하는 사람이 바꿉니다. |
| 구동 드라이버의 SROS 2 권한 | `/drive_cmd_vel` 구독, `/cmd_vel`은 아님 | `/cmd_vel` 구독 | 운영자가 설정 폴더의 키 저장소에서 바꿉니다. |
| 브리지 | 실행됨 | 물러남: `PAIL_BRIDGE_STAND_DOWN` 한 줄, 종료 상태 0, 다시 켜지지 않음 | 아무도 바꾸지 않습니다. 브리지가 정책을 읽습니다. |
| PAIL의 정지가 닿는 곳 | 브리지를 거쳐 바퀴까지 | 기록까지만 | 위 줄들을 따라 정해집니다. |

일부만 바꾼 로봇은 다음 네 상태 가운데 하나입니다.

| 정책 | 구동 드라이버가 읽는 토픽 | 일어나는 일 | 드러나는 방식 |
|---|---|---|---|
| 강제 | `/drive_cmd_vel` | 명령을 막습니다. | `pail-setup check`가 통과합니다. |
| 관측 | `/cmd_vel` | 명령을 판정하고 기록하지만 막지 않습니다. | `pail-setup status`와 `pail-setup check`의 첫 줄이 `THIS ROBOT DOES NOT GATE COMMANDS`입니다. |
| 관측 | `/drive_cmd_vel` | 브리지가 물러나 베이스에 아무것도 오지 않고, 로봇이 움직이지 않습니다. | 바로 드러납니다. 로봇이 서 있고, 브리지 기록에 `PAIL_BRIDGE_STAND_DOWN`이 있습니다. |
| 강제 | `/cmd_vel` | 베이스가 게이트를 돌아서 명령을 받습니다. 게이트는 막고 있다고 보고하는데 로봇은 막힘 없이 움직입니다. | 설치 때 SC-16. 시작한 뒤에는 `pail-setup check`의 CK-3 줄이 실패합니다. |

마지막 상태가 위험합니다. 아무것도 멈추지 않고, 게이트의 시작 기록 어디에도 나타나지 않습니다. 두 검사가 이것을
찾습니다. `pail-setup install`은 강제 정책인데 게이트가 아닌 enclave가 `/cmd_vel`을 구독할 수 있는 설정 폴더를
거부합니다(SC-16). 이 검사는 설정 폴더만 읽습니다. 전에 내보낸 뒤 다시 내보내지 않은 enclave는 보지 못하고, SROS 2를
쓰지 않는 로봇에서는 읽을 것이 없습니다. `pail-setup check`는 실행 중인 게이트의 보고를 읽습니다. 게이트는 1초마다
`/cmd_vel`을 구독하는 프로그램의 수를 적고(`PAIL_GATE_IO` 줄의 `cmd_subscribers`), 강제 로봇에서 이 수가 게이트 자신인
하나보다 많으면 CK-3이 실패합니다. 그래서 전환한 뒤에는 구동 드라이버가 실행 중일 때 `pail-setup check`를 실행합니다.

관측에서 강제로(게이트가 명령을 막기 시작합니다). 구동 드라이버를 먼저 옮깁니다. 정책이 아직 관측인 동안에는
`/drive_cmd_vel`에 발행하는 프로그램이 없으므로, 단계 사이에 로봇이 움직일 수 없습니다.

1. 로봇을 세우고, 살아 있는 허가가 없을 때까지 기다립니다. 전환하면 게이트가 다시 시작하고, 쥐고 있던 허가는 거기서
   끝납니다.
2. 운영자 PC에서 강제 모드의 설정 폴더를 새로 만들어(`issuer_host.sh robot-config DIR`) 로봇에 복사합니다. 이 폴더의
   `policy.yaml`에는 `gate_mode: observe` 줄이 없고, 구동 드라이버의 권한에는 `/cmd_vel` 구독 허용이 없습니다.
3. Issuer가 있는 PC에서 이 로봇이 강제 모드라고 Issuer에 알립니다. `issuer_host.sh robot-mode enforce`를 실행하고
   Issuer를 다시 시작합니다(`issuer_host.sh down`, `issuer_host.sh up`). Issuer는 모드 목록을 시작할 때만 읽습니다.
   로봇을 바꾸기 전까지는(아래 단계) 로봇의 보고에 이전 모드가 실립니다. 그동안 Issuer는 이 로봇의 불일치를 한 번 기록하고
   운영 대시보드가 그것을 보입니다. 로봇이 새 모드를 보고하면 이 표시는 사라집니다.
4. 새 폴더에서 enclave를 새 자리로 내보내고(`pail-setup export-enclaves`), 구동 드라이버가 그 자리를 쓰게 하고
   `/drive_cmd_vel`을 구독하게 한 뒤 다시 시작합니다. 전에 내보낸 폴더는 지웁니다. 거기에 관측 모드의 권한이 들어
   있습니다. 이제 로봇은 움직이지 않습니다.
5. `--accept-observe` 없이 `sudo pail-setup install --config "$PAIL_CONFIG" --issuer ADDR`를 실행합니다.
   `MODE CHANGE: observe -> enforce`가 출력됩니다. `/cmd_vel`을 구독할 수 있는 enclave가 남아 있으면 거부하고(SC-16)
   아무것도 바꾸지 않습니다. 명령을 기록만 하는 프로그램은 `--allow-command-reader NAME`으로 이름을 적습니다. 그
   프로그램은 걸러지지 않은 명령을 받고, 그 뒤로 `pail-setup status`가 그 이름을 보여 줍니다.
6. 구동 드라이버가 실행 중일 때 `sudo pail-setup check`로 확인합니다. 통과하고 관측 줄을 내지 않습니다. 둘째
   프로그램이 `/cmd_vel`을 구독하면 CK-3이 실패합니다.

강제에서 관측으로(게이트가 명령을 막지 않게 됩니다). 설치를 먼저 합니다. 브리지가 물러나므로, 구동 드라이버를 옮길
때까지 로봇이 움직일 수 없습니다.

1. 로봇을 세우고, 살아 있는 허가가 없을 때까지 기다립니다.
2. 운영자 PC에서 관측 모드의 설정 폴더를 새로 만들어(`issuer_host.sh robot-config DIR --mode observe`) 로봇에
   복사합니다. 이 폴더의 `policy.yaml`에는 `gate_mode: observe` 줄이 있고, 구동 드라이버의 권한에는 `/cmd_vel` 구독
   허용이 있습니다.
3. Issuer가 있는 PC에서 이 로봇이 관측 모드라고 Issuer에 알립니다. `issuer_host.sh robot-mode observe`를 실행하고
   Issuer를 다시 시작합니다(`issuer_host.sh down`, `issuer_host.sh up`). Issuer는 모드 목록을 시작할 때만 읽습니다.
   로봇을 바꾸기 전까지는(아래 단계) 로봇의 보고에 이전 모드가 실립니다. 그동안 Issuer는 이 로봇의 불일치를 한 번 기록하고
   운영 대시보드가 그것을 보입니다. 로봇이 새 모드를 보고하면 이 표시는 사라집니다.
4. `sudo pail-setup install --config "$PAIL_CONFIG" --issuer ADDR --accept-observe`를 실행합니다. 이 옵션이 없으면
   거부합니다(SC-15). 설정 폴더의 한 줄이 아무도 모르게 집행을 꺼서는 안 되기 때문입니다.
   `MODE CHANGE: enforce -> observe`와 `mode: observe — THIS ROBOT DOES NOT GATE COMMANDS`가 출력됩니다.
5. 새 폴더에서 enclave를 새 자리로 내보내고, 구동 드라이버가 그 자리를 쓰게 하고 `/cmd_vel`을 구독하게 한 뒤 다시
   시작합니다.
6. `sudo pail-setup check`로 확인합니다. 첫 줄이 `THIS ROBOT DOES NOT GATE COMMANDS`입니다. CK-2 줄은 브리지가 꺼져
   있기를 기대하고, CK-4 줄은 브리지의 `PAIL_BRIDGE_STAND_DOWN` 줄을 기대하며, 게이트가 다른 모드로 시작했으면 CK-3이
   실패합니다.

관측 모드로 PoC를 하는 순서. 로봇은 지금처럼 움직이고, 게이트는 강제 모드였다면 무엇을 막았을지 알려 줍니다.

1. 운영자 PC에서 관측 모드의 설정 폴더를 만듭니다. `issuer_host.sh robot-config DIR --mode observe`입니다
   (`examples/tb3/HARDWARE.md` 3절). 구동 드라이버의 enclave 이름이 `driver`가 아니면 `--driver-enclave NAME`으로
   적습니다.
2. Issuer가 있는 PC에서 이 로봇이 관측 모드라고 Issuer에 알립니다. `issuer_host.sh robot-mode observe`를 실행하고
   Issuer를 다시 시작합니다(`issuer_host.sh down`, `issuer_host.sh up`).
3. 로봇에 그 폴더를 설치합니다. `sudo pail-setup install --config DIR --issuer ADDR --accept-observe`입니다.
4. 구동 드라이버는 `/cmd_vel`을 그대로 읽게 둡니다. SROS 2를 쓰면 같은 폴더에서 구동 드라이버의 enclave를 내줍니다
   (`pail-setup export-enclaves`). 그래야 구동 드라이버가 관측 모드의 권한을 가집니다.
5. `sudo pail-setup check`를 실행합니다. 첫 줄이 `THIS ROBOT DOES NOT GATE COMMANDS`이고 실패하는 줄이 없습니다.
6. 로봇을 평소처럼 움직입니다. 계획은 Issuer에 제출합니다. 계획이 없으면 게이트는 허가가 없다는 이유로 모든 명령을
   거부로 판정하고, 그 결과는 로봇에 대해 아무것도 말해 주지 않습니다. 그 다음 Issuer가 있는 PC에서 결과를 읽습니다.
   Core 소스에서 `uir_report`를 빌드하고(`cloud/`에서 `go build ./cmd/uir_report`), Issuer의 기록
   폴더(`$PAIL_HW_STATE/blackbox`)에 `-dir`로 실행합니다. 관측 구간의 판정 수, 사유별 거부 수, 강제 모드였다면 로봇이
   멈췄을 구간의 수가 나옵니다. Issuer가 두 번 적은 보고와 두 번 도착한 보고는 한 번만 세고, 세지 않은 기록이
   몇 건인지 보고서가 알립니다. 이번 릴리스에서 보고서의 글은 한국어이고, 세지 않은 기록을 알리는 줄만
   영어입니다. `-json`을 주면 같은 수치를 JSON으로 냅니다.

관측 모드에 대해 알아 둘 것:

- PAIL의 정지는 관측 중인 로봇의 바퀴에 닿지 않습니다. 베이스를 세우는 프로그램은 브리지인데, 브리지가 돌지 않습니다.
  로봇 자체의 정지 수단을 손 닿는 곳에 둡니다.
- Issuer 하나가 두 모드의 로봇을 받습니다. Issuer는 관측 게이트의 보고를 강제 게이트의 보고와 똑같이 처리합니다. 단계를
  마쳤다는 보고는 받아들여지고, 계획의 그 단계가 소진됩니다. 운영 중인 로봇들이 쓰는 Issuer에 관측 로봇을 붙이면, 그
  로봇의 계획과 기록이 그 Issuer에 쌓입니다. 게이트의 판정 보고에는 관측 표시가 붙습니다.
- Issuer는 운영자가 관측으로 등록한 로봇의 목록을 가집니다(`PAIL_ROBOT_MODES_FILE`. `issuer_host.sh robot-mode`가 이
  목록을 쓰고, Issuer는 시작할 때 읽습니다). 이 목록은 Issuer의 판정을 하나도 바꾸지 않습니다. 로봇이 등록된 모드와 다른
  모드를 보고하면 Issuer는 기록 원장에 기록을 남기고, 강제로 등록됐는데 관측으로 보고하는 로봇에는 운영 대시보드가 경고를
  보입니다. 반대 경우에는 알림을 보입니다. 발급은 이어집니다. 로봇의 등록 모드가 바뀌면, Issuer는 다음에 시작할 때 그
  로봇의 아직 살아 있는 계획을 취소합니다. 목록을 바꾸려면 Issuer를 다시 시작해야 합니다. 꺼져 있는 동안에는 어느 로봇도
  Issuer의 응답을 받지 못합니다.
- 운영자 PC에서는 구동 드라이버가 `/cmd_vel`을 읽게 하는 권한이 관측 모드의 설정 폴더에만 있습니다. 운영자의 키
  저장소에는 강제 모드의 권한이 그대로 있고, `pail-setup install`은 그 폴더를 강제 정책으로 설치하는 것을
  거부합니다(SC-16). 로봇에서는 구동 드라이버용으로 내보낸 enclave 폴더에도 그 권한이 있고, 그 폴더를 지울 때까지
  남습니다.
- `pail.target`은 여전히 브리지를 켭니다. 브리지는 게이트가 읽는 정책 파일(`/etc/pail/bridge.env`의
  `PAIL_POLICY_FILE`)을 읽고 스스로 물러납니다. 읽지 못하는 파일, 없는 줄, 그 밖의 값이면 브리지는 강제 사슬에 그대로
  남습니다.
- 컨테이너로 돌릴 때는 게이트와 브리지에 같은 정책 파일을 주고, 재시작 정책은 `on-failure:5`로 둡니다. `always`나
  `unless-stopped`로 두면 물러난 브리지가 계속 다시 켜집니다.
- 강제로 바꾸면 모든 명령이 프로그램 둘을 더 거칩니다. TurtleBot3(Raspberry Pi 3B+)에서 명령 지연의 중앙값이 약
  5 ms에서 약 21 ms가 되었습니다. 관측 기간은 게이트의 판정을 예측하지만 이 타이밍은 예측하지 못합니다.
- 상태 소켓(`PAIL_ROBOTOPS_STATUS_SOCKET`)을 켜고 준비 선언을 두는 리그에는 확인이 하나 더 있습니다.
  `core_readiness.py`(소스 트리의 `examples/common`)는 선언한 배치를 게이트의 모드, 그리고 `/cmd_vel`을 구독하는 노드의
  이름과 대조해 `MODE_MISMATCH`나 `UNDECLARED_COMMAND_READER`로 답합니다. 이 도구는 리그의 게이트웨이 점검 프로그램과
  구동 드라이버 컨테이너가 있어야 하므로, 이 꾸러미만으로 설치한 로봇의 확인 수단은 아닙니다.

### 기계 자체의 소프트웨어 관찰(선택)

로봇 에이전트는 로봇에 있는 기계 제조자의 소프트웨어가 언제 바뀌었는지 기록할 수 있습니다. 안전 제어기의 펌웨어나 구역
파일이 그런 예입니다. 관찰할 파일을 적은 매니페스트를 넣기 전까지 이 기능은 꺼져 있습니다. 켜면 에이전트는 무엇이 언제
바뀌었는지 기록합니다. 그 변경이 허가된 것인지는 판단하지 않고, 그 소프트웨어를 바꾸거나 막거나 설치하지도 않습니다. 이
기록은 허가증에 영향을 주지 않습니다.

```text
sudo cp /usr/share/pail/examples/oem_software.yaml /etc/pail-oem/oem_software.yaml
sudoedit /etc/pail-oem/oem_software.yaml
sudo -u pail pail_robot_agent --check-software
sudo systemctl restart pail-robot-agent
```

`--check-software`는 매니페스트와 거기에 적힌 파일을 모두 읽고, 구성요소마다 `OK`, `WARN`, `FAIL` 가운데 한 줄을 냅니다.
아무것도 바꾸지 않습니다. 실패한 줄이 없으면 0, 있으면 1, 에이전트가 거부할 매니페스트이면 2로 끝납니다. 사용자 `pail`이 그
파일들을 읽을 수 있어야 합니다. `/home`, `/root`, `/run/user`, `/tmp`, `/var/tmp` 아래의 파일은 관찰할 수 없습니다. 서비스가
그 폴더를 보지 못하기 때문입니다.

`/etc/pail-oem`은 기계 제조자의 폴더입니다. `pail-setup install`을 다시 하거나 패키지를 제거해도 매니페스트는 남습니다. 관찰을
끄려면 매니페스트를 지우고 에이전트를 다시 시작합니다.

관찰이 켜져 있는 동안 `/run/pail-software`에는 마지막 측정값(`software_local.json`), 아직 기록을 기다리는 변경이 있는지
(`software_status.json`), 그리고 제조자의 갱신 프로그램이 누가 무슨 작업을 하는지 알리는 소켓이 있습니다. 그룹 `pail-oem`의
구성원만 이 폴더에 들어갈 수 있습니다. 제조자의 프로그램에는 `pail`이 아니라 이 그룹을 주십시오.

### 로봇의 실제 행동 기록 (선택)

행동 관측기는 따로 도는 프로그램입니다. 허가가 살아 있는 동안 로봇에서 관측한 것을 기록합니다. 바퀴가 얼마나 돌았는지, 얼마나 빨랐는지, 언제 다시 멈췄는지입니다. 토픽을 읽기만 합니다. 로봇이 일을 해냈다는 증거는 아닙니다. 허가, 게이트, 브리지는 관측기가 없어도 똑같이 동작합니다.

```text
sudo cp /usr/share/pail/examples/action_observation.yaml /etc/pail-oem/action_observation.yaml
sudoedit /etc/pail-oem/action_observation.yaml
sudo -u pail pail_robot_agent --check-actions
sudo apt-get install pail-action-observer
```

관측기는 자기 SROS 2 구역 `/action_observer_1496780342`를 쓰고, `/etc/pail`을 보지 못합니다. 이름의 숫자는 관측기가 SROS 2 인증에서 요청하는 쪽이 아니라 답하는 쪽이 되도록 고른 값입니다. 요청하는 쪽은 마지막 메시지를 약 1.2초 안에 보내야 하고, 답하는 쪽은 약 14초의 여유가 있습니다(`scripts/sros2_handshake_order.py`가 모든 구역의 순서를 보여 줍니다). 키 저장소의 공개 부분과 관측기의 구역, 게이트의 ROS 설정을 관측기에 줍니다.

```text
sudo install -d -m 0750 -o root -g pail-observe /etc/pail-observe/sros2_keystore/enclaves
sudo cp -r /etc/pail/sros2_keystore/public /etc/pail-observe/sros2_keystore/
sudo cp -r /etc/pail/sros2_keystore/enclaves/action_observer_1496780342 /etc/pail/sros2_keystore/enclaves/governance.p7s /etc/pail-observe/sros2_keystore/enclaves/
sudo sh -c 'sed "s#/etc/pail/sros2_keystore#/etc/pail-observe/sros2_keystore#" /etc/pail/ros.env > /etc/pail-observe/observer.env'
sudo chown -R root:pail-observe /etc/pail-observe && sudo chmod -R u=rwX,g=rX,o= /etc/pail-observe
sudo systemctl restart pail-robot-agent
sudo systemctl enable --now pail-action-observer
```

설정에 적은 토픽은 SROS 2 정책에서 `/action_observer_1496780342`에 허용되어 있어야 합니다. PAIL의 정책은 `/joint_states`, `/odom`, `/drive_cmd_vel`을 허용합니다. 기록을 끄려면 `sudo systemctl disable --now pail-action-observer`를 실행하고, 설정 파일을 지우고, 에이전트를 다시 켭니다. 기록 형식은 [spec/ACTION_RECORD.md](../spec/ACTION_RECORD.md)에 있고, 꾸러미가 `/usr/share/doc/pail-action-observer/` 아래에 사본을 놓습니다.

## 5. 갱신, 올리기, 제거

- **키링 묶음.** 에이전트는 기본으로 300초마다 Issuer에서 더 새 묶음을 받고, 게이트는 다시 시작하지 않고 그 묶음을
  씁니다. 에이전트가 묶음을 받지 않게 했으면 `pail-setup bundle`로 묶음을 놓습니다.
- **인증서.** 인증서는 손으로 갱신합니다. 운영자가 새 설정 폴더를 만들고, 그 폴더로 `pail-setup install`을 다시
  실행합니다.
- **올리기.** 새 묶음과 릴리스 키를 복사하고, 3절의 확인 블록을 다시 실행한 뒤 호스트 꾸러미 둘을 설치합니다.
  같은 판의 ROS 꾸러미가 함께 올라가고 서비스가 다시 시작합니다.
- **제거.** `pail-setup remove --yes`는 서비스를 순서대로(게이트, 브리지, 에이전트) 멈추고, `pail.target`을 끄고,
  `/etc/pail`과 `/var/lib/pail`을 지웁니다. 그다음 PAIL 꾸러미 7개를 모두 완전 제거(purge)합니다. 호스트 꾸러미
  2개와 쓰는 배포판의 ROS 꾸러미 5개입니다. 완전 제거는 남은 `/etc/pail.staging`도 지웁니다. `pail-robot` 하나만
  지워도 `pail.target`이 멈추고, 그와 함께 서비스 셋이 모두 멈춥니다. 게이트가 없는 로봇은 움직이지 않기
  때문입니다. `pail-robot-agent`를 지우면 `pail-robot`도 함께 지워집니다. `pail-robot`이 이 꾸러미에
  의존하기 때문입니다. 남은 서비스를 다시 켜려면 지운 꾸러미를 다시 설치하고 `sudo systemctl start pail.target`을 실행합니다.
  `pail.target`은 `pail-robot-agent`를 완전 제거할 때까지 켜진 상태로 남습니다. 그래서 다음 부팅 때 남은
  서비스를(예: 에이전트 하나만) 다시 시작합니다. 꺼 두려면 `sudo systemctl disable pail.target`을 실행합니다.
- **남는 것.** 꾸러미가 함께 깐 라이브러리 5개(Ubuntu 22.04에서 `libgrpc10`, `libgrpc++1`, `libprotobuf23`,
  `libabsl20210324`, `libc-ares2`)는 남습니다. `sudo apt-get autoremove`는 다른 꾸러미가 쓰지 않을 때만 이것들을
  지웁니다. 확인하기 전에 목록을 읽습니다. 시스템 사용자와 그룹 `pail`도 남습니다. Debian 꾸러미는 보통 사용자를
  남깁니다. 사용자를 지우면 그 사용자의 파일 소유자가 번호로만 남고, 나중에 다른 사용자가 그 번호를 받을 수
  있습니다. 지우려면 먼저 그 사용자가 가진 파일이 없는지 확인합니다(`sudo find / -xdev -user pail`). 이 명령이
  아무것도 출력하지 않을 때만, 따로 `sudo deluser --system pail`을 실행합니다. 3절의 저장소(목록 `pail.list`,
  키링, 디렉터리 `/srv/pail-repo`)는 직접 지울 때까지 남습니다. 아래 블록의 마지막 네 명령은 선택입니다.
  `autoremove`, 그리고 저장소를 지우고 apt를 새로 고치는 세 명령입니다.

```text
sudo pail-setup bundle keyring_bundle.json
sudo apt-get update && sudo apt-get install pail-robot pail-robot-agent
sudo pail-setup remove --yes
sudo apt-get purge pail-robot pail-robot-agent ros-<distro>-pail-robot ros-<distro>-pail-pep-gate \
  ros-<distro>-pail-motion-bridge ros-<distro>-pail-deploy-guard ros-<distro>-pail-msgs
sudo apt-get autoremove
sudo rm -f /etc/apt/sources.list.d/pail.list /etc/apt/keyrings/pail-archive-keyring.gpg
sudo rm -rf /srv/pail-repo
sudo apt-get update
```

## 6. 개발 프로필

`pail-setup dev`는 `/etc/pail`에 개발 프로필을 쓰고, 키 없이 게이트와 브리지를 시작합니다. 운영용이 아닙니다.
게이트는 모든 구동 명령을 막고, DDS 보안은 꺼져 있고, 로봇의 다른 프로세스가 구동 토픽에 쓸 수 있습니다.
개발 프로필은 정책 값이 S10 범위 밖이어도 알리고 기동합니다. 운영 기동은 같은 경우 종료 78로 거부합니다.
운영 설정이 설치되어 있으면 `pail-setup dev`는 거부됩니다. 먼저 `pail-setup remove --yes`를 실행합니다.

```text
sudo pail-setup dev
```

## 7. 설치가 중간에 끊겼을 때

`pail-setup install`은 새 설정을 `/etc/pail.staging`에 만들고, 끝에 `/etc/pail`과 맞바꿉니다. 설치가 중간에
죽으면, 다음 설치가 `/etc/pail.staging`을 찾고 아무것도 바꾸지 않은 채 종료 1로 끝납니다. 그때 그 폴더를 말하고,
그 폴더를 되살리는 명령과 버리는 명령을 함께 보입니다. 그 폴더는 끊긴 설치의 반쪽 사본일 수도 있고, 마지막으로
동작한 설정일 수도 있습니다. 고르기 전에 문구를 읽습니다.

## 8. 한계

- 이 꾸러미는 미리보기이고, 꾸러미와 명령의 이름이 바뀔 수 있습니다.
- 실물 로봇에서는 아직 시험하지 않았습니다.
- 인증서는 손으로 갱신합니다.
- Docker 배치와 이 꾸러미를 한 로봇에 함께 두지 않습니다. 둘 다 게이트와 브리지를 시작합니다.
- 관측 모드는 평가에 씁니다. 관측 중인 로봇은 명령을 막지 않고, PAIL의 정지가 바퀴에 닿지 않습니다.
- 같은 설정을 두 로봇에 넣으면 로봇 쪽에서는 알 수 없습니다. Issuer 쪽에서만 드러납니다.
- 이 안내서는 2절에 적은 ROS 2 apt 저장소와 시각 동기화를 전제로 합니다.
