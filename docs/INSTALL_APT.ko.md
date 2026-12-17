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
  - 로봇의 아키텍처에 맞는 이 판의 묶음 `PAIL-apt-<판>-linux-<아키텍처>.tar`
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
PAIL_BUNDLE="$(ls "$PWD"/PAIL-apt-*-linux-"$(dpkg --print-architecture)".tar)"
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
for name, f in sorted(m["files"].items()):
    print(f["sha256"] + "  " + name)
' "$T/PAIL-apt-manifest.json" > "$T.sha256"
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

## 5. 갱신, 올리기, 제거

- **키링 묶음.** 에이전트는 기본으로 300초마다 Issuer에서 더 새 묶음을 받고, 게이트는 다시 시작하지 않고 그 묶음을
  씁니다. 에이전트가 묶음을 받지 않게 했으면 `pail-setup bundle`로 묶음을 놓습니다.
- **인증서.** 인증서는 손으로 갱신합니다. 운영자가 새 설정 폴더를 만들고, 그 폴더로 `pail-setup install`을 다시
  실행합니다.
- **올리기.** 새 묶음과 릴리스 키를 복사하고, 3절의 확인 블록을 다시 실행한 뒤 호스트 꾸러미 둘을 설치합니다.
  같은 판의 ROS 꾸러미가 함께 올라가고 서비스가 다시 시작합니다.
- **제거.** `pail-setup remove --yes`는 서비스를 순서대로(게이트, 브리지, 에이전트) 멈추고, `pail.target`을 끄고,
  `/etc/pail`과 `/var/lib/pail`을 지웁니다. 호스트 꾸러미 둘을 완전 제거(purge)해도 `/etc/pail`, `/var/lib/pail`,
  남은 `/etc/pail.staging`이 지워집니다.

```text
sudo pail-setup bundle keyring_bundle.json
sudo apt-get update && sudo apt-get install pail-robot pail-robot-agent
sudo pail-setup remove --yes
sudo apt-get purge pail-robot pail-robot-agent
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
- 같은 설정을 두 로봇에 넣으면 로봇 쪽에서는 알 수 없습니다. Issuer 쪽에서만 드러납니다.
- 이 안내서는 2절에 적은 ROS 2 apt 저장소와 시각 동기화를 전제로 합니다.
