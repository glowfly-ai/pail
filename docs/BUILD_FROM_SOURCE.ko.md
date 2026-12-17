# 로봇 쪽 패키지를 소스에서 빌드하기 (ROS 2)

PAIL을 실행하는 첫 번째 방법은 릴리스가 내는 컨테이너 이미지이고, README도 거기서 시작합니다. 이 문서는 로봇 쪽 패키지를
자기 colcon 작업 공간에서 빌드하려는 ROS 2 개발자를 위한 안내입니다. 정본은 영문 `BUILD_FROM_SOURCE.md`입니다.

빌드하기 전에 다음 두 가지를 읽어 주십시오.

- **이렇게 빌드한 바이너리는 PAIL 릴리스의 서명·검증 범위 밖입니다.** 릴리스는 자기 이미지를 서명하고 시험합니다.
  여기서 빌드한 것은 받는 분이 만든 바이너리이므로, 믿고 쓰기 전에 직접 확인하십시오(예: 아래 "결과 확인"의 설명대로 패키지의 시험을 빌드해 실행).
- **키와 정책이 없으면 게이트는 기동을 거부합니다.** 패키지를 빌드해도 이 점은 달라지지 않습니다. 기본 키는 없습니다.
  키 없이 뜨는 경우는 아래에 적은 개발용 기동 하나뿐이고, 그때 게이트는 모든 동작을 막습니다.

## 빌드되는 것

패키지는 여섯 개이고 아래 순서로 의존합니다. colcon이 패키지 선언(`package.xml`)에서 순서를 찾습니다.

| 패키지 | 이 저장소의 폴더 | 무엇인가 |
|---|---|---|
| `pail_proto` | `sdk/proto` | 인터페이스 정의(`.proto` 파일). 아래 패키지들이 쓰도록 설치됩니다. |
| `pail_gate` | `libpail_gate` | 판정 라이브러리: C 인터페이스의 공유 라이브러리와 C++용 정적 라이브러리 |
| `pail_msgs` | `robot/pail_msgs` | ROS 2 메시지 형식 |
| `pail_deploy_guard` | `robot/pail_deploy_guard` | 배치의 기동 검사 |
| `pail_pep_gate` | `robot/pail_pep_gate` | 게이트 노드(`pep_gate_node`) |
| `pail_motion_bridge` | `robot/pail_motion_bridge` | 모션 브리지 노드(`motion_bridge_node`) |

게이트 노드는 gRPC 클라이언트와 함께 빌드됩니다(옵션 `PAIL_ENABLE_GRPC`의 기본값이 ON입니다).

## 준비물

- Ubuntu 22.04와 ROS 2 Humble, Ubuntu 24.04와 ROS 2 Jazzy, 또는 Ubuntu 26.04와 ROS 2 Lyrical. `ros-base` 구성이면 충분합니다.
- `colcon`과 `rosdep`(컨테이너 이미지 `ros:humble-ros-base`, `ros:jazzy-ros-base`, `ros:lyrical-ros-base`에 둘 다 들어 있고, 그 이미지에서는
  `rosdep`이 이미 초기화되어 있습니다. 한 번도 초기화하지 않은 컴퓨터에서는 아래 명령을 실행하기 전에
  `sudo rosdep init`을 한 번 실행하십시오).
- colcon 작업 공간의 `src` 폴더 안에 둔 이 저장소. 예: `~/pail_ws/src/pail-core`.

그 밖의 의존성은 모두 배포판의 패키지이고, `rosdep`이 패키지 선언을 읽어 설치합니다: protobuf, gRPC, libsodium,
yaml-cpp, 그리고 노드가 쓰는 ROS 2 패키지들입니다.

## 빌드

작업 공간의 최상위(`src`가 들어 있는 폴더)에서 실행합니다. 명령은 위 컨테이너 이미지처럼 root 셸을 기준으로 적었습니다.
워크스테이션에서는 `apt-get` 앞에 `sudo`를 붙이십시오. `ROS_DISTRO`는 이 컴퓨터의 ROS 2 배포판 이름입니다(`humble`, `jazzy`, `lyrical`).
위 컨테이너 이미지에는 이 값이 이미 들어 있습니다. 값이 없는 컴퓨터에서는 먼저 `export ROS_DISTRO=humble`(또는 `jazzy`, `lyrical`)을 실행하십시오.

```bash
source "/opt/ros/${ROS_DISTRO:?set ROS_DISTRO to humble, jazzy or lyrical}/setup.bash"
apt-get update
rosdep update
rosdep install --from-paths src --ignore-src -y
colcon build
```

빌드는 gRPC 클라이언트 코드를 컴파일하므로 몇 분이 걸립니다. 메모리가 적은 장비에서는 병렬 컴파일 수를 줄이십시오
(예: `MAKEFLAGS=-j2 colcon build --executor sequential`).

Ubuntu 26.04(ROS 2 Lyrical)에서는 판정 라이브러리가 이중 서명 검증(Ed25519와 ML-DSA-65)을 포함해 빌드됩니다. 이 검증은 실험 기능입니다.
그 Ubuntu의 OpenSSL 3.5 개발 파일(`libssl-dev`)이 필요합니다. 패키지 선언이 Lyrical에서 이 패키지를 요구하므로 `rosdep`이 이 패키지를 요청합니다. `ros:lyrical-ros-base` 이미지에는 이미 들어 있습니다.
Ubuntu 22.04와 24.04에서는 라이브러리가 Ed25519 서명만 검증합니다.
빌드는 구성할 때의 `ROS_DISTRO` 값을 보고 정합니다. 그래서 위 명령처럼 ROS 2 설정 파일을 읽어 들인 셸에서 빌드하십시오.
이중 서명 검증을 넣어 빌드한 게이트는 운영 프로필에서 이중 서명 신뢰 번들과 ML-DSA-65 루트 키가 있어야 기동합니다.
이번 판에서 이 게이트는 개발 프로필용입니다([PQC_EXPERIMENTAL.ko.md](PQC_EXPERIMENTAL.ko.md)).

## 결과 확인

```bash
source install/setup.bash
ros2 pkg executables pail_pep_gate
ros2 pkg executables pail_motion_bridge
```

두 명령은 `pail_pep_gate pep_gate_node`와 `pail_motion_bridge motion_bridge_node`를 출력합니다.

패키지의 시험을 돌리려면 `colcon build --cmake-args -DBUILD_TESTING=ON`으로 빌드한 뒤 `colcon test`를 실행합니다.
판정 라이브러리는 요청할 때만 시험을 빌드하고, ROS 2 패키지들은 기본으로 빌드합니다.

## 게이트를 한 번 띄워 보기 (개발 프로필)

이 기동은 빌드한 노드가 실행된다는 것을 보여 줍니다. 쓸 수 있는 배치는 아닙니다. 토큰이 발급되지 않으므로 게이트는 모든
동작을 막습니다.

아무 설정 없이 띄우면 게이트는 기동을 거부합니다. 기본 프로필이 `production`이고, 그 프로필이 요구하는 ROS 2 보안 설정이
없기 때문입니다. 아래 명령을 작업 공간 최상위에서, `install/setup.bash`를 읽어 들인 셸에서 실행하고 Ctrl-C로 멈춥니다.
저장소가 `src/pail-core`에 있다고 가정합니다.

~~~bash
PAIL_PROFILE=dev PAIL_GRPC_TLS=off PAIL_GRPC_INSECURE_ACK=i-accept-plaintext \
  ros2 run pail_pep_gate pep_gate_node --ros-args -p policy_file:=src/pail-core/config/policy.yaml
~~~

- `PAIL_PROFILE=dev`는 개발 프로필입니다. ROS 2 보안 설정이 없다는 것을 경고(`INSECURE ... NOT FOR PRODUCTION`)로 알리고
  기동을 멈추지 않습니다. 로봇에서는 이 프로필을 쓰지 마십시오.
- `PAIL_GRPC_TLS=off`와 `PAIL_GRPC_INSECURE_ACK=i-accept-plaintext`를 함께 주면 gRPC 제어 채널이 평문임을 선언합니다.
  전송 방식을 선언하지 않으면 개발 프로필에서도 게이트는 기동을 거부합니다.
- `policy_file`은 이 저장소의 참조 정책을 가리킵니다. 정책 파일이 없으면 게이트는 기동을 거부합니다.

이 기동에도 정책 파일과 전송 방식 선언은 필요합니다. 없는 것은 키뿐입니다.

노드는 `token_provider_mode=notoken: no token is ever issued, so every motion is blocked (ERR_NO_TOKEN)`을 알린 뒤
멈출 때까지 `PAIL_GATE_IO` 줄을 1초에 하나씩 씁니다. 이 상태에서 잰 결과: `/cmd_vel`로 들어온 주행 명령마다 게이트는
`/pail/gate_state`에 상태 `BLOCK`과 사유 `ERR_NO_TOKEN`을 내고, `/safe_cmd_vel`에는 아무것도 내지 않습니다.

## 이 문서가 다루지 않는 것

- 동작을 허가하는 게이트. 키(발급자의 공개키를 담은 서명된 신뢰 묶음)와 정책, 토큰 서비스가 필요합니다. 설정 참조
  문서(`CONFIG.md`)에 설정 항목이 있고, 이 저장소의 TurtleBot3 예제가 완전한 한 벌을 보여 줍니다.
- Debian 패키지. 로봇 쪽 구성 요소는 오프라인 저장소 묶음에 든 Debian 패키지로도 릴리스됩니다. 설치는
  [INSTALL_APT.ko.md](INSTALL_APT.ko.md)를 따릅니다.
