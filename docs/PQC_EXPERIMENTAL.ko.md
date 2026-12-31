# 이중 서명: Ed25519와 ML-DSA-65 (실험 기능)

> English: [`PQC_EXPERIMENTAL.md`](PQC_EXPERIMENTAL.md). 두 문서가 다르면 영문이 기준입니다.

PAIL의 허가(permit)는 서명된 메시지입니다. 모든 판이 Ed25519로 서명합니다. 이번 판은 여기에 ML-DSA-65(양자내성 서명 방식)로
한 번 더 서명할 수 있고, Ubuntu 26.04에서 빌드한 게이트가 두 서명을 모두 확인합니다. 하나라도 틀리면 거부합니다.

이것은 실험 기능입니다. 이슈어에서 게이트까지 이 방식이 개발 프로필에서 동작하는 것을 보여 줍니다. 운영에 쓸 준비는 되어 있지
않습니다. 무엇이 빠져 있는지는 아래 "한계"에 적었습니다. 형식은 다음 판에서 바뀔 수 있습니다.

## 이번 판에서 각 부분이 하는 일

| 부분 | 하는 일 |
|---|---|
| Ubuntu 26.04와 ROS 2 Lyrical로 빌드한 게이트 | 신뢰 번들에 이중 서명 키가 있으면 신뢰 번들과 허가의 두 서명을 모두 확인하고, 하나라도 틀리면 거부합니다. 개발 프로필에서는 다른 게이트처럼 Ed25519 키만 있는 신뢰 번들도 받습니다. 운영 프로필에서는 이중 서명 신뢰 번들과 ML-DSA-65 루트 키가 있어야 기동합니다. |
| Ubuntu 22.04(ROS 2 Humble)나 Ubuntu 24.04(ROS 2 Jazzy)로 빌드한 게이트 | 지금처럼 Ed25519만 확인합니다. 이중 서명 키가 든 신뢰 번들은 거부합니다. |
| 평가용 이슈어 | 개발 프로필에서, 로봇 등록부에 `signature_profile: dual`이 적힌 로봇의 허가에 두 번 서명합니다. 서명 키는 로컬 파일에 있습니다. 운영 프로필은 로컬 키로 만든 이중 서명을 거부합니다. |
| 로봇 에이전트 | 허가와 신뢰 번들을 그대로 전달합니다. 이중 서명 허가는 약 4 KB입니다(측정값 4,201바이트. 같은 계획의 허가를 Ed25519로만 서명하면 577바이트). 신뢰 번들은 1 MiB까지 됩니다. |
| 게이트와 로봇 에이전트 사이 연결(로봇 안) | Ubuntu 26.04의 gRPC는 P-256 키 교환을 씁니다. 양자내성이 아닙니다. |
| 로봇 에이전트와 이슈어 사이 연결 | 양자내성 혼합 키 교환 X25519MLKEM768을 먼저 씁니다. 운영 프로필의 로봇 에이전트는 이 연결에서 다른 키 교환을 받지 않습니다. |

## 어디서 돌아가는가

- Ubuntu 26.04용 게이트는 Linux ARM64 배포본의 선택 이미지 파일입니다:
  `PAIL-Core-Gate-Lyrical-<release>-linux-arm64-image.tar`. 적재 방법은 꾸러미의 README에 있습니다.
- 같은 패키지를 Ubuntu 26.04에서 소스로 빌드할 수 있습니다: [BUILD_FROM_SOURCE.ko.md](BUILD_FROM_SOURCE.ko.md).
- 예제 [examples/pqc](../examples/pqc/README.ko.md)는 컴퓨터 한 대에서 개발 프로필로 전체 경로를 돌립니다. 로봇은
  움직이지 않습니다.

이번 판은 ROS 2 Lyrical을 시뮬레이터나 실물 로봇에서 돌리지 않았습니다. Linux amd64용 ROS 2 Lyrical 이미지와
ROS 2 Lyrical용 Debian 꾸러미는 없습니다. 꾸러미의 TurtleBot3 평가와 Isaac Sim 평가는 Humble 게이트와 Jazzy 게이트를 쓰고,
이 게이트들은 Ed25519를 확인합니다.

## Ubuntu가 여럿인 함대

`pail-keyring-sign sign --both`는 공개 키 목록 하나를 두 형식으로 씁니다. 하나는 Ed25519로 서명한 형식이고, 다른 하나는
ML-DSA-65 루트 서명도 함께 든 형식입니다. 첫째 형식은 Ubuntu 22.04와 24.04의 게이트에 주고, 둘째 형식은 Ubuntu 26.04의
게이트에 줍니다.

게이트가 둘째 형식을 가진 로봇은 `version: 2` 로봇 등록부에 `signature_profile: dual`이 있어야 합니다. 그 게이트는 Ed25519로만
서명한 허가를 거부합니다(`ERR_TAMPERED`). 다른 로봇에는 `signature_profile: dual`을 주지 않습니다. 이슈어 하나가 두 종류의
로봇을 함께 맡습니다.

개발 프로필에서 Ubuntu 22.04의 게이트에 둘째 형식을 주면 게이트가 거부하고(`ERR_BUNDLE_SCHEMA`), 받은 계획을
막습니다(`ERR_TRUST_UNAVAILABLE`). 운영 프로필의 게이트는 거부한 신뢰 번들로는 기동하지 않습니다.

## Ubuntu 26.04에서 Ed25519만 확인하는 게이트

Ubuntu 26.04의 게이트 이미지는 이중 서명을 켜고 빌드합니다. 그래서 운영 프로필에서는 이중 서명 신뢰 번들 없이 기동하지
않습니다(`PAIL PREFLIGHT FAIL: S21`). Ubuntu 26.04 게이트를 운영 프로필에서 Ed25519 서명으로 쓰려면 이중 서명을 끄고
직접 빌드합니다. 이 저장소의 맨 위 폴더에서 실행합니다.

```bash
docker buildx build --load -f docker/Dockerfile.gate \
  --build-arg PAIL_ROS_BASE=<BASE_IMAGES의 lyrical 값> \
  --build-arg PAIL_ROS_RUNTIME_BASE=<RUNTIME_BASE_IMAGES의 lyrical 값> \
  --build-arg PAIL_GATE_DUAL=OFF -t <태그> .
```

두 바탕 이미지 값은 `examples/common/ros_distro.py`에 고정되어 있습니다. `PAIL_GATE_DUAL`은 `auto`(기본값: ROS 2
Lyrical이면 켜고 나머지는 끔), `ON`, `OFF` 중 하나입니다. 다른 값이면 빌드가 멈춥니다. `PAIL_GATE_DUAL=OFF`로 빌드한
게이트는 이렇게 동작합니다.

- Ubuntu 22.04와 24.04의 게이트처럼 Ed25519 서명만 확인합니다.
- 버전 하한을 먼저 쓰면(`pail-keyring-sign init-floor`, `docs/TRUST_OPERATIONS.ko.md` 참고) 운영 프로필에서 Ed25519
  신뢰 번들로 기동합니다. 하한이 없으면 운영 프로필의 다른 게이트와 마찬가지로 기동하지 않습니다
  (`PAIL PREFLIGHT FAIL: S20 ERR_BUNDLE_STATE:missing`).
- 이중 서명 신뢰 번들은 거부하고 그 번들로는 기동하지 않습니다(`PAIL PREFLIGHT FAIL: S20 ERR_BUNDLE_SCHEMA`).

이 빌드는 이미지로 배포하지 않습니다. ARM64 호스트의 컨테이너에서 운영 프로필과 Ed25519 신뢰 번들로 기동해 계획을
허가하는 것까지 확인했습니다. 로봇 실물에서는 돌려 보지 않았습니다.

## 한계

- **운영.** 이번 판은 운영 프로필에서 이중 서명 허가를 만들 수 없습니다. 이슈어가 로컬 키로 만든 이중 서명을 거부하고,
  운영용 키 보관(HSM, KMS)이 없고, 이중 서명 키를 교체하는 절차도 없습니다. Ubuntu 26.04의 게이트 이미지는 운영
  프로필에서 이중 서명 신뢰 번들 없이는 기동하지 않습니다. 그래서 이번 판의 Ubuntu 26.04 게이트는 개발 프로필용입니다.
  기능을 해 보거나 연동 작업을 할 때 씁니다. Ubuntu 26.04를 운영 프로필로 쓰려면 위의 Ed25519 전용 게이트를
  빌드합니다.
- **갱신 도구.** 신뢰 번들을 갱신하는 Python 도구(`examples/common/trust_admin.py`, `trust_observation.py`,
  `trust_transaction.py`)는 32,768바이트까지의 번들만 받습니다. 이중 서명 키 8개가 든 번들은 그보다 큽니다.
  이번 판에서 이 도구들은 이중 서명 번들의 갱신 경로가 아닙니다.
- **로봇 안.** 게이트와 로봇 에이전트 사이 연결은 양자내성이 아닙니다.
- **형식.** 허가의 이중 서명 봉투와 이중 서명 키가 든 신뢰 번들의 형식은 확정되지 않았습니다.
- **예제.** 예제는 신뢰 번들의 두 루트 서명 가운데 하나를 바꾸면 번들이 거부되는 것을 보입니다. 허가 서명을 바꾼 경우의
  거부는 보이지 않습니다. 그 거부는 게이트의 시험이 확인합니다.
