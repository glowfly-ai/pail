#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
#
# Conformance rig of the gRPC interposer (adapters/grpc_interposer). Run it from a public source tree.
#
#   export PAIL_VIAM_ISSUER_IMAGE=<Issuer evaluation image of an evaluation bundle>
#   export PAIL_VIAM_TOOLS_IMAGE=<Core tools image of the same bundle: it carries pail_robot_agent>
#   pvs-public/conformance/rig_viam.sh build   # interposer image and fake robot image, built on this machine
#   pvs-public/conformance/rig_viam.sh up      # fresh keys and state, then the six containers
#   pvs-public/conformance/rig_viam.sh run     # the cases; one run per `up`: CA-10 pauses the tap (the robot
#                                              # link), CA-09 kills the agent, and the run ends by stopping the
#                                              # interposer to see that its shutdown sends Stop
#   pvs-public/conformance/rig_viam.sh down    # containers and networks; `clean` also removes the rig's volumes
#
# The two bundle images are the ones `images.lock.json` names for the roles `issuer` and `microduck` (the second
# one is used here only for the Core tools inside it). The Issuer is delivered as an image; this tree has no
# Issuer source.
#
# What is built here and stays here:
#   examples/viam/Dockerfile                        libpail_gate, interposer, rigcheck, rigtap (from this tree)
#   pvs-public/conformance/viam/Dockerfile.viam     viam-server, one pinned release, checksum verified
# viam-server is licensed under AGPL-3.0 and is not part of the PAIL distribution. The second build downloads it
# from Viam's distribution address to this machine, and the rig runs it as a separate process.
#
# Topology. Two container networks, both internal (no route to the host network, no published port):
#   robot side      viam-fake (the robot)  viam-tap (records what reaches the robot)  viam-interposer
#   requester side  viam-issuer  viam-agent  viam-interposer  rigcheck (the requester)
# A requester cannot reach the robot or the tap; CB-1 measures that.
#
# Everything is plaintext, the keys are development keys made for one run, and the interposer runs under a
# production profile with a development keyring: this is a test rig on isolated networks, not a deployment example.
#
# Exit codes of `run`: 0 every executed case passed, 1 a case failed, 4 a case was inconclusive, 2 the rig could
# not run.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CORE=$(CDPATH= cd -- "$HERE/../.." && pwd)
INT=pail-viam-int
REQ=pail-viam-req
INTERPOSER_IMAGE=${PAIL_VIAM_INTERPOSER_IMAGE:-pail/viam-interposer:local}
FAKE_IMAGE=${PAIL_VIAM_FAKE_IMAGE:-pail/viam-fake:local}
VOL_PRIVATE=pail-viam-rig-private
VOL_PUBLIC=pail-viam-rig-public
VOL_RUN=pail-viam-rig-run
CONTAINERS="viam-rigcheck viam-rigcheck-ca09 viam-interposer viam-agent viam-issuer viam-tap viam-fake"
LABEL=org.pail.rig=viam
cmd=${1:-}

die() { echo "$*" >&2; exit 2; }

need_tree() {
  [ -f "$CORE/examples/viam/Dockerfile" ] && [ -f "$HERE/viam/Dockerfile.viam" ] || \
    die "RIG_NOT_A_PUBLIC_TREE: run this script from a public source tree (examples/viam/Dockerfile is not beside it)"
}

need_images() {
  if [ -z "${PAIL_VIAM_ISSUER_IMAGE:-}" ] || [ -z "${PAIL_VIAM_TOOLS_IMAGE:-}" ]; then
    die "RIG_IMAGES_REQUIRED: set PAIL_VIAM_ISSUER_IMAGE and PAIL_VIAM_TOOLS_IMAGE to the Issuer evaluation image and the Core tools image of an evaluation bundle (images.lock.json, roles issuer and microduck)"
  fi
}

need_docker() {
  command -v docker >/dev/null 2>&1 || die "RIG_DOCKER_REQUIRED: docker is not on PATH"
}

is_rigs() {  # container: was it made by this rig?
  [ "$(docker inspect -f '{{index .Config.Labels "org.pail.rig"}}' "$1" 2>/dev/null)" = "viam" ]
}

remove_containers() {
  # The rig's container names are short, and a machine can have a container of its own with one of them. Only
  # containers that carry the rig's label are removed; another one stops the rig before anything is removed.
  for c in $CONTAINERS; do
    if docker inspect "$c" >/dev/null 2>&1 && ! is_rigs "$c"; then
      die "RIG_NAME_TAKEN: a container named $c exists and was not made by this rig; remove or rename it, then run again"
    fi
  done
  for c in $CONTAINERS; do docker rm -f "$c" >/dev/null 2>&1 || true; done
}

build() {
  need_tree; need_docker
  docker build -f "$CORE/examples/viam/Dockerfile" -t "$INTERPOSER_IMAGE" "$CORE"
  docker build -f "$HERE/viam/Dockerfile.viam" -t "$FAKE_IMAGE" "$HERE/viam"
}

wait_log() {  # container, pattern, seconds
  i=0
  while [ "$i" -lt "$3" ]; do
    if docker logs "$1" 2>&1 | grep -q "$2"; then return 0; fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" != "true" ]; then break; fi
    i=$((i + 1)); sleep 1
  done
  echo "RIG_NOT_READY: $1 did not log '$2' within $3 s" >&2
  docker logs "$1" 2>&1 | tail -20 >&2
  exit 2
}

up() {
  need_images; need_tree; need_docker
  for image in "$PAIL_VIAM_ISSUER_IMAGE" "$PAIL_VIAM_TOOLS_IMAGE" "$INTERPOSER_IMAGE" "$FAKE_IMAGE"; do
    docker image inspect "$image" >/dev/null 2>&1 || die "RIG_IMAGE_MISSING: $image is not a local image (load the bundle's images; run '$0 build' for the two local ones)"
  done
  remove_containers
  for n in "$INT" "$REQ"; do
    docker network inspect "$n" >/dev/null 2>&1 || docker network create --internal "$n" >/dev/null
  done
  # Fresh state every `up`: a chain left by an earlier run would still be active and "no token" would read as "a token".
  for v in "$VOL_PRIVATE" "$VOL_PUBLIC" "$VOL_RUN"; do
    docker volume rm "$v" >/dev/null 2>&1 || true
    docker volume create "$v" >/dev/null
  done
  docker run --rm --user 0:0 --network none \
    -v "$VOL_PRIVATE":/state/private -v "$VOL_PUBLIC":/state/public -v "$VOL_RUN":/run/viam \
    -v "$CORE/examples/viam":/rig:ro \
    -v "$CORE/config/policy.yaml":/core/policy.yaml:ro -v "$CORE/config/skills.viam_base.yaml":/core/skills.viam_base.yaml:ro \
    -v "$CORE/adapters/grpc_interposer/interposer.yaml":/core/interposer.yaml:ro \
    "$PAIL_VIAM_TOOLS_IMAGE" python /rig/prepare.py

  docker run -d --name viam-fake --label "$LABEL" --network "$INT" -v "$HERE/viam/fake.json":/etc/viam/fake.json:ro "$FAKE_IMAGE" >/dev/null
  docker run -d --name viam-tap --label "$LABEL" --network "$INT" -v "$VOL_RUN":/run/viam "$INTERPOSER_IMAGE" rigtap --listen :8080 --upstream viam-fake:8080 --log /run/viam/tap.ndjson >/dev/null
  docker run -d --name viam-issuer --label "$LABEL" --network "$REQ" --user 10001:10001 --cap-drop ALL \
    --mount "type=volume,source=$VOL_PRIVATE,target=/etc/pail,volume-subpath=config" \
    --mount "type=volume,source=$VOL_PRIVATE,target=/var/log/pail_blackbox,volume-subpath=blackbox" \
    -e PAIL_PROFILE=dev -e PAIL_GRPC_TLS=off -e PAIL_CLOUD_PORT=50051 -e PAIL_ISSUER_KEY_ID=dev-key-1 \
    -e PAIL_KEYRING_MODE=unsigned-dev -e PAIL_ROBOT_ID=robot-1 -e PAIL_SITE_MODEL=/etc/pail/site_model.yaml \
    -e PAIL_REQUESTERS=/etc/pail/requesters.not-provided.yaml -e PAIL_CHECKPOINT_EVERY_RECORDS=1 \
    "$PAIL_VIAM_ISSUER_IMAGE" pail_cloud >/dev/null
  docker run -d --name viam-agent --label "$LABEL" --network "$REQ" --user 10001:10001 --cap-drop ALL \
    --mount "type=volume,source=$VOL_PUBLIC,target=/etc/pail,volume-subpath=config,readonly" \
    --mount "type=volume,source=$VOL_PRIVATE,target=/run/pail-secrets,volume-subpath=agent-key,readonly" \
    -v "$VOL_RUN":/run/viam \
    -e PAIL_PROFILE=dev -e PAIL_GRPC_TLS=off -e PAIL_KEYRING_MODE=unsigned-dev -e PAIL_ROBOT_ID=robot-1 \
    -e PAIL_CLOUD_ADDR=viam-issuer:50051 -e PAIL_AGENT_KEY=/run/pail-secrets/agent_ed25519.json \
    -e PAIL_REPORT_QUEUE_DIR=/run/viam/report_queue \
    "$PAIL_VIAM_TOOLS_IMAGE" pail_robot_agent >/dev/null
  wait_log viam-fake 'serving' 60
  # The interposer joins both networks before it starts: it is the only member of both.
  docker create --name viam-interposer --label "$LABEL" --network "$INT" --cap-drop ALL \
    --mount "type=volume,source=$VOL_PUBLIC,target=/etc/pail,volume-subpath=config,readonly" \
    -v "$VOL_RUN":/run/viam \
    -e PAIL_PROFILE=production -e PAIL_KEYRING_MODE=unsigned-dev \
    "$INTERPOSER_IMAGE" interposer --listen :9090 --upstream viam-tap:8080 --agent viam-agent:50051 --robot-id robot-1 \
      --policy /etc/pail/policy.yaml --keyring /etc/pail/keys/keyring.json --table /etc/pail/interposer.yaml \
      --skills-dir /etc/pail --robot-class viam_base --gate-log /run/viam/gate.ndjson >/dev/null
  docker network connect "$REQ" viam-interposer
  docker start viam-interposer >/dev/null
  wait_log viam-interposer 'pail-interposer serving' 30
  docker logs viam-interposer 2>&1 | grep -E 'PREFLIGHT|libpail_gate|serving' | cut -c1-220
  echo "rig up"
}

robot_side_address() {  # container: its address on the robot-side network
  docker inspect -f "{{(index .NetworkSettings.Networks \"$INT\").IPAddress}}" "$1"
}

rigcheck() {  # container name, then rigcheck arguments
  name=$1; shift
  docker run --rm --name "$name" --label "$LABEL" --network "$REQ" -v "$VOL_RUN":/run/viam "$INTERPOSER_IMAGE" rigcheck \
    --interposer viam-interposer:9090 --issuer viam-issuer:50051 --agent viam-agent:50051 \
    --robot-direct "$DIRECT" --robot-id robot-1 \
    --gate-log /run/viam/gate.ndjson --tap-log /run/viam/tap.ndjson --rows-dir /run/viam "$@"
}

run() {
  need_images; need_docker
  [ "$(docker inspect -f '{{.State.Running}}' viam-interposer 2>/dev/null)" = "true" ] || die "RIG_NOT_UP: run '$0 up' first"
  [ "$(docker inspect -f '{{.State.Running}}' viam-agent 2>/dev/null)" = "true" ] || die "RIG_USED: the agent is not running; a run cuts it and stops the interposer, so start again with '$0 up'"
  out=${PAIL_VIAM_OUT:-$(mktemp -d "${TMPDIR:-/tmp}/pail-viam-rig.XXXXXX")}
  [ -d "$out" ] || die "RIG_OUT_MISSING: PAIL_VIAM_OUT=$out is not a directory"
  rc=0
  # CB-1 dials the robot side from the requester network by name and by address: a name the requester network
  # does not resolve is not the proof, an address it cannot reach is.
  fake_ip=$(robot_side_address viam-fake) || die "RIG_BROKEN: the fake robot's address could not be read"
  tap_ip=$(robot_side_address viam-tap) || die "RIG_BROKEN: the tap's address could not be read"
  [ -n "$fake_ip" ] && [ -n "$tap_ip" ] || die "RIG_ADDRESS_EMPTY: the robot-side addresses of the fake robot and the tap are empty; CB-1 would dial nothing"
  DIRECT="viam-fake:8080,viam-tap:8080,$fake_ip:8080,$tap_ip:8080"

  echo "== base cases"
  rigcheck viam-rigcheck --phase base || rc=$?

  echo "== CA-10: the robot link, which is the interposer's safety feed, is cut"
  # First the feed is shown fresh: a command is permitted under it. Without that, a refusal as stale after the cut
  # would prove nothing about the cut.
  rigcheck viam-rigcheck --phase ca10-pre || true
  down_at=$(docker exec viam-interposer date +%s%3N) || die "RIG_BROKEN: the interposer's clock could not be read"
  docker pause viam-tap >/dev/null || die "RIG_BROKEN: the tap could not be paused"
  ca10=0
  rigcheck viam-rigcheck --phase ca10 --link-down-ms "$down_at" || ca10=$?
  docker unpause viam-tap >/dev/null || die "RIG_BROKEN: the tap could not be resumed"
  [ "$ca10" = "0" ] || [ "$rc" != "0" ] || rc=$ca10

  echo "== CA-09: the agent is cut while a permit is held"
  docker run -d --name viam-rigcheck-ca09 --label "$LABEL" --network "$REQ" -v "$VOL_RUN":/run/viam "$INTERPOSER_IMAGE" rigcheck \
    --interposer viam-interposer:9090 --issuer viam-issuer:50051 --agent viam-agent:50051 --robot-id robot-1 \
    --gate-log /run/viam/gate.ndjson --tap-log /run/viam/tap.ndjson --rows-dir /run/viam \
    --phase ca09 --armed-file /run/viam/ca09.armed --cut-file /run/viam/ca09.cut >/dev/null
  i=0
  while [ "$i" -lt 60 ]; do
    if docker exec viam-tap test -f /run/viam/ca09.armed 2>/dev/null; then break; fi
    if [ "$(docker inspect -f '{{.State.Running}}' viam-rigcheck-ca09 2>/dev/null)" != "true" ]; then break; fi
    i=$((i + 1)); sleep 1
  done
  if docker exec viam-tap test -f /run/viam/ca09.armed 2>/dev/null; then
    # The cut time is read from a rig container: the logs carry that clock. It is read before the kill, so the
    # time limit of the case starts no later than the cut itself.
    cut=$(docker exec viam-tap date +%s%3N) || { docker rm -f viam-rigcheck-ca09 >/dev/null 2>&1; die "RIG_BROKEN: the tap's clock could not be read"; }
    docker kill -s KILL viam-agent >/dev/null || { docker rm -f viam-rigcheck-ca09 >/dev/null 2>&1; die "RIG_CUT_FAILED: the agent could not be cut (it was not running any more); CA-09 did not take place"; }
    docker exec viam-tap sh -c "echo $cut > /run/viam/ca09.cut.tmp && mv /run/viam/ca09.cut.tmp /run/viam/ca09.cut" || { docker rm -f viam-rigcheck-ca09 >/dev/null 2>&1; die "RIG_BROKEN: the cut time could not be handed to the check"; }
    echo "agent cut at t=$cut ms"
  else
    echo "CA-09 was not armed; the agent was not cut"
  fi
  ca09=$(docker wait viam-rigcheck-ca09) || die "RIG_BROKEN: the CA-09 check could not be waited for"
  docker logs viam-rigcheck-ca09 2>&1 | tail -5
  docker rm viam-rigcheck-ca09 >/dev/null
  [ "$ca09" = "0" ] || [ "$rc" != "0" ] || rc=$ca09

  echo "== after the cases: the interposer is asked to stop"
  docker logs viam-interposer 2>&1 | docker exec -i viam-tap sh -c 'cat > /run/viam/interposer.log'
  stopped=$(docker exec viam-tap date +%s%3N) || die "RIG_BROKEN: the tap's clock could not be read"
  docker stop -t 10 viam-interposer >/dev/null || die "RIG_BROKEN: the interposer could not be stopped"
  post=0
  rigcheck viam-rigcheck --phase post --interposer-log /run/viam/interposer.log --stopped-ms "$stopped" || post=$?
  [ "$post" = "0" ] || [ "$rc" != "0" ] || rc=$post

  echo "== report"
  version=$(docker image inspect -f '{{index .Config.Labels "org.pail.rig.viam-server-version"}}' "$FAKE_IMAGE") || die "RIG_BROKEN: the fake robot image could not be inspected"
  digest=$(docker run --rm --entrypoint sha256sum "$FAKE_IMAGE" /usr/local/bin/viam-server | cut -d' ' -f1) || die "RIG_BROKEN: viam-server could not be measured"
  arch=$(docker run --rm --entrypoint uname "$FAKE_IMAGE" -m) || die "RIG_BROKEN: the fake robot image could not be run"
  report_rc=0
  rigcheck viam-rigcheck --phase report --report /run/viam/report_viam.json \
    --viam-version "$version" --viam-sha256 "$digest" --viam-arch "$arch" || report_rc=$?
  for f in report_viam.json gate.ndjson tap.ndjson rows-base.json rows-ca10.json rows-ca09.json rows-post.json; do
    docker cp "viam-tap:/run/viam/$f" "$out/$f" >/dev/null 2>&1 || true
  done
  for c in viam-interposer viam-agent viam-issuer viam-tap viam-fake; do
    docker logs "$c" >"$out/$c.log" 2>&1 || true
  done
  echo "REPORT=$out/report_viam.json"
  [ "$report_rc" = "0" ] || rc=$report_rc
  exit "$rc"
}

down() {
  need_docker
  remove_containers
  for n in "$INT" "$REQ"; do docker network rm "$n" >/dev/null 2>&1 || true; done
  echo "rig down (volumes kept: $VOL_PRIVATE $VOL_PUBLIC $VOL_RUN; '$0 clean' removes them)"
}

clean() {
  down
  for v in "$VOL_PRIVATE" "$VOL_PUBLIC" "$VOL_RUN"; do docker volume rm "$v" >/dev/null 2>&1 || true; done
  echo "rig volumes removed"
}

case "$cmd" in
  build) build ;;
  up) up ;;
  run) run ;;
  down) down ;;
  clean) clean ;;
  *) echo "usage: $0 build|up|run|down|clean" >&2; exit 2 ;;
esac
