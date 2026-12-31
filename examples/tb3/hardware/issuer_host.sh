#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
#
# TB3 live demo on a real TurtleBot3 — issuer on the operator PC, and the robot-side subset of a
# configuration that examples/tb3/demo.py generated.
#
#   issuer_host.sh up                 start the issuer (pail_cloud) on PAIL_HW_ISSUER_IP:PAIL_HW_ISSUER_PORT
#   issuer_host.sh down               stop it
#   issuer_host.sh status
#   issuer_host.sh robot-config DIR [--mode enforce|observe] [--driver-enclave NAME]
#                                     write the robot-side configuration subset to a new directory DIR.
#                                     --mode enforce (default): the gate stands between the commands and the base.
#                                     --mode observe: for evaluation (a proof of concept); the base driver reads the
#                                     commands itself and the gate judges and records only. The folder then says
#                                     gate_mode: observe in policy.yaml, and the base driver's enclave (default
#                                     `driver`) may also subscribe /cmd_vel: its permission is signed again with the
#                                     keystore's permissions CA (observe_config.py). robot-config writes nothing
#                                     into the state directory, in either mode.
#   issuer_host.sh robot-mode enforce|observe
#                                     tell the Issuer the mode of the robot PAIL_HW_ROBOT_ID. One Issuer serves robots
#                                     in both modes and handles their reports the same way; the list says which robots
#                                     an operator registered as observing (runtime/config/robot_modes.yaml of the
#                                     state directory). observe puts the robot on the list, enforce takes it off; a
#                                     robot that is not listed enforces. `up` hands the list to the Issuer, which reads
#                                     it at its start: run `down` and `up` after a change.
#
# Environment by command (down/status require none):
#   PAIL_HW_STATE        up/robot-config/robot-mode: state directory of a `demo.py up` run (its runtime/config holds keys, certificates,
#                        SROS2 keystore, policy, site model and requester registration)
#   PAIL_HW_CLOUD_IMAGE  up: the cloud image that run built (evidence/console.json → cloud_image)
#   PAIL_HW_ISSUER_IP    up: this PC's address on the robot's network; added to the server certificate
# Optional:
#   PAIL_HW_ISSUER_PORT  50064     PAIL_HW_ROBOT_ID  robot-01     PAIL_HW_PROFILE  dev
#
# `up` re-signs the demo's server certificate with the demo CA when its subject alternative names
# do not contain PAIL_HW_ISSUER_IP (the demo issued it for `localhost` inside Docker). Nothing else
# in the state directory is changed. Private keys stay where demo.py put them.
#
# The split supervisor of the cloud image (pail_split) starts
# pail_cloud AND pail_robot_agent together; the agent has no client certificate on the operator PC,
# exits, and takes the container down (measured 2026-09-23 on the real rig). The issuer is started
# with --entrypoint so only pail_cloud runs here.
set -euo pipefail

PORT=${PAIL_HW_ISSUER_PORT:-50064}
ROBOT=${PAIL_HW_ROBOT_ID:-robot-01}
PROFILE=${PAIL_HW_PROFILE:-dev}
NAME=pailhw-issuer
USAGE="usage: $0 up|down|status|robot-config DIR [--mode enforce|observe] [--driver-enclave NAME]|robot-mode enforce|observe"

case "${1:-}" in
up)
  ST=${PAIL_HW_STATE:?set PAIL_HW_STATE to a demo.py state directory}
  CFG=$ST/runtime/config
  IMG=${PAIL_HW_CLOUD_IMAGE:?set PAIL_HW_CLOUD_IMAGE}
  IP=${PAIL_HW_ISSUER_IP:?set PAIL_HW_ISSUER_IP}
  [ -f "$CFG/grpc_certs/server.crt" ] || { echo "not a demo state: $CFG/grpc_certs/server.crt missing"; exit 2; }
  if docker inspect "$NAME" >/dev/null 2>&1; then echo "$NAME already exists; run down first"; exit 2; fi
  # one communication contract (0.2.0-preview.40): no selecting setting — the robot agent still checks the Issuer's
  # protocol version on its first census (P36-M1); the message is the one of spec/CORE_COMM.md. The variable being
  # set at all refuses, an empty value included (0.2.0-preview.41, P40-L2): ${VAR+x} tests presence, not emptiness.
  [ -z "${PAIL_CORE_COMM_CONTRACT+x}" ] || { echo "CORE_COMM_CONTRACT_SETTING_REMOVED: PAIL_CORE_COMM_CONTRACT has no meaning (there is one communication contract); unset it"; exit 78; }
  if ! openssl x509 -in "$CFG/grpc_certs/server.crt" -noout -text | grep -q "IP Address:$IP\b"; then
    echo "server certificate lacks IP $IP; re-signing with the demo CA"
    cp -p "$CFG/grpc_certs/server.crt" "$CFG/grpc_certs/server.crt.before-$(date +%Y%m%d%H%M%S)"
    ext=$(mktemp)
    printf 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:%s\nextendedKeyUsage=serverAuth\n' "$IP" > "$ext"
    openssl x509 -x509toreq -in "$CFG/grpc_certs/server.crt" -signkey "$CFG/grpc_certs/server.key" -out "$ext.csr" >/dev/null 2>&1
    # the serial number comes from a temporary file: openssl would otherwise write a counter beside the CA (and
    # LibreSSL, for a path with a dot in it, somewhere else entirely)
    openssl x509 -req -in "$ext.csr" -CA "$CFG/grpc_certs/ca.crt" -CAkey "$CFG/grpc_certs/ca.key" -CAserial "$ext.srl" -CAcreateserial \
      -days 30 -sha256 -extfile "$ext" -out "$CFG/grpc_certs/server.crt" >/dev/null 2>&1
    rm -f "$ext" "$ext.csr" "$ext.srl"
    openssl verify -CAfile "$CFG/grpc_certs/ca.crt" "$CFG/grpc_certs/server.crt" >/dev/null
  fi
  # The robots an operator registered as observing (robot-mode). The Issuer reads the list once, at its start, and
  # refuses to start on a list it cannot read. Without the file every robot is registered as enforcing.
  MODES=()
  if [ -f "$CFG/robot_modes.yaml" ]; then
    MODES=(-e PAIL_ROBOT_MODES_FILE=/etc/pail/robot_modes.yaml)
    echo "robot mode list: $(grep -c '^  - ' "$CFG/robot_modes.yaml" || true) robot(s) registered as observing ($CFG/robot_modes.yaml)"
  else
    echo "no robot mode list: every robot is registered as enforcing"
  fi
  docker run -d --name "$NAME" --label pail.example=tb3-hardware -p "$IP:$PORT:50061" --cap-drop ALL \
    -v "$CFG":/etc/pail:ro -v "$ST/blackbox":/var/log/pail_blackbox -v "$ST/keyring-state":/var/lib/pail_keyring \
    -e PAIL_PROFILE="$PROFILE" -e PAIL_CLOUD_PORT=50061 -e PAIL_ROBOT_ID="$ROBOT" -e PAIL_ISSUER_KEY_ID=dev-key-1 -e PAIL_GRPC_TLS=on \
    -e PAIL_KEYRING_MODE=bundle -e PAIL_KEYRING_BUNDLE=/etc/pail/keys/keyring_bundle.json -e PAIL_ROOT_PUBKEY_FILE=/etc/pail/keys/root_pub.b64 \
    -e PAIL_KEYRING_STATE=/var/lib/pail_keyring/state.json -e PAIL_KEYRING_MAX_LIFETIME_SEC=86400 -e PAIL_KEYRING_POLL_SEC=0 \
    -e PAIL_SITE_MODEL=/etc/pail/site_model.yaml -e PAIL_REQUESTERS=/etc/pail/requesters.yaml -e PAIL_CHECKPOINT_EVERY_RECORDS=10 \
    ${MODES[@]+"${MODES[@]}"} \
    --entrypoint /usr/local/bin/pail_cloud "$IMG" >/dev/null
  for i in $(seq 1 30); do
    if docker logs "$NAME" 2>&1 | grep -q "listening\|serving\|started"; then break; fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" != true ]; then docker logs "$NAME" 2>&1 | tail -20; echo 'ISSUER_FAILED'; exit 1; fi
    sleep 1
  done
  echo "ISSUER_UP $IP:$PORT image=$IMG journal=$ST/blackbox"
  ;;
down)
  # SIGTERM first: pail_cloud runs its stop sequence (stop serving, close the journal) within its 5 s grace.
  docker stop -t 10 "$NAME" >/dev/null 2>&1 || true
  docker rm "$NAME" >/dev/null 2>&1 || true
  echo 'ISSUER_DOWN'
  ;;
status)
  docker ps -a --filter "name=^$NAME$" --format '{{.Names}} {{.Status}} {{.Ports}}'
  ;;
robot-config)
  ST=${PAIL_HW_STATE:?set PAIL_HW_STATE to a demo.py state directory}
  CFG=$ST/runtime/config
  OUT=${2:?give the output directory}
  # the mode is decided before anything is written: a mistyped mode must not leave a folder of the other mode behind
  case "$OUT" in -*) echo "$USAGE"; exit 2;; esac
  MODE=enforce; DRIVER=driver; NAMED=0
  shift 2
  while [ $# -gt 0 ]; do
    case "$1" in
      --mode) [ $# -ge 2 ] || { echo "$USAGE"; exit 2; }; MODE=$2; shift 2;;
      --driver-enclave) [ $# -ge 2 ] || { echo "$USAGE"; exit 2; }; DRIVER=$2; NAMED=1; shift 2;;
      *) echo "$USAGE"; exit 2;;
    esac
  done
  case "$MODE" in enforce|observe) ;; *) echo "$USAGE"; exit 2;; esac
  # an enclave name is plain names joined by "/" (ros2 security makes enclaves/a/b for /a/b)
  case "/$DRIVER/" in *//*|*/./*|*/../*|*[!A-Za-z0-9._/-]*) echo "$USAGE"; exit 2;; esac
  # the option names whose permission is changed, which happens in observe mode only
  [ "$MODE" = observe ] || [ "$NAMED" = 0 ] || { echo "--driver-enclave belongs to --mode observe"; echo "$USAGE"; exit 2; }
  [ -e "$OUT" ] && { echo "$OUT exists; choose a new directory"; exit 2; }
  # Refuse incomplete input before creating the destination or minting a certificate.
  for f in policy.yaml skills.diff_drive_amr.yaml sros2_policy.xml robot_registry.yaml \
           keys/keyring_bundle.json keys/root_pub.b64 keys/agent_ed25519.json \
           grpc_certs/ca.crt grpc_certs/ca.key grpc_certs/$ROBOT/client.crt grpc_certs/$ROBOT/client.key; do
    [ -f "$CFG/$f" ] || { echo "missing configuration: $CFG/$f" >&2; exit 2; }
  done
  for d in enclaves public; do
    [ -d "$CFG/sros2_keystore/$d" ] || { echo "missing keystore: $d" >&2; exit 2; }
  done
  umask 077
  mkdir -p "$OUT/keys" "$OUT/grpc_certs/$ROBOT" "$OUT/sros2_keystore"
  cp "$CFG/policy.yaml" "$CFG/skills.diff_drive_amr.yaml" "$CFG/sros2_policy.xml" "$OUT/"
  # The agent refuses to start without the robot registry (RG-4) — it is the fingerprint→robot_id
  # table its own northbound listener answers from, and it holds public fingerprints only.
  cp "$CFG/robot_registry.yaml" "$OUT/"
  cp "$CFG/keys/keyring_bundle.json" "$CFG/keys/root_pub.b64" "$CFG/keys/agent_ed25519.json" "$OUT/keys/"
  cp "$CFG/grpc_certs/ca.crt" "$OUT/grpc_certs/"
  cp "$CFG/grpc_certs/$ROBOT/client.crt" "$CFG/grpc_certs/$ROBOT/client.key" "$OUT/grpc_certs/$ROBOT/"
  # The agent is a server too: the gate dials it at 127.0.0.1:50051 with mTLS, so it presents a
  # certificate of its own. It is minted here, where the demo CA key lives, and the robot never
  # receives the issuer's server key — that key answers for the issuer's own address.
  # (Measured 2026-09-19 on a real TurtleBot3: with no server certificate at all the agent exits
  # with "grpc mTLS init: server cert/key: open /etc/pail/grpc_certs/server.crt: no such file".)
  ext=$(mktemp)
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > "$ext"
  openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/grpc_certs/$ROBOT/server.key"
  openssl req -new -key "$OUT/grpc_certs/$ROBOT/server.key" -subj "/CN=$ROBOT-agent" -out "$ext.csr" >/dev/null 2>&1
  # the serial number comes from a temporary file, so that this command writes nothing into the state folder
  openssl x509 -req -in "$ext.csr" -CA "$CFG/grpc_certs/ca.crt" -CAkey "$CFG/grpc_certs/ca.key" -CAserial "$ext.srl" -CAcreateserial \
    -days 30 -sha256 -extfile "$ext" -out "$OUT/grpc_certs/$ROBOT/server.crt" >/dev/null 2>&1
  rm -f "$ext" "$ext.csr" "$ext.srl"
  openssl verify -CAfile "$CFG/grpc_certs/ca.crt" "$OUT/grpc_certs/$ROBOT/server.crt" >/dev/null
  cp -R "$CFG/sros2_keystore/enclaves" "$CFG/sros2_keystore/public" "$OUT/sros2_keystore/"
  # readable by the container user on the robot (uid 10001); private material stays 0600
  find "$OUT" -type d -exec chmod 755 {} +
  find "$OUT" -type f -exec chmod 644 {} +
  chmod 600 "$OUT/grpc_certs/$ROBOT/client.key" "$OUT/grpc_certs/$ROBOT/server.key" "$OUT/keys/agent_ed25519.json"
  find "$OUT/sros2_keystore/enclaves" -name 'key.pem' -exec chmod 600 {} +
  NOTE="mode=enforce"
  if [ "$MODE" = enforce ] && grep -Eq '^gate_mode:[[:space:]]*["'"'"']?observe' "$OUT/policy.yaml"; then
    # the line must not say enforce for a folder whose gate would observe
    rm -rf "$OUT"
    echo "REFUSED: the policy of the state folder says gate_mode: observe; make the folder with --mode observe, or remove that line from $CFG/policy.yaml"
    exit 2
  fi
  if [ "$MODE" = observe ]; then
    # The two changes of observe mode, made in the new folder only. A refusal leaves no folder behind.
    python3 -B "$(dirname "$0")/observe_config.py" --config "$OUT" --keystore-private "$CFG/sros2_keystore/private" --driver-enclave "$DRIVER" \
      || { rc=$?; rm -rf "$OUT"; exit "$rc"; }
    NOTE="mode=observe (install with: pail-setup install --accept-observe; the base driver reads /cmd_vel; enclave $DRIVER may subscribe it)"
  fi
  echo "ROBOT_CONFIG $OUT — minted: $ROBOT agent server certificate (localhost/127.0.0.1) — excluded: issuer/operator/mirror keys, CA key, issuer server key, sros2 CA private keys, requesters, site model — $NOTE"
  # The Issuer keeps the registered mode of each robot (robot-mode). Making a folder registers nothing: a robot still
  # in operation must not lose its plan at the next Issuer start because a folder was made for it.
  if [ "$MODE" = observe ]; then
    echo "NEXT: tell the Issuer that this robot observes: issuer_host.sh robot-mode observe (then restart the Issuer: issuer_host.sh down; issuer_host.sh up)"
  elif [ -f "$CFG/robot_modes.yaml" ] && grep -qxF -- "  - \"$ROBOT\"" "$CFG/robot_modes.yaml"; then
    echo "NEXT: tell the Issuer that this robot enforces: issuer_host.sh robot-mode enforce (then restart the Issuer: issuer_host.sh down; issuer_host.sh up)"
  fi
  find "$OUT" -type f | sort
  ;;
robot-mode)
  ST=${PAIL_HW_STATE:?set PAIL_HW_STATE to a demo.py state directory}
  CFG=$ST/runtime/config
  LIST=$CFG/robot_modes.yaml
  [ $# -eq 2 ] || { echo "$USAGE"; exit 2; }
  WANT=$2
  case "$WANT" in enforce|observe) ;; *) echo "$USAGE"; exit 2;; esac
  # The robot is PAIL_HW_ROBOT_ID (robot-01 when it is not set, as in every command of this script), and the last
  # line names it. This command changes what the Issuer holds about that robot: a variable that is set and empty is
  # refused, not taken for the default robot.
  if [ -n "${PAIL_HW_ROBOT_ID+x}" ] && [ -z "$PAIL_HW_ROBOT_ID" ]; then echo "ROBOT_MODE_REFUSED: PAIL_HW_ROBOT_ID is set and empty"; exit 2; fi
  case "$ROBOT" in *[!A-Za-z0-9._-]*) echo "ROBOT_MODE_REFUSED: PAIL_HW_ROBOT_ID is not a plain robot name (letters, digits, dot, underscore, hyphen)"; exit 2;; esac
  [ -f "$CFG/robot_registry.yaml" ] || { echo "ROBOT_MODE_REFUSED: not a demo state: $CFG/robot_registry.yaml missing"; exit 2; }
  # The Issuer refuses to start on a list that names a robot its registry does not know.
  awk -v robot="$ROBOT" '{ line=$0; sub(/^[[:space:]]*(-[[:space:]]*)?robot_id:[[:space:]]*/, "", line); if (line != $0) { gsub(/^"|"[[:space:]]*$|[[:space:]]+$/, "", line); if (line == robot) found=1 } } END { exit found ? 0 : 1 }' "$CFG/robot_registry.yaml" \
    || { echo "ROBOT_MODE_REFUSED: robot $ROBOT is not in $CFG/robot_registry.yaml; the Issuer would refuse to start on a list that names it"; exit 2; }
  names=$(mktemp); next=$(mktemp); new=
  trap 'rm -f "$names" "$next" ${new:+"$new"}' EXIT
  if [ -e "$LIST" ]; then
    # Only the form this tool writes is read; anything else was written by somebody who knows why.
    awk '
      NR == 1 { if ($0 != "version: 1") exit 3; next }
      NR == 2 { if ($0 == "observe: []") { empty = 1; next } if ($0 != "observe:") exit 3; next }
      { if (empty || $0 !~ /^  - "[A-Za-z0-9._-]+"$/) exit 3; n = substr($0, 6, length($0) - 6); if (seen[n]++) exit 3; print n }
      END { if (NR < 2 || (!empty && NR == 2)) exit 3 }' "$LIST" > "$names" \
      || { echo "ROBOT_MODE_REFUSED: $LIST is not in the form this tool writes (version: 1, then observe: with one line of the form   - \"NAME\"   per robot, or observe: []); nothing was changed"; exit 2; }
  elif [ "$WANT" = enforce ]; then
    echo "ROBOT_MODE robot=$ROBOT mode=enforce observe_robots=0 file=(no list) — there is no list and none is needed: an Issuer without a list takes every robot to enforce"
    exit 0
  fi
  { grep -vxF -- "$ROBOT" "$names" || true; if [ "$WANT" = observe ]; then printf '%s\n' "$ROBOT"; fi; } | LC_ALL=C sort -u > "$next"
  n=$(wc -l < "$next" | tr -d ' ')
  new=$(mktemp "$CFG/.robot_modes.XXXXXX")
  # Every name is written as a quoted string. The Issuer reads the list to the letter and takes only strings: a robot
  # named 123, true or 2026-12-26 would otherwise be a number, a truth value or a date, and the Issuer would refuse to
  # start on the list. The names hold letters, digits, dot, underscore and hyphen only (checked above), so nothing
  # needs escaping.
  { echo 'version: 1'; if [ "$n" -eq 0 ]; then echo 'observe: []'; else echo 'observe:'; sed 's/^/  - "/; s/$/"/' "$next"; fi; } > "$new"
  chmod 644 "$new"
  mv -f "$new" "$LIST"   # one rename: the Issuer never reads half a list
  new=
  echo "ROBOT_MODE robot=$ROBOT mode=$WANT observe_robots=$n file=$LIST — restart the Issuer for this to take effect (issuer_host.sh down; issuer_host.sh up)"
  ;;
*) echo "usage: $0 up|down|status|robot-config DIR [--mode enforce|observe] [--driver-enclave NAME]|robot-mode enforce|observe"; exit 2;;
esac
