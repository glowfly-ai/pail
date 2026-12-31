#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
#
# TB3 live demo on a real TurtleBot3 — robot side. Runs on the robot's computer.
#
#   start_demo_rig.sh up             agent + demo participants + bridge + gate, then the vendor base driver
#   start_demo_rig.sh down           stop and remove this rig's containers (nothing else)
#   start_demo_rig.sh status         one line per container
#   start_demo_rig.sh restart-gate   the console's "restart robot side"
#   start_demo_rig.sh restart-agent  after the issuer address changed
#
# Required environment:
#   PAIL_HW_CONFIG          robot-side configuration directory (HARDWARE.md, section 3): policy.yaml,
#                           skills.diff_drive_amr.yaml, keys/{keyring_bundle.json,root_pub.b64,agent_ed25519.json},
#                           grpc_certs/{ca.crt,<robot>/client.crt,<robot>/client.key}, sros2_keystore/
#   PAIL_HW_CLOUD_ADDR      issuer host:port on the operator PC (mTLS), e.g. 192.0.2.10:50064
#   PAIL_HW_SERVICES_IMAGE  image that contains pail_robot_agent (the public Core services image, loaded on the robot)
#   PAIL_HW_GATE_IMAGE      gate image with the vendor driver packages (built from hardware/Dockerfile)
# Optional:
#   PAIL_HW_DIR             directory holding this script, demo_hw_io.py, tb3_base_driver.launch.py,
#                           fastdds_loopback.xml, control/ and state/ (default: the script's directory)
#   PAIL_HW_ROBOT_ID        robot-01      PAIL_HW_TARGET   sample-box (tag reported before the first instruction)
#   PAIL_HW_MODEL           waffle_pi     PAIL_HW_PARAMS_FILE  vendor parameter file inside the image for that model
#   PAIL_HW_USB_PORT        /dev/ttyACM0  PAIL_HW_PROFILE  production
#   PAIL_HW_MAX_STEP_S      30            the issuer policy's step.max_duration_s (the planner never runs longer)
#   PAIL_HW_KEYRING_MAX_LIFETIME_SEC  86400   maximum remaining signed-bundle validity at load (not bundle age)
#   PAIL_HW_SOFTWARE_DIR    (unset)       folder that holds oem_software.yaml: turns the agent's software observation on
#   PAIL_HW_SOFTWARE_FILES  (unset)       folder with the software to observe, mounted read-only at the same path
#   PAIL_HW_SOFTWARE_GID    (unset)       number of the group that may read software/ in this directory and declare
#                           work on software/software.sock (state/ stays private to the containers)
#   PAIL_HW_ACTION_CONFIG   (unset)       folder that holds action_observation.yaml: records what the robot was observed
#                           to do during each permit (one more container, pailhw-observer). With PAIL_HW_SOFTWARE_DIR it
#                           is the same folder
#   PAIL_HW_DEPLOYMENT_ID   (unset)       robotops deployment id: when set, the gate and bridge serve their read-only
#                           status probe on /state/{gate,bridge}_status.sock and the agent serves its
#                           self-probe on /state/agent.sock (gate/bridge sockets 0600, agent socket 0660;
#                           uid/gid 10001; see spec/ROBOT_OPERATIONS.md §2); unset = no gate/bridge probes
#   PAIL_HW_TOKEN_FETCH_MODE (unset)    the gate's permit lookup mode (auto, per_command or background). Unset = the
#                           gate's default since 0.2.8: off the command path. per_command = one lookup per command,
#                           the mode the measurements of HARDWARE.md section 8 were taken in
#
# The motor driver starts only after control/hardware_confirmed records the operator's placement
# statement: `raised` (wheels off the ground) or `clear-floor` (floor space and an immediate stop
# capability confirmed). The file is a record of a statement that was made, not a substitute for it.
set -euo pipefail

D=${PAIL_HW_DIR:-$(cd "$(dirname "$0")" && pwd)}
# `up` records its parameters in rig.env (paths and image names, no secrets) so that a later
# restart-gate / restart-agent — the console calls them over ssh, without your shell — starts
# the container exactly as `up` did. Variables set in the environment take precedence.
if [ "${1:-}" != up ] && [ -f "$D/rig.env" ]; then
  shell_env=$(export -p | grep -E '^declare -x PAIL_HW_[A-Z_]+=' || true)
  set -a; . "$D/rig.env"; set +a
  eval "$shell_env"
fi
# restart-gate is the console's "restart robot side": the gate container is started again exactly as `up` did and the
# command ends with GATE_RESTARTED once the gate's IO readiness is observed. There is one restart path (0.2.0-preview.41).
case "${1:-}" in
up|restart-gate|restart-agent)
  : "${PAIL_HW_CONFIG:?set PAIL_HW_CONFIG to the robot-side configuration directory}"
  : "${PAIL_HW_CLOUD_ADDR:?set PAIL_HW_CLOUD_ADDR to the issuer host:port}"
  : "${PAIL_HW_SERVICES_IMAGE:?set PAIL_HW_SERVICES_IMAGE}"
  : "${PAIL_HW_GATE_IMAGE:?set PAIL_HW_GATE_IMAGE}"
  ;;
esac
# The gate's lookup mode is checked where a gate is started. `down`, `status` and `restart-agent` never read it:
# a mistyped optional setting must not keep the operator from stopping the rig.
FETCH_MODE=${PAIL_HW_TOKEN_FETCH_MODE:-}
case "${1:-}" in
up|restart-gate)
  case "$FETCH_MODE" in
    ''|auto|per_command|background) ;;
    *) echo "REFUSED: PAIL_HW_TOKEN_FETCH_MODE=$FETCH_MODE (want auto, per_command or background)"; exit 78;;
  esac
  ;;
esac
C=${PAIL_HW_CONFIG:-}
CLOUD=${PAIL_HW_CLOUD_ADDR:-}
S=${PAIL_HW_SERVICES_IMAGE:-}
G=${PAIL_HW_GATE_IMAGE:-}
ROBOT=${PAIL_HW_ROBOT_ID:-robot-01}
MODEL=${PAIL_HW_MODEL:-waffle_pi}
PARAMS=${PAIL_HW_PARAMS_FILE:-/opt/ros/humble/share/turtlebot3_bringup/param/humble/$MODEL.yaml}
USB=${PAIL_HW_USB_PORT:-/dev/ttyACM0}
PROFILE=${PAIL_HW_PROFILE:-production}
# Seconds between the helpers, the bridge and the gate at `up`. Programs that join the robot's ROS 2 network together
# leave SROS 2 handshakes unfinished (measured on this rig: nine at once 4 of 5 starts, 13 s apart 0 of 5).
# `restart-gate` and a restart by docker are single starts and do not wait.
# Checked at `up` only: a mistyped optional setting must not keep the operator from stopping the rig.
SPACING=${PAIL_HW_START_SPACING_S:-13}
L=pail.example=tb3-hardware
NAMES=(pailhw-base pailhw-gate pailhw-bridge pailhw-planner pailhw-robot pailhw-drive pailhw-safety pailhw-evidence pailhw-observer pailhw-agent pailhw-net)

# one communication contract (0.2.0-preview.40): no selecting setting; the message is the one of spec/CORE_COMM.md.
# The variable being set at all refuses, an empty value included (0.2.0-preview.41, P40-L2): ${VAR+x} tests presence.
[ -z "${PAIL_CORE_COMM_CONTRACT+x}" ] || { echo "CORE_COMM_CONTRACT_SETTING_REMOVED: PAIL_CORE_COMM_CONTRACT has no meaning (there is one communication contract); unset it"; exit 78; }
COMMON=(--label "$L" --network container:pailhw-net --ipc container:pailhw-net --cap-drop ALL --log-opt max-size=30m --log-opt max-file=2
        -v "$C":/etc/pail:ro -v "$D":/demo:ro -v "$D/control":/control:ro -v "$D/state":/state
        -v "$D/fastdds_loopback.xml":/etc/fastdds_udp_only.xml:ro)
ROS=(-e ROS_DOMAIN_ID=0 -e ROS_SECURITY_ENABLE=true -e ROS_SECURITY_STRATEGY=Enforce
     -e ROS_SECURITY_KEYSTORE=/etc/pail/sros2_keystore -e FASTRTPS_DEFAULT_PROFILES_FILE=/etc/fastdds_udp_only.xml)

helper() { # name role enclave
  docker run -d --name "$1" "${COMMON[@]}" "${ROS[@]}" -e ROS_SECURITY_ENCLAVE_OVERRIDE="$3" -e DEMO_ROLE="$2" \
    -e DEMO_TARGET="${PAIL_HW_TARGET:-sample-box}" -e DEMO_MAX_STEP_S="${PAIL_HW_MAX_STEP_S:-30}" \
    --entrypoint /bin/bash "$G" -c 'source /opt/ros/humble/setup.bash; source /opt/pail_ws/install/setup.bash; exec python3 -u /demo/demo_hw_io.py' >/dev/null
}

# What the configuration folder is for: prints enforce, observe or "enclave NAME" (an enclave other than the gate's may
# subscribe the command topic). Fails when a part it needs cannot be read. Runs here and, when that fails, in the gate image.
CONFIG_CHECK='P=${1:-/etc/pail}
[ -r "$P/policy.yaml" ] && [ -d "$P/sros2_keystore/enclaves" ] || exit 1
for d in "$P/sros2_keystore/enclaves/" "$P"/sros2_keystore/enclaves/*/ "$P"/sros2_keystore/enclaves/*/*/; do
  [ ! -d "$d" ] || { [ -r "$d" ] && [ -x "$d" ]; } || exit 1   # an enclave that cannot be listed is not "no enclave"
done
if grep -Eq "^gate_mode:[[:space:]]*[\"'"'"']?observe" "$P/policy.yaml"; then echo observe; exit 0; fi
for f in "$P"/sros2_keystore/enclaves/*/permissions.xml "$P"/sros2_keystore/enclaves/*/*/permissions.xml; do
  [ -e "$f" ] || continue
  [ -r "$f" ] || exit 1
  e=${f#"$P"/sros2_keystore/enclaves/}; e=${e%/permissions.xml}
  [ "$e" != pep_gate ] || continue
  if awk "/<subscribe>/{s=1} /<\/subscribe>/{s=0} s && /<topic>rt\/cmd_vel<\/topic>/{f=1} END{exit !f}" "$f"; then echo "enclave $e"; exit 0; fi
done
echo enforce'

# The agent's optional software observation (config/oem_software.example.yaml). Nothing is added when it is off.
SOFTWARE=()
software_args() {
  SOFTWARE=()
  local dir=${PAIL_HW_SOFTWARE_DIR:-} files=${PAIL_HW_SOFTWARE_FILES:-}
  if [ -z "$dir" ]; then
    [ -z "$files" ] || { echo 'REFUSED: PAIL_HW_SOFTWARE_FILES is set without PAIL_HW_SOFTWARE_DIR'; return 78; }
    return 0
  fi
  case "$dir" in /*) ;; *) echo "REFUSED: PAIL_HW_SOFTWARE_DIR=$dir is not an absolute path"; return 78;; esac
  [ -f "$dir/oem_software.yaml" ] || { echo "REFUSED: PAIL_HW_SOFTWARE_DIR: no $dir/oem_software.yaml"; return 78; }
  SOFTWARE=(-v "$dir":/etc/pail-oem:ro -v "$D/software":/run/pail-software
            -e PAIL_REPORT_QUEUE_DIR=/state/report_queue -e PAIL_SOFTWARE_GROUP="${PAIL_HW_SOFTWARE_GID:-none}")
  if [ -n "$files" ]; then
    case "$files" in /*) ;; *) echo "REFUSED: PAIL_HW_SOFTWARE_FILES=$files is not an absolute path"; return 78;; esac
    [ -d "$files" ] || { echo "REFUSED: PAIL_HW_SOFTWARE_FILES: no folder $files"; return 78; }
    SOFTWARE+=(-v "$files":"$files":ro)
  fi
}
# The record of the robot's observed actions (config/action_observation.example.yaml). Nothing is added when it is off.
ACTION=()
action_args() {
  ACTION=()
  local dir=${PAIL_HW_ACTION_CONFIG:-}
  [ -n "$dir" ] || return 0
  case "$dir" in /*) ;; *) echo "REFUSED: PAIL_HW_ACTION_CONFIG=$dir is not an absolute path"; return 78;; esac
  [ -f "$dir/action_observation.yaml" ] || { echo "REFUSED: PAIL_HW_ACTION_CONFIG: no $dir/action_observation.yaml"; return 78; }
  ACTION=(-v "$D/action":/run/pail-action -e PAIL_ACTION_GROUP=10002)
  if [ -z "${PAIL_HW_SOFTWARE_DIR:-}" ]; then
    ACTION+=(-v "$dir":/etc/pail-oem:ro -e PAIL_REPORT_QUEUE_DIR=/state/report_queue)
  elif [ "$dir" != "$PAIL_HW_SOFTWARE_DIR" ]; then
    echo 'REFUSED: PAIL_HW_ACTION_CONFIG and PAIL_HW_SOFTWARE_DIR must be the same folder'; return 78
  fi
}
case "${1:-}" in up|restart-agent) software_args || exit $?; action_args || exit $?;; esac

# Reads topics only; the gate and the bridge neither need it nor wait for it.
observer() {
  docker run -d --name pailhw-observer --label "$L" --network container:pailhw-net --ipc container:pailhw-net --cap-drop ALL --user 10001:10002 \
    --cpus 0.25 --memory 128m --log-opt max-size=30m --log-opt max-file=2 --restart unless-stopped \
    -v "$C/sros2_keystore":/etc/pail/sros2_keystore:ro -v "$D/fastdds_loopback.xml":/etc/fastdds_udp_only.xml:ro -v "$D/action":/run/pail-action \
    "${ROS[@]}" -e PAIL_PROFILE="$PROFILE" --entrypoint /usr/local/bin/action_observer_entrypoint.sh "$G" >/dev/null
}

agent() {
  docker run -d --name pailhw-agent --user 10001:10001 "${COMMON[@]}" ${SOFTWARE[@]+"${SOFTWARE[@]}"} ${ACTION[@]+"${ACTION[@]}"} -e PAIL_PROFILE="$PROFILE" -e PAIL_NORTHBOUND_PORT=50051 -e PAIL_CLOUD_ADDR="$CLOUD" \
    -e PAIL_BURST_ADDR=127.0.0.1:46000 -e PAIL_ROBOT_ID="$ROBOT" -e PAIL_GRPC_TLS=on \
    -e PAIL_GRPC_CLIENT_CERT="/etc/pail/grpc_certs/$ROBOT/client.crt" -e PAIL_GRPC_CLIENT_KEY="/etc/pail/grpc_certs/$ROBOT/client.key" \
    -e PAIL_GRPC_CERT="/etc/pail/grpc_certs/$ROBOT/server.crt" -e PAIL_GRPC_KEY="/etc/pail/grpc_certs/$ROBOT/server.key" \
    -e PAIL_TOKEN_MIRROR_MS=200 -e PAIL_OPS_DEPLOYMENT_ID="${PAIL_HW_DEPLOYMENT_ID:-}" -e PAIL_GRPC_UDS_PATH=/state/agent.sock "$S" /usr/local/bin/pail_robot_agent >/dev/null
}

status_env() {
  STATUS_ENV=()
  if [ -n "${PAIL_HW_DEPLOYMENT_ID:-}" ]; then
    [[ "$PAIL_HW_DEPLOYMENT_ID" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || { echo 'REFUSED: PAIL_HW_DEPLOYMENT_ID must be a UUID'; return 78; }
    STATUS_ENV=(-e "PAIL_ROBOTOPS_STATUS_SOCKET=/state/${1}_status.sock" -e "PAIL_OPS_DEPLOYMENT_ID=$PAIL_HW_DEPLOYMENT_ID")
  fi
}

# The observer joins the robot's ROS 2 network at least the spacing after the gate's start, also when the gate was
# ready at once (the same rule as bridge -> gate).
space_after_gate() {
  local rest=$(( SPACING - (SECONDS - GATE_STARTED) ))
  if [ "$rest" -gt 0 ]; then sleep "$rest"; fi
}

# In both waits: a program that docker is starting again has not exited. A gate or bridge that left with exit 75
# because a link it needs was missing comes back by its restart policy (the link guard, 0.2.11); only a program that
# is neither running nor being started again has exited.
wait_ready() {
  local name=$1 marker=$2
  for ((i=0; i<120; i++)); do
    if [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || true)" != true ] &&
       [ "$(docker inspect -f '{{.State.Restarting}}' "$name" 2>/dev/null || true)" != true ]; then
      preserve_logs failed || echo 'RIG_LOGS_NOT_SAVED'
      echo "RIG_FAILED: $name exited before readiness"; docker logs --tail 20 "$name" 2>&1; return 1
    fi
    if docker logs "$name" 2>&1 | grep -F "$marker" >/dev/null; then return 0; fi
    sleep 1
  done
  preserve_logs failed || echo 'RIG_LOGS_NOT_SAVED'
  echo "RIG_FAILED: $name readiness timeout ($marker)"; return 1
}

# wait_gate_io [seconds, default 120]. `up` waits 480 s: a gate or bridge that misses a link it needs leaves to be
# started again after 90 s, at most three times (90, 90 and 180 s), and then needs its links. `restart-gate` keeps
# 120 s: the console waits 330 s for it. The wait ends at once when the rig serves, when a program exited for good,
# or when one says that it gave up (..._LINK_STUCK).
wait_gate_io() {
  local latest bridge participant gate_log bridge_log stuck limit=${1:-120}
  for ((i=0; i<limit; i++)); do
    for participant in pailhw-gate pailhw-bridge pailhw-base; do
      if [ "$(docker inspect -f '{{.State.Running}}' "$participant" 2>/dev/null || true)" != true ] &&
         [ "$(docker inspect -f '{{.State.Restarting}}' "$participant" 2>/dev/null || true)" != true ]; then
        preserve_logs failed || echo 'RIG_LOGS_NOT_SAVED (diagnostics only; the failure below stands on its own)'
        echo "RIG_FAILED: $participant exited before IO readiness"
        return 1
      fi
    done
    gate_log=$(docker logs --since 3s pailhw-gate 2>&1 || true)
    bridge_log=$(docker logs --since 3s pailhw-bridge 2>&1 || true)
    latest=$(grep 'PAIL_GATE_IO ' <<<"$gate_log" | tail -1 || true)
    bridge=$(grep 'PAIL_BRIDGE_IO ' <<<"$bridge_log" | tail -1 || true)
    if [[ "$latest" == *'PAIL_GATE_IO serving=1 '* &&
          "$bridge" =~ safe_publishers=[1-9][0-9]* &&
          "$bridge" =~ permit_publishers=[1-9][0-9]* &&
          "$bridge" =~ drive_subscribers=[1-9][0-9]* ]]; then return 0; fi
    stuck=$(grep -o 'PAIL_[A-Z]*_LINK_STUCK missing=[a-z,]* attempts=[0-9]*' <<<"$gate_log"$'\n'"$bridge_log" | tail -1 || true)
    if [ -n "$stuck" ]; then
      preserve_logs failed || echo 'RIG_LOGS_NOT_SAVED (diagnostics only; the failure below stands on its own)'
      echo "RIG_FAILED: a program gave up waiting for a link it needs ($stuck)"
      return 1
    fi
    sleep 1
  done
  preserve_logs failed || echo 'RIG_LOGS_NOT_SAVED (diagnostics only; the failure below stands on its own)'
  echo 'RIG_FAILED: gate IO readiness timeout (matching/fresh input unavailable)'
  return 1
}

# Logs are archived under the operator-owned rig directory, never under state/: state/ belongs to the
# gate (uid 10001, mode 700) and the operator cannot enter it (preview.35 evaluation P35-H1: on a rig
# installed as documented every console restart and `down` died here). This function returns non-zero
# instead of exiting; each caller decides what an unarchived log means for its own step.
# Each archive holds only what was logged since the previous archive (`--since` the stamp in restart-logs/.last;
# the first archive copies everything). Only ordinary run.* archives rotate (latest ten);
# readiness failures go under failed/ and require explicit operator archival/removal.
# Previously, copying every container's
# cumulative log on every restart grew by the robot's uptime (preview.36 evaluation P36-L1: 31 restarts, 53 MB).
preserve_logs() {
  local archive since stamp archive_root name   # name: the callers have a variable of that name
  archive_root="$D/restart-logs"
  case "${1:-}" in
    '') ;;
    failed) archive_root="$D/restart-logs/failed" ;;
    *) echo 'RIG_LOGS_NOT_SAVED: invalid archive class'; return 2 ;;
  esac
  mkdir -p "$archive_root" || return 1
  archive=$(mktemp -d "$archive_root/run.XXXXXXXX") || return 1
  since=$(cat "$D/restart-logs/.last" 2>/dev/null || true)
  stamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  for name in pailhw-gate pailhw-bridge pailhw-planner pailhw-drive pailhw-base pailhw-agent pailhw-safety pailhw-evidence pailhw-robot pailhw-observer; do
    if docker inspect "$name" >/dev/null 2>&1; then
      if [ -n "$since" ]; then
        docker logs --timestamps --since "$since" "$name" >"$archive/$name.log" 2>&1 || return 1
      else
        docker logs --timestamps "$name" >"$archive/$name.log" 2>&1 || return 1
      fi
      docker inspect "$name" >"$archive/$name.inspect.json" || return 1
    fi
  done
  echo "$stamp" > "$D/restart-logs/.last" || return 1
  if [ "${1:-}" != failed ]; then
    ls -1dt "$D"/restart-logs/run.* 2>/dev/null | tail -n +11 | xargs rm -rf
  fi
  echo "RIG_LOGS_SAVED $archive since=${since:-start}"
}


gate() {
  status_env gate
  docker run -d --name pailhw-gate "${COMMON[@]}" "${ROS[@]}" --restart on-failure:5 -e PAIL_PROFILE="$PROFILE" -e PAIL_ROBOT_CLASS=diff_drive_amr \
    -e PAIL_GRPC_TLS=on -e PAIL_GRPC_CERT="/etc/pail/grpc_certs/$ROBOT/client.crt" -e PAIL_GRPC_KEY="/etc/pail/grpc_certs/$ROBOT/client.key" \
    -e PAIL_KEYRING_MODE=bundle -e PAIL_KEYRING_MAX_LIFETIME_SEC="${PAIL_HW_KEYRING_MAX_LIFETIME_SEC:-86400}" \
    -e PAIL_KEYRING_BUNDLE=/etc/pail/keys/keyring_bundle.json -e PAIL_ROOT_PUBKEY_FILE=/etc/pail/keys/root_pub.b64 -e PAIL_KEYRING_STATE=/state/keyring_state.json \
    -e PAIL_TOKEN_PROVIDER_MODE=grpc -e PAIL_ROBOT_ID="$ROBOT" -e PAIL_TOKEN_SERVICE_ADDR=127.0.0.1:50051 \
    -e PAIL_PERMIT_RATE_HZ=20 -e PAIL_PERMIT_RECHECK_MS=100 -e PAIL_PERMIT_DEADLINE_MS=100 -e PAIL_PERMIT_GRACE_N=3 -e PAIL_RPC_DEADLINE_MS=50 \
    ${STATUS_ENV[@]+"${STATUS_ENV[@]}"} ${FETCH_MODE:+-e PAIL_TOKEN_FETCH_MODE="$FETCH_MODE"} \
    "$G" >/dev/null
}

case "${1:-}" in
up)
  # This rig runs the enforce chain only. A folder of observe mode (issuer_host.sh robot-config --mode observe) is
  # refused by name, before anything is started: its bridge would stand down and the rig would end in a readiness
  # failure that does not say why. The same for a folder in which an enclave other than the gate's may subscribe the
  # command topic (the permission of observe mode left behind: the base could read the commands unfiltered).
  status_env gate  # validate before creating any runtime resources
  case "$SPACING" in ''|*[!0-9]*) echo "REFUSED: PAIL_HW_START_SPACING_S=$SPACING (want a whole number of seconds)"; exit 78;; esac
  for n in "${NAMES[@]}"; do
    if docker inspect "$n" >/dev/null 2>&1; then echo "$n already exists; run '$0 down' first (after RIG_DOWN_INCOMPLETE: '$0 down --discard-logs')"; exit 2; fi
  done
  # The guide gives the folder to uid 10001 with mode 700: this script's user cannot read it then, and the same check
  # runs as that uid in the gate image. A folder that cannot be checked is refused, not taken for an enforce folder.
  FOUND=$(bash -c "$CONFIG_CHECK" check "$C" 2>/dev/null) ||
    FOUND=$(docker run --rm --user 10001:10001 --network none --cap-drop ALL -v "$C":/etc/pail:ro --entrypoint /bin/bash "$G" -c "$CONFIG_CHECK") || FOUND=unreadable
  case "$FOUND" in
    enforce) ;;
    observe)
      echo "REFUSED: $C/policy.yaml says gate_mode: observe; this rig runs the enforce chain only. Make the folder without --mode observe. An observe folder is installed with pail-setup install --accept-observe (docs/INSTALL_APT.md)"
      exit 78;;
    enclave\ *)
      echo "REFUSED: enclave ${FOUND#enclave } may subscribe /cmd_vel ($C/sros2_keystore/enclaves/${FOUND#enclave }/permissions.xml): in the enforce chain only the gate reads the commands. Make the folder again without --mode observe"
      exit 78;;
    *)
      echo "REFUSED: $C: policy.yaml or a permission of an enclave cannot be read, by this user or as uid 10001 in $G; the rig does not start on a folder it could not check"
      exit 78;;
  esac
  case "$(cat "$D/control/hardware_confirmed" 2>/dev/null || true)" in
    raised|clear-floor) ;;
    *) echo "REFUSED: write 'raised' or 'clear-floor' to $D/control/hardware_confirmed after the operator confirmed the placement"; exit 78;;
  esac
  for f in demo_hw_io.py tb3_base_driver.launch.py fastdds_loopback.xml control/demo.json; do
    [ -f "$D/$f" ] || { echo "missing $D/$f (HARDWARE.md, section 4)"; exit 2; }
  done
  [ -e "$USB" ] || { echo "no OpenCR device at $USB"; exit 2; }
  if [ ! -d "$D/state" ] || [ "$(stat -c %u "$D/state")" != 10001 ]; then
    # the gate (uid 10001) keeps its keyring anti-rollback state here; created once, privately
    sudo -n install -d -o 10001 -g 10001 -m 700 "$D/state" || { echo "create $D/state owned by uid 10001 (mode 700) and run again"; exit 2; }
  fi
  if [ ${#SOFTWARE[@]} -gt 0 ]; then
    # what the agent tells the manufacturer's programs on this robot: written by uid 10001, read by the group
    sudo -n install -d -o 10001 -g "${PAIL_HW_SOFTWARE_GID:-10001}" -m 2750 "$D/software" || { echo "create $D/software (owner 10001, mode 2750) and run again"; exit 2; }
  fi
  if [ ${#ACTION[@]} -gt 0 ]; then
    # the socket between the observer (group 10002) and the agent
    sudo -n install -d -o 10001 -g 10002 -m 2750 "$D/action" || { echo "create $D/action (owner 10001, group 10002, mode 2750) and run again"; exit 2; }
  fi
  # public demo inputs must be readable by the container user; private keys are never touched
  chmod 755 "$D" "$D/control"; chmod 644 "$D/demo_hw_io.py" "$D/tb3_base_driver.launch.py" "$D/fastdds_loopback.xml" "$D/control/demo.json"
  {
    for v in PAIL_HW_CONFIG PAIL_HW_CLOUD_ADDR PAIL_HW_SERVICES_IMAGE PAIL_HW_GATE_IMAGE PAIL_HW_ROBOT_ID PAIL_HW_TARGET PAIL_HW_MODEL \
             PAIL_HW_PARAMS_FILE PAIL_HW_USB_PORT PAIL_HW_PROFILE PAIL_HW_MAX_STEP_S PAIL_HW_KEYRING_MAX_LIFETIME_SEC PAIL_HW_DEPLOYMENT_ID \
             PAIL_HW_TOKEN_FETCH_MODE PAIL_HW_SOFTWARE_DIR PAIL_HW_SOFTWARE_FILES PAIL_HW_SOFTWARE_GID PAIL_HW_ACTION_CONFIG; do
      [ -z "${!v:-}" ] || printf '%s=%q\n' "$v" "${!v}"
    done
  } > "$D/rig.env"
  chmod 644 "$D/rig.env"
  docker network inspect pailhw-isolated >/dev/null 2>&1 || docker network create --label "$L" pailhw-isolated >/dev/null
  docker run -d --name pailhw-net --label "$L" --network pailhw-isolated --ipc shareable --cap-drop ALL --entrypoint /usr/bin/sleep "$S" infinity >/dev/null
  agent
  helper pailhw-planner planner /oem_planner
  helper pailhw-robot base /robot_state_publisher
  helper pailhw-drive drive /driver
  helper pailhw-safety safety /safety_adapter
  helper pailhw-evidence evidence /perception
  status_env bridge
  sleep "$SPACING"
  # --restart on-failure: a bridge (or gate) that leaves with exit 75 because a link it needs is missing is started again;
  # five tries bound a start that is refused for its configuration (exit 78), which docker cannot tell apart.
  docker run -d --name pailhw-bridge "${COMMON[@]}" "${ROS[@]}" --restart on-failure:5 -e PAIL_PROFILE="$PROFILE" -e PAIL_PERMIT_DEADLINE_MS=100 \
    ${STATUS_ENV[@]+"${STATUS_ENV[@]}"} -e PAIL_ROBOT_ID="$ROBOT" \
    --entrypoint /usr/local/bin/motion_bridge_entrypoint.sh "$G" >/dev/null
  sleep "$SPACING"
  gate
  GATE_STARTED=$SECONDS
  # Constructor-complete marker, not S33 (which precedes optional status setup).
  # No OpenCR container starts on failure; stop our participants and preserve logs.
  if [ "$(docker inspect -f '{{.State.Running}}' pailhw-agent)" != true ]; then
    echo 'RIG_FAILED: agent exited'; docker logs --tail 20 pailhw-agent 2>&1
    for n in "${NAMES[@]}"; do docker stop "$n" >/dev/null 2>&1 || true; done
    exit 1
  fi
  if ! wait_ready pailhw-gate PAIL_GATE_READY || ! wait_ready pailhw-bridge 'motion bridge up'; then
    for n in "${NAMES[@]}"; do docker stop "$n" >/dev/null 2>&1 || true; done
    exit 1
  fi
  # The vendor base driver is the only container that receives the OpenCR device. It subscribes
  # /drive_cmd_vel (remapped by tb3_base_driver.launch.py) in the /driver enclave. No lidar, no arm.
  docker run -d --name pailhw-base --label "$L" --network container:pailhw-net --ipc container:pailhw-net --cap-drop ALL \
    --device "$USB:$USB" -v "$C":/etc/pail:ro -v "$D":/demo:ro "${ROS[@]}" \
    -e FASTRTPS_DEFAULT_PROFILES_FILE=/etc/fastdds_udp_only.xml -v "$D/fastdds_loopback.xml":/etc/fastdds_udp_only.xml:ro \
    --entrypoint /bin/bash "$G" -c "source /opt/ros/humble/setup.bash && source /opt/pail_ws/install/setup.bash && exec ros2 launch /demo/tb3_base_driver.launch.py enable_hardware:=true params_file:=$PARAMS usb_port:=$USB" >/dev/null
  if ! wait_gate_io 480; then
    for n in "${NAMES[@]}"; do docker stop "$n" >/dev/null 2>&1 || true; done
    exit 1
  fi
  # after the rig is up: it takes no part in whether the rig can run
  if [ ${#ACTION[@]} -gt 0 ]; then space_after_gate; observer || echo 'RIG_OBSERVER_NOT_STARTED: the rig runs without the action record'; fi
  echo 'RIG_UP'
  ;;
restart-agent)
  if [ ${#SOFTWARE[@]} -gt 0 ] && [ ! -d "$D/software" ]; then echo "no $D/software: software observation was not on at '$0 up'; run '$0 down' and '$0 up'"; exit 2; fi
  if [ ${#ACTION[@]} -gt 0 ] && [ ! -d "$D/action" ]; then echo "no $D/action: action recording was not on at '$0 up'; run '$0 down' and '$0 up'"; exit 2; fi
  docker rm -f pailhw-agent >/dev/null 2>&1 || true
  agent
  echo "AGENT_RESTARTED $S"
  ;;
restart-gate)
  # The console's restart is an operating action; an unarchived log is reported, not a reason to refuse it.
  LOGS_NOTE=saved
  preserve_logs || { echo 'RIG_LOGS_NOT_SAVED'; LOGS_NOTE=unsaved; }
  status_env gate
  docker rm -f pailhw-gate >/dev/null 2>&1 || true
  gate
  wait_ready pailhw-gate PAIL_GATE_READY
  wait_gate_io
  echo "GATE_RESTARTED logs=$LOGS_NOTE"
  ;;
status)
  docker ps -a --filter "label=$L" --format '{{.Names}} {{.Status}}'
  ;;
down)
  # Even when evidence storage fails, do not leave a moving rig running.
  # Keep stopped containers intact if their logs cannot be archived, say so, and name the way out:
  # `down --discard-logs` removes them without archiving (the operator's explicit choice).
  case "${2:-}" in
    '') DISCARD=0;;
    --discard-logs) DISCARD=1;;
    *) echo "usage: $0 down [--discard-logs]"; exit 2;;
  esac
  for n in "${NAMES[@]}"; do docker stop "$n" >/dev/null 2>&1 || true; done
  LOGS_NOTE=saved
  if [ "$DISCARD" = 1 ]; then
    LOGS_NOTE=discarded
  elif ! preserve_logs; then
    echo "RIG_DOWN_INCOMPLETE logs=unsaved; stopped containers kept; run: $0 down --discard-logs"
    exit 3
  fi
  for n in "${NAMES[@]}"; do docker rm -f "$n" >/dev/null 2>&1 || true; done
  # `docker rm -f` kills the nodes before their destructors unlink the robotops status
  # endpoints (PAIL_HW_DEPLOYMENT_ID); the nodes reclaim a stale self-owned socket on
  # the next start, and this keeps the private state directory clean regardless.
  if [ -d "$D/state" ]; then sudo -n find "$D/state" -maxdepth 1 -type s -name '*.sock' -delete 2>/dev/null || true; fi
  echo "RIG_DOWN logs=$LOGS_NOTE"
  ;;
*) echo "usage: $0 up|down [--discard-logs]|status|restart-gate|restart-agent"; exit 2;;
esac
