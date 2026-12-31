#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd

set -euo pipefail

# The folder of this script: /usr/local/bin in the images, lib/pail_motion_bridge of the ROS prefix when installed
# from a package. The node and the start-up check are looked up here first, then under each prefix of
# AMENT_PREFIX_PATH.
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PERMIT_DEADLINE_MS="${PAIL_PERMIT_DEADLINE_MS:-100}"

set +u
# A missing distribution is a configuration error: refuse with 78 (no restart under systemd), not a shell error.
if [ -z "${ROS_DISTRO:-}" ]; then
  echo "PAIL PREFLIGHT FAIL: ROS_DISTRO is not set: the ROS environment cannot be loaded [profile=${PAIL_PROFILE:-production} component=motion_bridge_entrypoint]" >&2
  exit 78
fi
source "/opt/ros/${ROS_DISTRO}/setup.bash"
# The workspace of the images, when there is one: load it and put it first in the package search path.
overlay=/opt/pail_ws/install
if [ -f "$overlay/local_setup.bash" ]; then
  source "$overlay/local_setup.bash"
  export AMENT_PREFIX_PATH="$overlay:${AMENT_PREFIX_PATH:-}"
elif [ -f "$overlay/setup.bash" ]; then
  source "$overlay/setup.bash"
  export AMENT_PREFIX_PATH="$overlay:${AMENT_PREFIX_PATH:-}"
fi

set -u

echo "[motion_bridge_entrypoint] AMENT_PREFIX_PATH=${AMENT_PREFIX_PATH:-}" || true

# pail_find <package> <file>: beside this script, then under each prefix of AMENT_PREFIX_PATH. Prints the path, or
# returns 1 and leaves the places it looked in pail_find_searched.
pail_find() {
  local prefix
  pail_find_searched="$here"
  if [ -f "$here/$2" ]; then
    echo "$here/$2"
    return 0
  fi
  local search="${AMENT_PREFIX_PATH:-}"
  for prefix in ${search//:/ }; do
    pail_find_searched="$pail_find_searched $prefix/lib/$1"
    if [ -f "$prefix/lib/$1/$2" ]; then
      echo "$prefix/lib/$1/$2"
      return 0
    fi
  done
  return 1
}

# BG (PAIL-BG-LLD-v1 §3): refuse to start with DDS protections off unless
# PAIL_PROFILE=dev says so explicitly.
pail_find_searched=""
if ! preflight="$(pail_find pail_deploy_guard _pail_preflight.sh)"; then
  pail_find pail_deploy_guard _pail_preflight.sh >/dev/null || true
  echo "PAIL PREFLIGHT FAIL: the start-up check _pail_preflight.sh was not found (looked in: ${pail_find_searched}) — no check ran, and a check that did not run is not a check that passed [profile=${PAIL_PROFILE:-production} component=motion_bridge_entrypoint]" >&2
  exit 78
fi
# shellcheck source=/dev/null
. "$preflight"
pail_preflight motion_bridge
# S19: private key modes. Beside `pail_preflight`, not inside it:
# that one drops to a banner under dev, and S15-S20 are not exempt.
pail_preflight_key_modes

# SROS2 (M7, LLD-v2 §3): run inside the motion_bridge enclave when security is on.
# --disable-external-lib-logs: log to the console only (the journal under systemd); see pep_gate_entrypoint.sh.
ROS_ARGS=( --ros-args --disable-external-lib-logs -p permit_deadline_ms:=${PERMIT_DEADLINE_MS} )

# C3-C3 : the silence watchdog must be measured under
# simulated time too. Unset means "do not pass the parameter", not "false".
if [ -n "${PAIL_USE_SIM_TIME:-}" ]; then
  ROS_ARGS+=( -p use_sim_time:=${PAIL_USE_SIM_TIME} )
fi
if [ "${ROS_SECURITY_ENABLE:-false}" = "true" ]; then
  ROS_ARGS+=( --enclave /motion_bridge )
  echo "[motion_bridge_entrypoint] SROS2 enabled: enclave=/motion_bridge strategy=${ROS_SECURITY_STRATEGY:-} keystore=${ROS_SECURITY_KEYSTORE:-}"
fi

if ! node="$(pail_find pail_motion_bridge motion_bridge_node)"; then
  pail_find pail_motion_bridge motion_bridge_node >/dev/null || true
  echo "PAIL PREFLIGHT FAIL: motion_bridge_node was not found (looked in: ${pail_find_searched}) [profile=${PAIL_PROFILE:-production} component=motion_bridge_entrypoint]" >&2
  exit "$PAIL_PREFLIGHT_EXIT_CONFIG"
fi
pail_start_delay motion_bridge
exec "$node" "${ROS_ARGS[@]}"
